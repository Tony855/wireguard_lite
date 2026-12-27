# singbox-H 完整架构与操作手册

> 本手册是 singbox-H 代理服务的统一说明，严格区分当前已实现能力与目标架构。核心程序脚本为仓库根目录的 `singbox-H.sh`。本 PR 允许修改该核心脚本、专用测试 `tests/test-singbox-H-services-v2.py`、对应 CI 工作流及两份 Markdown；现有 Python helper 和其他运行时脚本保持不变。

## 1. 产品定位和功能边界

singbox-H 是 Linux 多协议代理服务端。代理是核心，WireGuard 仅是可选兼容能力。

保留九种代理协议：SOCKS5、HTTP、VMess、Shadowsocks、VLESS、Trojan、AnyTLS、Hysteria2、TUIC。

不纳入范围：Snell、Mieru、ShadowQUIC、Sudoku、TrustTunnel、TUN、TProxy、Redirect、Web 管理面板、SaaS 控制平面和容器化部署。

## 2. 当前逻辑架构

```text
管理员 / SSH
    |
    v
singbox-H.sh（唯一允许修改的核心脚本）
    |
    +-- CLI：help / install / status / upgrade / uninstall
    +-- 配置：交互向导 / JSON validate / preview / apply
    +-- 主机：依赖检查、sing-box 安装和升级
    +-- 事务：apply.lock -> 备份 -> 候选配置 -> sing-box check
    |          -> 原子替换 -> 网络/systemd 应用 -> 成功提交或失败回滚
    +-- 网络：出口地址发现、资源分配、策略路由、出口探测
    |
    +-- 现有 Python 辅助程序（本轮只调用，不修改）
    |      JSON 模型校验 / 协议片段渲染 / 路由资源分配
    |
    v
sing-box：inbounds -> outbounds -> route rules
    |
    v
Linux network stack -> IPv4/IPv6 egress
```

### 当前真实能力

旧 v1 JSON 模型只有一个 `inbound` 对象。新增 services v2 已可在 preview 阶段合成多个独立 inbound/outbound/route，并执行 sing-box check；正式 apply、allocator 资源预留和 per-service egress 仍未完成。

## 3. 目标逻辑架构

目标配置采用 `services[]` 清单，每个 service 独立具有：
- 稳定 service_id、协议类型、监听地址和唯一端口；
- 协议认证、TLS、transport 参数；
- outbound / egress 绑定；
- 服务状态和客户端导出信息。

多个协议可同时监听，端口、认证和出口策略相互隔离。共享出站按引用复用。SOCKS5 是标准服务类型，沿用管理员配置的全局用户名/密码和自动端口分配。WireGuard 仍在可选兼容边界，不参与普通代理服务的默认路径。

## 4. 配置应用流程

```text
输入 / JSON
   -> 参数和协议校验
   -> 获取共享 apply.lock
   -> 备份当前配置及受管状态
   -> 发现出口地址和默认路由
   -> 分配 MARK / 路由表 / rule priority
   -> 生成候选配置和出口脚本
   -> sing-box check
       |失败：保留旧配置并退出
       v通过
   -> 原子替换配置
   -> 应用受管网络资源和 systemd
   -> 检查服务 active
       |成功：提交事务
       |失败：恢复备份及受管状态
```

安全原则：先生成候选文件再校验；锁保护并发配置；只清理本程序拥有的路由资源；保留变更前备份和失败回滚；不刷新管理员全局防火墙；IPv4/IPv6 出口独立探测并 fail-closed；卸载不管理 Mihomo。

## 5. 操作命令

```bash
sudo bash ./singbox-H.sh --help
sudo bash ./singbox-H.sh --version
sudo bash ./singbox-H.sh install
sudo bash ./singbox-H.sh
sudo bash ./singbox-H.sh status
sudo bash ./singbox-H.sh upgrade
sudo bash ./singbox-H.sh uninstall
```

JSON 模式：

```bash
sudo bash ./singbox-H.sh --validate-json ./config.json
sudo bash ./singbox-H.sh --preview-json ./config.json /usr/local/bin/sing-box
sudo bash ./singbox-H.sh --config-json ./config.json
```

- `--validate-json`：只校验 JSON 模型和协议渲染，不应用系统状态。
- `--preview-json`：在临时目录生成候选配置并运行 sing-box check，不修改主机服务。
- `--config-json`：正式应用配置，会修改网络资源和 systemd。
- 无参数：交互式配置。
- `install`：安装依赖及 sing-box 二进制。
- `status`：查看代理和出口服务状态。
- `upgrade`：先校验候选二进制及当前配置，再替换；失败尝试恢复旧二进制。
- `uninstall`：必须输入大写 `YES`，清理 singbox-H 管理的资源。

## 6. 环境变量

| 变量 | 用途 |
|---|---|
| SINGBOX_H_BIN | sing-box 二进制路径 |
| SINGBOX_H_CONFIG_DIR | 配置目录 |
| SINGBOX_H_CONFIG_FILE | 主配置文件 |
| SINGBOX_H_SERVICE_FILE | systemd 服务文件 |
| SINGBOX_H_STATE_DIR | 锁与状态目录 |
| SINGBOX_H_LOG_DIR | 日志目录 |
| SINGBOX_VERSION | 指定 sing-box 版本 |
| EGRESS_MODE | auto / ipv4 / ipv6 / dual |
| EGRESS_IPV4 | 指定 IPv4 出口地址，逗号分隔 |
| EGRESS_IPV6 | 指定 IPv6 出口地址，逗号分隔 |

认证密码、UUID、私钥和证书私钥不得提交到 Git。生产配置和状态目录必须限制访问权限。

## 7. 端口和协议规则

当前配置只选择一种入站协议。起始端口为 START_PORT，连续数量 PORT_COUNT 为 1–100；这些端口属于同一协议。每个端口生成独立入站 tag 和出口 MARK/路由资源。端口必须处于 1–65535，且不能与已有监听冲突。Trojan、VLESS、Hysteria2、TUIC、AnyTLS 等 TLS 服务端配置必须显式提供证书和私钥路径。

## 8. 备份、升级、回滚、卸载

- 配置备份可能包含敏感认证信息，必须 root-only 并制定保留策略。
- 升级候选二进制必须通过当前配置检查后才可替换；服务恢复失败时尝试恢复旧二进制。
- 配置应用失败时，核心事务尝试恢复配置文件、受管网络资源和 systemd 状态。不要手工删除 apply.lock。
- 卸载前备份配置并确认不再依赖服务；卸载仅清理 singbox-H 管理的文件、服务和出口资源，不删除 Mihomo 资产。

## 9. 故障排查

服务启动失败：

```bash
sudo systemctl status singbox-H.service --no-pager
sudo journalctl -u singbox-H.service -n 200 --no-pager
sudo /usr/local/bin/sing-box check -c /etc/singbox-H/config.json
sudo ss -lntup
```

代理可连接但不能访问外网：检查上游地址和认证、DNS、默认路由、出口源地址、ip rule、路由表、出口探测、云安全组和运营商回程路由。

IPv4 正常但 IPv6 异常：分别检查 IPv6 全球地址、默认路由、网关、源地址和探测目标，不得通过关闭 fail-closed 掩盖故障。

配置更新失败：保留备份和现场，检查 sing-box check 与服务日志：

```bash
sudo journalctl -u singbox-H.service -u singbox-H-egress.service --since '-30 min' --no-pager
```

## 10. 验证和发布标准

最终 PR HEAD 必须通过 Bash 语法、适用的 ShellCheck、JSON model/renderer 测试、sing-box 配置 schema、故障注入/回滚和 Debian 13 CI。CI 通过不等于生产验收。生产验收还需真实 Debian 13 主机、真实公网 IPv4/IPv6、策略路由、systemd 生命周期和客户端连接验证。

## 11. 本轮开发约束和后续批次

- 核心程序脚本：`singbox-H.sh`。
- 经用户批准，允许增加/修改 `tests/test-singbox-H-services-v2.py` 和 `.github/workflows/singbox-h-ci.yml`，以覆盖新增 v2 路径。
- 不修改现有 Python helper、其他 Shell/Python 程序脚本或独立 Mihomo 旧模块。
- Markdown 架构、流程、手册和台账允许更新。
- 所有变更集中在一个 PR，base 仅为 `dev`；验证通过后合并到 dev，绝不合并到 main。
- 后续批次在同一 PR head 分支追加，不另开 PR。

同一 PR 内后续任务：
1. 审计主脚本对现有 helper 的调用契约（输入输出、退出码、副作用、错误处理），只读其他脚本。
2. 在主脚本实现 services[] 读取、协议/端口/服务 ID/出口引用校验。
3. 按 service 生成独立 inbound、outbound tag、route rule 和资源索引。
4. 对旧单 inbound 模型提供显式兼容/迁移，迁移前备份、preview、check，禁止静默覆盖。
5. 将 SOCKS5 全局凭据、自动端口和导出流程纳入统一 service 生命周期，只调用现有 helper，不修改 helper 源码。
6. 每批更新本手册与台账，并对最终 PR HEAD 运行现有 CI；未覆盖的新路径不得记为验证通过。

## 12. 生产操作检查表

- [ ] 确认维护窗口、SSH 管理通道和回滚路径。
- [ ] 备份当前配置和凭据。
- [ ] 确认端口、监听地址、公网出口和安全组。
- [ ] 运行 validate 和 preview。
- [ ] 检查 sing-box config check。
- [ ] 应用后检查 systemd、监听端口、出口路由和客户端连接。
- [ ] 记录变更版本、PR SHA 和验证结果。


## 13. 现有辅助程序接口契约（供维护与开发）

本节说明当前脚本实际调用的接口，不表示这些 helper 已支持多 service。

### 13.1 配置模型校验器

```bash
python3 scripts/singbox-H-config-model.py config.json
# config 参数为 - 时从标准输入读取
```

当前 model_version 为 1。顶层字段为 model_version、inbound、outbound、egress 和可选 public_ipv4。成功时 stdout 输出规范化 JSON，退出码 0；模型/JSON/文件错误写 stderr，退出码 2。它严格拒绝未知字段，只接受一个 inbound、一个 outbound。

### 13.2 协议 renderer

```bash
python3 scripts/singbox-H-config-renderer.py config.json --wireguard-routing-mark 5898241
```

成功输出 JSON：inbounds[]、outbound_template、wireguard_endpoint；退出码 0。失败写 stderr，退出码 2。它只生成协议对象片段，不写配置文件、不修改网络、不执行 systemd。一个 model 调用只能渲染一种 inbound 协议和一个 outbound 模板；outbound 模板 tag 是固定的 outbound-template，多服务组装时必须由主脚本改成唯一 tag。

### 13.3 路由资源分配器

```bash
python3 scripts/singbox-H-resource-allocator.py \
  --count 2 --families 4,6 \
  --owned-file /etc/singbox-H/state/egress-owned.tsv \
  --rt-tables-file /etc/iproute2/rt_tables
```

成功输出 JSON resources 数组，每项含 mark、table、priority；失败写 stderr，退出码 2。该程序读取 owned TSV、rt_tables 和当前内核 IPv4/IPv6 policy rules/route tables，进行冲突检测。它不写这些文件，不添加路由，也不预留资源；外层 apply lock 必须覆盖分配到资源登记/应用的完整过程。

### 13.4 主脚本编排约定

- 所有 helper 的 stdout 只能输出机器可读 JSON；诊断信息写 stderr。
- --validate-json 运行 model validator 和 renderer 的 dry-run。
- --preview-json 使用临时目录组装候选配置并调用 sing-box check，不应用正式系统状态。
- --config-json 先校验，再进入 apply lock、备份、候选配置、sing-box check、原子替换、出口/systemd 应用和失败回滚。
- allocator 一次分配全部 listener 所需资源；不要为每个 service 单独调用后再拼接结果。
- 目前 model 和 renderer 仅支持单 inbound/outbound。多 service 必须由主脚本生成每条 service 对应的临时 v1 model，调用现有 helper 后统一合并对象；不得把 v1 helper 直接当成 services[] renderer。

### 13.5 services[] 简化约定

目标模型采用“一条 service 对应一个监听端口”，每条记录独立保存服务 ID、协议、listen address/port、协议 options、outbound profile 和 egress 绑定。旧 v1 的 port_count=N 在显式迁移时展开为 N 条同协议 service，保持旧端口行为。service ID、端口、inbound/outbound tag 必须唯一；所有对象合并后通过 sing-box check 才能应用。


## 14. services v2（结构验证与只读 preview 阶段）

当前主脚本支持 services v2 的 `--validate-json` 和只读 `--preview-json`。preview 会合成多个服务的候选配置并调用 sing-box check；不会执行正式 apply，也不会修改主机网络、配置目录或 systemd。`--config-json` 仍明确拒绝 v2。请勿将 preview 通过理解为已具备生产部署能力。

### 14.1 当前 v2 输入结构

```json
{
  "model_version": 2,
  "services": [
    {
      "id": "socks-main",
      "inbound": {
        "protocol": "socks",
        "listen_address": "0.0.0.0",
        "listen_port": 1080,
        "options": {"username": "CHANGE_ME", "password": "CHANGE_ME"}
      },
      "outbound": {"protocol": "direct", "options": {}},
      "egress": {"mode": "auto", "ipv4_addresses": [], "ipv6_addresses": []}
    }
  ]
}
```

示例使用 auto 出口模式；协议内部名称 `socks` 对应 SOCKS5。

### 14.2 当前预检规则

- 顶层只允许 model_version、services、public_ipv4；model_version 必须为 2。
- services 数量为 1..100；每条记录只允许 id、inbound、outbound、egress。
- id 必须是 1..64 位安全 ASCII 标识且全局唯一。
- inbound 每条包含 protocol、listen_address、listen_port、options；只允许九种目标代理协议，端口必须是 1..65535 且全局不重复。
- outbound 和 egress 的字段必须严格符合现有 v1 helper schema；不接受 WireGuard 作为 v2 普通代理 service 的入站或出站类型。
- 主脚本将每条 service 暂时转换成独立 v1 model，逐条调用现有 model validator 和 protocol renderer；临时文件放在权限为 0700 的目录，完成后清理。
- validate 阶段验证 JSON 结构、协议选项和 renderer 可生成性；preview 阶段会合并多个 service 的 inbounds/outbounds/routes，并调用 sing-box check。
- 当前 preview 的 MARK 是仅供候选配置检查的确定性占位值，不代表 allocator 已完成冲突检查/资源预留；preview 不应用这些值到 Linux 内核。

验证命令：

```bash
sudo bash ./singbox-H.sh --validate-json ./services-v2.json
```

### 14.3 后续实现顺序

多服务配置合成与只读 preview 已在 B3 批次实现。下一阶段完善资源汇总并调用 allocator，随后实现 per-service egress 和受 apply.lock 保护的正式 apply。只有资源冲突检查、完整配置 check、网络/systemd 事务和失败回滚全部完成后，才允许开放 v2 `--config-json`。


### 14.4 多服务合成与资源映射设计（实施中，尚未开放部署）

services v2 的目标配置不是简单地把多次 renderer 输出直接拼接。最终合成器必须按稳定的 service 顺序，为每条服务生成独立资源索引：

| 资源 | 唯一性/映射要求 |
|---|---|
| service ID | 输入全局唯一；用于诊断和稳定映射 |
| inbound tag | 每条 listener 唯一；route rule 只能引用该 service 的 inbound |
| outbound tag | 每条独立出口配置唯一；禁止继续使用 renderer 的固定 outbound-template |
| MARK | 在一次汇总分配中取得，不能逐 service 单独调用 allocator |
| route table | 与 service/出口资源一一映射，冲突检测由现有 allocator 执行 |
| rule priority | 在一次汇总分配中取得，必须唯一 |
| egress source address | 只允许绑定该 service 显式声明且通过地址/接口校验的源地址，不得静默轮询或跨 service 复用 |

配置合成阶段的固定步骤：

1. 先完成整个 services[] 的结构和协议 options 校验。
2. 为每条 service 生成隔离的临时 v1 model，并调用现有 renderer。
3. 汇总 listener 数量和 IPv4/IPv6 资源需求，一次调用 allocator。
4. 将 renderer 的 inbound/outbound 模板改写成稳定唯一 tag，按 service_id 建立映射。
5. 为每个 inbound 建立只指向其对应 outbound 的 route rule；验证所有 tag 唯一、所有引用存在。
6. 添加默认 block outbound 和 route.final=block，未命中显式规则的流量不得意外直连。
7. 完整候选配置通过 sing-box check 后，才允许 preview 成功；preview 不写正式配置、systemd 或内核网络资源。

当前主脚本的 create_config() 与 prepare_egress() 仍使用全局单服务变量及单份 egress 管理脚本。因此，上述映射表是目标契约，不表示已实现。尤其是每 service 独立 egress 尚未接入 apply transaction；在该功能完成前，不能把 v2 配置用于生产部署，也不能将全局 EGRESS_MODE/EGRESS_IPV4/EGRESS_IPV6 误认为已实现 per-service 出口。

### 14.5 当前验证和发布边界

- 当前 services v2 支持 --validate-json 结构预检和 --preview-json 只读合成预览；preview 已调用 sing-box check，但不代表真实网络资源已分配。
- v2 --config-json 仍保持关闭；B3b allocator 资源映射、B5 per-service egress 和事务 apply 完成前，不允许用 v2 生产配置变更网络。
- 新路径必须有专门正/负用例，覆盖多协议组合、tag 冲突、route 引用闭合、出口资源分配和失败时不修改主机状态。
- 现有 v1 功能 CI 全绿只证明旧路径回归通过，不代表 services v2 多服务功能通过验收。

### 14.6 B3 多服务合成与只读 preview（已实现并通过 CI）
- `--preview-json services-v2.json /path/to/sing-box`：对每条 service 生成临时 v1 model，调用现有 model validator/renderer，合并 inbounds、outbounds 和 route rules。
- inbound tag 为 `in-<service-id>`，outbound tag 为 `out-<service-id>`；每条 service 的 route rule 只引用自己的 inbound/outbound，最终 route 使用 `final=block`。
- 当前只接受所有 service 的 egress 对象完全一致；不同 egress 会明确报错，提示需等 B5，不允许静默合并。
- preview 会调用传入的 sing-box 二进制执行 `check -c`，成功后将候选 JSON 输出到 stdout；临时文件在退出时清理。
- 该路径不调用 `root()`、不进入 `create_config()`/`prepare_egress()`，不写正式配置、不调用 systemctl、不更改 ip rule/route。
- preview 会按 service 总数一次性调用现有 `singbox-H-resource-allocator.py`，统一检查 IPv4/IPv6 policy rule、fwmark、route table 与 rt_tables 占用，并将返回的 mark 写入对应 outbound.routing_mark；table/priority 作为每个 service 的配套资源映射输出到 stderr 日志。
- preview 使用临时 STATE_DIR，不写入持久 owned ledger、不预留内核资源；真实 apply 的资源持久化、服务所有权登记和失败回滚仍属于 B5。
- `--config-json` 对 model_version=2 仍拒绝；不得绕过该保护直接部署。
- 专项测试 `tests/test-singbox-H-services-v2.py` 覆盖双服务组合、tag 唯一、route 引用闭合、重复端口、非法协议、异构出口拒绝、allocator 单次批量调用、冲突跳过、allocator 失败关闭和无主机副作用。CI 在下载固定 sing-box 二进制后运行该测试，使用真实 sing-box check。

### 14.7 B3b allocator 一次性资源映射（已实现并通过 CI）
- v2 preview 在全部 service 结构验证完成后，按 service 数量只调用一次现有 allocator；根据统一 egress mode 选择 IPv4、IPv6 或双栈 families。
- allocator 输出的 mark/table/priority 数量必须与 service 数量完全一致，且每一列都必须唯一；数量不符或重复时 fail closed。
- 每个 outbound 使用 allocator 返回的 mark；table/priority 与 service 顺序一一对应，并在 stderr 输出便于审计的资源映射。
- allocator 仅查询系统规则、路由表和 rt_tables，不执行 ip rule/ip route 写操作；v2 preview 将 STATE_DIR 指向临时目录，且不写持久资源 ledger。
- 专项测试验证 allocator 一次调用、冲突 mark 跳过、allocator 故障时不继续 sing-box check、不调用 systemctl。
- 通过 workflow run `52090578729`：主验证 job 与 Debian 12/13、Ubuntu 22.04/24.04 全部成功；真实 sing-box check 成功。
- B5 仍须在 apply.lock 内对持久资源 ledger 进行事务式登记/替换/回滚，不能将 preview 分配结果当作已预留资源。
