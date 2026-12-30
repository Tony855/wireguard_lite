# singbox-H 完整架构与操作手册

> 本手册是 singbox-H 代理服务的统一说明，严格区分当前已实现能力与目标架构。核心程序脚本为仓库根目录的 `singbox-H.sh`。本 PR 允许修改该核心脚本、专用测试 `tests/test-singbox-H-services-v2.py`、对应 CI 工作流及两份 Markdown；现有 Python helper 和其他运行时脚本保持不变。

## 1. 产品定位和功能边界

## 1.1 正式操作系统支持范围

安装器通过 `/etc/os-release` 检查发行版 ID 与版本号；APT 安装路径的最低版本要求如下：

| 发行版 | 最低版本 | CI 覆盖版本 |
|---|---:|---|
| Debian | 12 | 12、13 |
| Ubuntu | 22.04 LTS | 22.04、24.04、26.04 |

- Debian 12+ 与 Ubuntu 22.04+ 使用同一份 `singbox-H.sh` 安装、升级、状态检查和卸载流程；不维护发行版专用分叉脚本。
- 当前 CI 会在 Debian 12/13、Ubuntu 22.04/24.04/26.04 容器中执行系统识别、依赖安装前置校验、Bash 语法和 ShellCheck 检查。
- OS release 单元测试同时覆盖最低版本、较新版本、低于最低版本、未知发行版和无效版本号。
- “最低版本以上”代表安装器版本门槛，不代表尚未进入 CI 矩阵的未来发行版已经完成验收。新主版本应加入 CI 并通过完整验证后再宣称已验证兼容。
- CI 容器验证不等于真实主机 systemd、内核策略路由、双栈出口和故障回滚验收；真实主机验收仍须分别记录发行版与版本。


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

旧 v1 JSON 模型只有一个 `inbound` 对象。services v2 已支持多 service 配置合成、一次性 MARK/table/priority 分配、独立源地址出口、统一 apply.lock 事务、正式 apply 与失败回滚，并提供 v1 显式迁移及 SOCKS5 多服务生命周期。上述功能已通过当前 PR HEAD 的自动化 CI；真实 Debian 13 主机上的内核路由、systemd 持久性和真实故障恢复验收仍待完成。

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


## 当前交付状态（2026-12-27）

- 核心实现阶段 A、B1、B2、B3a、B3b、B4、B5、B6 已完成；总体交付估算为 **78%**。
- PR #187 当前 HEAD 的 6 项检查全部成功：Bash validation、singbox-H validation、Debian 12/13、Ubuntu 22.04/24.04。
- 自动化 apply/rollback 使用隔离测试根目录和 fake systemctl/ip；真实 Debian 13 主机验收尚未完成，不能以 CI 结果替代。
- PR 目标分支仅为 `dev`；通过真实主机验收和最终审计后才合并，绝不合并到 `main`。

## 14. services v2：多服务配置、独立源地址出口与事务 Apply

services v2 是多协议服务清单模型。每条 service 独立拥有 inbound、outbound、egress source address 和 policy-routing resource。sing-box 是唯一代理内核；本功能不调用 Mihomo。

### 14.1 输入模型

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
      "egress": {"mode": "ipv4", "ipv4_addresses": ["1.1.1.1"], "ipv6_addresses": []}
    },
    {
      "id": "http-v6",
      "inbound": {
        "protocol": "http",
        "listen_address": "::",
        "listen_port": 1081,
        "options": {}
      },
      "outbound": {"protocol": "direct", "options": {}},
      "egress": {"mode": "ipv6", "ipv4_addresses": [], "ipv6_addresses": ["2606:4700:4700::1111"]}
    }
  ]
}
```

示例地址仅作格式演示；正式 apply 时，源地址必须真实配置在服务器对应默认出口网卡上。

### 14.2 校验规则

- `model_version` 必须为 2；services 数量 1..100。
- 每条 service 只允许 `id`、`inbound`、`outbound`、`egress`；ID 必须全局唯一。
- 入站支持 SOCKS5、HTTP、VMess、Shadowsocks、VLESS、Trojan、AnyTLS、Hysteria2、TUIC；不接受 WireGuard、Snell、Mieru 等作为 v2 普通代理入口。
- 监听端口必须唯一；协议 options 逐条经过现有 model validator 和 renderer。
- egress mode 支持 ipv4、ipv6、dual、auto；每条 service 每个地址族最多一个源地址。
- ipv4 模式不能同时声明 IPv6 源地址；ipv6 模式不能同时声明 IPv4 源地址；dual 必须具备两个地址族；auto 至少声明一个地址族。
- apply 时逐条确认源地址已配置在该地址族的物理默认出口网卡上。当前每个地址族的物理默认 gateway/device 由主机默认路由决定，service 可选择不同源地址，但尚不支持为每条 service 单独指定不同物理网卡或 gateway。

### 14.3 命令

```bash
# 仅校验结构、协议选项与 renderer
sudo bash ./singbox-H.sh --validate-json ./services-v2.json

# 只读预览：一次分配候选资源、合成配置、运行 sing-box check
sudo bash ./singbox-H.sh --preview-json ./services-v2.json /usr/local/bin/singbox-H

# 正式应用：需要 root，受 apply.lock 保护，失败自动回滚
sudo bash ./singbox-H.sh --config-json ./services-v2.json

# 非破坏性迁移：输出新文件，不修改 v1 源文件或当前运行配置
sudo bash ./singbox-H.sh --migrate-v1-json ./legacy-v1.json ./services-v2-migrated.json legacy

# SOCKS5 生命周期：凭证从全局 defaults 文件读取，端口从配置范围自动分配
sudo bash ./singbox-H.sh --socks-provision-v2 socks-main proxy.example.com
sudo bash ./singbox-H.sh --socks-export-v2 socks-main proxy.example.com
sudo bash ./singbox-H.sh --socks-inventory-v2
sudo bash ./singbox-H.sh --socks-release-v2 socks-main
```

### 14.4 资源分配与配置合成（B3a/B3b 已完成）

- 对整个 services[] 先完成结构和协议验证，再按 service 总数只调用一次 `singbox-H-resource-allocator.py`。
- allocator 对 IPv4/IPv6 policy rules、fwmark、route table 和 `rt_tables` 做冲突检测；返回的 mark/table/priority 必须与 service 数量一致且唯一。
- 每条 service 使用唯一 `in-<id>` inbound tag、`out-<id>` outbound tag 和 routing_mark；route 只连接本 service 的 inbound/outbound。
- 每个 outbound 按 service 声明的 IPv4/IPv6 源地址绑定；最终 route 使用 `final=block`。
- preview 只读查询内核路由资源，不写 ip rule/ip route，不写持久 ownership ledger，不修改 systemd。

### 14.5 正式 Apply 与失败回滚（B5 已实现）

- `--config-json` v2 先校验整个服务清单，再调用 `install_service` 并取得唯一 `apply.lock`。
- 在锁内备份现有 config、egress runtime、systemd unit、egress-owned ledger 和服务启用/运行状态。
- 一次分配全部 service 的 mark/table/priority；生成每 service 的 egress ownership 记录，写入共享的 egress runtime。
- 每条 ownership 记录保存 family、mark、table、priority、gateway、device、source address 和 `service:<id>` 归属标记。
- 候选 sing-box 配置先通过 `sing-box check -c`；之后原子替换 config，启动 egress oneshot、启用恢复 timer，再启动 sing-box 主服务。
- egress runtime 先安装 blackhole fail-closed 路由和 policy rule，再配置对应 source-address default route；任何后续步骤失败都会清理本批候选 routes/rules，并恢复旧 config、ownership ledger、runtime、units 和服务状态。
- 多 service 在同一个 apply.lock 事务内整体提交或整体回滚，不允许部分 service 留在新配置。
- 当前 per-service egress 支持独立源地址与 IPv4/IPv6 family；物理默认 gateway/device 仍按主机每个地址族的默认路由共享。service 独立网卡/gateway 选择和 per-service egress health probe 尚未实现。

### 14.6 自动化验收

`tests/test-singbox-H-services-v2.py` 覆盖：
- 多服务、多协议配置合成、唯一 tag 和 route 引用闭合。
- 一次 allocator 调用、mark 冲突跳过、资源分配失败关闭。
- 独立 IPv4/IPv6 service egress 及真实 sing-box config check。
- apply 成功后配置、egress runtime、systemd units 和 service ownership ledger 一起持久化。
- 模拟主服务重启失败，验证 config、ownership ledger、runtime、units 和 IPv4/IPv6 routes/rules 全部回滚。
- 重复端口、非法协议、错误 egress 和无主机副作用。\n- 卸载时清理 runtime 缺失或执行失败，必须保留 egress ownership ledger 和恢复脚本，禁止删除最后一份资源归属证据。

最新 CI HEAD `08412573712ca00ff7d17ebec5b30d6026ea2762`：
- singbox-H validation run `52092162527`：completed / success。
- Debian 12、Debian 13、Ubuntu 22.04、Ubuntu 24.04：全部 success。
- 通用 WireGuard Lite shell validation run `52092162583`：completed / success。
- CI 使用真实下载的 sing-box 二进制验证候选配置；apply/rollback 的主机操作使用隔离测试 root 和 fake systemctl/ip，不等同真实 Debian 13 服务器验收。

### 14.7 B6：v1 显式迁移与 SOCKS5 多服务生命周期（已实现并通过 CI）

**v1 → v2 显式迁移**
- `--migrate-v1-json INPUT OUTPUT SERVICE_ID` 只生成新的 v2 文件，不应用、不替换当前运行配置，也不覆盖输入或已存在的输出文件。
- v1 的连续 `port_count` 会拆分为多个 service；生成 ID 为 `SERVICE_ID-PORT`，单端口则使用原 ID。
- 不迁移 WireGuard inbound；每个地址族超过一个源地址、或 auto egress 没有明确源地址时拒绝迁移，避免丢失/猜测网络配置。
- 迁移结果会重新执行 services v2 schema、model validator 和 renderer 验证。人工检查输出后，再用 `--config-json OUTPUT` 正式应用。
- 若当前 state 中已有 `services-v2.json`，v1 `--config-json` 会拒绝隐式降级，避免活动 v2 manifest 与 v1 配置不一致。

**SOCKS5 生命周期**
- 全局凭证文件默认：`/etc/singbox-H/socks-defaults.sh`；权限应为 root-only（0600）。
- 支持字段：`SOCKS_USERNAME`、`SOCKS_PASSWORD`、`SOCKS_PORT_START`、`SOCKS_PORT_END`、`SOCKS_LISTEN_ADDRESS`、`SOCKS_PORT_STATE_FILE`。
- 所有 SOCKS5 service 使用相同的全局 username/password；不为每个 service 生成独立凭证。
- `--socks-provision-v2 ID SERVER [DEFAULTS_FILE] [EXPORT_DIR]`：自动分配端口，新增或幂等更新指定 SOCKS service，应用整个 v2 manifest，并导出客户端文件。
- `--socks-export-v2 ID SERVER [DEFAULTS_FILE] [EXPORT_DIR]`：重新导出 sing-box、Mihomo YAML 和 SOCKS5 URI 客户端文件。
- `--socks-inventory-v2 [DEFAULTS_FILE]`：只读列出 service ID、监听地址/端口、egress 和端口登记状态，不输出凭证。
- `--socks-release-v2 ID [DEFAULTS_FILE] [EXPORT_DIR]`：从 manifest 移除指定 SOCKS service，事务应用剩余服务，释放端口登记并清理该 service 的导出目录。
- 释放最后一个 proxy service 时，系统停止并禁用 sing-box/egress units，清理本程序拥有的 routes/rules，移除活动 config/runtime/units，并保留空的 v2 manifest，便于后续重新 provision。
- provisioning/export/release 通过同一个 apply.lock 交接，端口分配、v2 apply 和客户端导出期间不会并发修改服务清单。

### 14.8 最新自动化验收与剩余边界

最新已验证 HEAD `b74ac927130a66b92dbe815186050f9f4d5ac156`：
- singbox-H PR workflow run `52669649724`：completed / success。
- singbox-h-validation、Bash validation、Debian 12、Debian 13、Ubuntu 22.04、Ubuntu 24.04 jobs 全部 completed / success。
- 前一功能 HEAD 的 Push singbox-H run `52669218943`、PR singbox-H run `52669210551`、通用 Shell validation run `52669218905` 也全部 completed / success。
- Bash validation、ShellCheck、Debian 12、Debian 13、Ubuntu 22.04、Ubuntu 24.04 compatibility jobs：全部 success。
- 新增卸载 fail-closed 负向测试覆盖 cleanup runtime 缺失和 cleanup 执行失败，两个场景均保留 ownership ledger 并通过。
- Linux network namespace IPv4/IPv6 egress failure/blackhole/recovery integration test 通过；不等同真实 Debian 13 主机 systemd 验收。
- 专项测试覆盖 v1 多端口迁移、auto egress 无源地址拒绝、SOCKS5 多 service provision/export/inventory/release、最后一个 SOCKS5 service 释放后的空 manifest 与资源清理。
- 同一专项测试覆盖 services v2 正式 apply 成功和模拟主服务重启失败时 config、ownership ledger、runtime、units、IPv4/IPv6 routes/rules 全量回滚。
- CI 下载真实 sing-box 二进制验证 config；主机变更测试在隔离 test root 和 fake systemctl/ip 中运行，不等同真实 Debian 13 服务器验收。

仍未完成：
- Debian 13 真实主机验收：检查真实内核 policy rules/routes、持久化、重启恢复、失败回滚和卸载资源归属。
- 每 service 独立物理网卡/gateway 选择及独立 egress health probe 不在当前 B5 交付范围；目前每个地址族使用主机默认 gateway/device，各 service 独立源地址和 MARK/table/priority。
- 完成真实主机验收后，PR 才合并到 `dev`；不合并 `main`。
