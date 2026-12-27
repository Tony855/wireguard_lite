# SOCKS5 自动化管理

本模块提供 SOCKS5 首次服务开通能力。管理员只需指定服务 ID 和服务器地址；系统读取全局凭据、自动分配端口、应用 sing-box 配置并生成客户端文件。

## 全局凭据与端口范围

将示例配置安装到受保护目录，修改全局用户名、密码和端口范围：

    sudo install -d -m 0700 /etc/singbox-H
    sudo install -m 0600 scripts/singbox-H-socks-defaults.example.sh /etc/singbox-H/socks-defaults.sh
    sudoedit /etc/singbox-H/socks-defaults.sh

配置文件包含一个管理员自定义的全局 SOCKS5 用户名/密码，以及端口分配起止范围。所有由此流程创建的 SOCKS5 服务共用该凭据，不为每个服务随机生成不同账号。生产凭据不得提交到 Git；配置文件应归属 root:root，权限为 0600。

端口注册表保存在 /var/lib/singbox-H 下，目录权限为 0700，状态文件权限为 0600。分配器按 service ID 保持端口稳定，跳过已分配或当前无法绑定的端口。释放端口必须显式执行：

    sudo python3 scripts/singbox-H-socks-port-allocator.py release --state-file /var/lib/singbox-H/socks-ports.json --service-id customer-001

## 首次开通

    sudo python3 scripts/singbox-H-socks-provision.py --service-id customer-001 --server proxy.example.com

当前只允许在 sing-box 配置不存在或为空时执行，避免覆盖已有代理服务。它会创建一个 SOCKS5 监听，使用全局凭据和自动分配的端口；不会询问管理员输入协议、端口、用户名或密码。现阶段仍是首次 bootstrap，不支持向已有配置追加多个服务，也不支持多服务 CRUD。

## 最小事务与失败处理

该流程只保留必要的安全边界，不再维护额外的 journal、snapshot、recovery-audit 或恢复续跑状态机：

1. 获取与 singbox-H 核心共用的 apply.lock，锁覆盖端口分配、配置应用和客户端文件发布。
2. 分配端口并生成临时模型文件。
3. 调用 singbox-H.sh 的 JSON 配置应用流程。核心负责配置校验、变更前备份、网络/systemd 资源应用和失败回滚。
4. 如果核心应用失败，只释放本次新建的端口分配；原有稳定分配不被删除。
5. 核心应用成功后保留端口分配，再由客户端导出器在私有临时目录生成文件，并以原子目录发布方式替换目标导出目录。

如果核心应用失败，配置由核心事务恢复，且本次新分配端口会释放。如果客户端导出失败，服务已经生效，因此监听和端口分配会保留；导出器不会发布半成品。管理员可以重新执行下面的导出命令，不需要运行恢复审计或恢复执行器：

    sudo bash -c 'source /etc/singbox-H/socks-defaults.sh && SOCKS_USERNAME="$SOCKS_USERNAME" SOCKS_PASSWORD="$SOCKS_PASSWORD" python3 scripts/singbox-H-socks-client-export.py --server-config /etc/singbox-H/config.json --server proxy.example.com --port 20000 --output-dir /var/lib/singbox-H/client-export/customer-001'

上例中的端口应替换为该 service ID 在端口注册表中的实际分配端口。导出文件权限为 0600，导出目录权限为 0700。导出器会验证配置中的 SOCKS5 凭据与全局凭据一致，并拒绝通过符号链接写入目标目录。

## 并发与资源安全

- provisioner、端口分配器和 singbox-H 核心共用同一个 apply.lock，避免并发配置修改和端口冲突。
- 端口注册表只记录 service ID 与端口，不记录密码。
- 核心配置应用仍保留锁、配置验证、备份、原子替换和失败回滚；本次精简只移除外围重复的事务日志/快照层。
- 导出器使用 staging 目录和原子发布；发布失败时保留上一代导出文件。
- 现有非空配置会被拒绝，不会静默覆盖。

## 服务库存审计

库存命令比较端口分配注册表与当前 sing-box JSON 中的 SOCKS 监听，报告缺失监听、重复/歧义监听和未登记的 SOCKS 监听。该命令只读，不打印凭据，也不自动修复：

    sudo python3 scripts/singbox-H-socks-inventory.py
    sudo python3 scripts/singbox-H-socks-inventory.py --strict

端口匹配只能证明存在对应监听，不能证明凭据或出口策略正确。

## 后续边界

多服务 create/update/delete 暂未开放。启用前必须先完成统一 services 清单、多协议并行监听、每个服务独立端口/认证/出口映射，以及整组配置的原子应用和回滚测试。WireGuard 兼容功能不属于 SOCKS5 bootstrap 流程。
