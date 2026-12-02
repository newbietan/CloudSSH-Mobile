# 03｜账号设备绑定与云数据协议

当前开发树已实现设备绑定和第一批资源接口。账号认证仍由 CloudSSH 网页负责；App 不实现自己的账号登录，也不接收网页登录 Cookie。GitHub / 管理员密码的 HTTPS 实例升级后默认可用，无需新增变量。站点级 Cloudflare Access 的后续方案见 CloudSSH 的 `docs/mobile-demo.md`，不得豁免原策略。

## 一次绑定，后续自动访问

| 接口（统一 `/api/mobile/v1`） | 用途 |
| --- | --- |
| `GET /capabilities` | `phase: pairing`；不公开账号、登录方式或凭据。 |
| `POST /owner/pairings`、`GET/DELETE /owner/pairings/:id` | 网页已登录账号创建、查看或取消三分钟单次 QR；写入需精确同源。 |
| `POST /pair/claim` | App 取得短时确认码：请求携带 QR 码、设备公钥、设备名及 P-256 签名；同一 QR 只允许一个候选设备。 |
| `POST /owner/pairings/:id/approve` | 网页用户输入手机显示的六位数字。DO 核对账号、实例、模式、有效期并注册该设备。 |
| `GET /pair/status`、`DELETE /device` | 签名查询是否批准，或取消/解绑当前 App。 |
| `GET /owner/devices`、`DELETE /owner/devices/:id` | 网页查看设备、绑定时间和最近活跃，逐台撤销。App 不能替其他设备签发绑定。 |

QR 是 `org.cloudssh.mobile.development://pair/v1?origin=…&code=…`：只包含规范 HTTPS Origin 和随机一次性码。不把账号、SSH 密码或长期 bearer 放进二维码。iPhone 使用 Secure Enclave 密钥，封装的绑定记录在 `ThisDeviceOnly` Keychain；解封还依赖 App 沙盒内免备份安装密钥。重装不得从遗留 Keychain 或备份恢复授权。更新保留；iOS「卸载 App」保留沙盒，不等同删除。用户在 App 内清空先销毁本机授权，服务端尽力删除记录，离线时可到网页移除旧记录。

## 签名

- 声明持有二维码设备的签名对 `cloudssh-mobile-pair-claim-v1`、Origin、码的 SHA-256 base64url、P-256 公钥 x9.63 base64url 和设备名签名；UTF‑8 换行分隔，无尾换行。
- 已绑定设备每次用独立的签名证明：按顺序拼接 `cloudssh-mobile-request-v1`、Origin、HTTP 方法、绝对路径和原始查询、设备 ID、Unix 毫秒、16 字节随机 nonce 的 base64url、原始请求体 SHA-256 的 base64url。无正文也签空字节摘要。ECDSA P-256/SHA-256 原始 64 字节签名放在 `Authorization: CloudSSH-Device deviceId.time.nonce.signature`。字段均使用规范编码。
- 服务端核对当前实例、设备、账号、认证代际/allowlist 与时间，验证后原子消费 nonce；客户端不跟随重定向，不把任何口令记入日志。撤销后不依赖客户端刷新才生效；异步读取和加密返回前也要复核。网络错误不会清空绑定；明确的服务端失效才清掉本机云状态。

## 资源与秘密

- `GET /me` 和 `GET /servers` 返回账号标识与本人 SSH 目录。每页 40 条，`after` 按 ID 倒序。`PUT /servers/:id` 只接收 `{ editRevision, name, tags }`，对当前名称/标签做条件更新，不会让落后设备恢复已删档案。
- `GET /data/{rdp,snippets,theme,mobile-shortcuts,known-hosts,ai-config}` 和按目标的记忆、分享审计、MCP 元数据/活动由账户 UserDB 提供。不是通配代理或全库转储；各资源留用原业务约束和可见范围。当前 App 界面只显示 SSH/Windows 档案、名称/标签编辑与云片段。
- 设备一次绑定即可在连接时获取支持的凭据，**不再逐台确认**。SSH 针对已核验直连密码/`none` 档案创建短时请求并单次兑换；已核验的直连 Windows 有 `/rdp/:id/connection` 合同但原生桌面引擎尚未接通。密文在 UserDB 内按临时 P-256 接收公钥、账号、设备、Origin、目标及修订、nonce/期限封装（ECDH/HKDF-SHA-256/AES-GCM）；不在列表中暴露或写入本机档案。已交付的远端长效秘密和独立有效的 MCP 密钥不能被设备解绑追回。
- 本机档案、显式保存的 SSH 密码和信任记录独立保存，与云端和其他设备无关。更多资源的原生 CRUD、SSH 私钥/多轮认证与线路、RDP 会话、Agent/MCP/分享操作仍以 [全功能清单](06-capability-parity.md) 验收。
