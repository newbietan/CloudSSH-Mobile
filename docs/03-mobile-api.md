# 03｜账号设备绑定与云数据协议

GitHub 和管理员密码实例沿用网页登录与设备绑定。启用 Managed OAuth 的站点级 Cloudflare Access 实例还要求 App 在系统浏览器通过同一 IdP 授权。测试部署与 Access 配置见 CloudSSH 的 `docs/mobile-demo.md`。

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

Access 实例的二维码另含 `access=managed-oauth`。App 从实例的 OAuth 元数据取得端点，以注册的回调 `org.cloudssh.mobile.development://oauth/cloudflare` 和 S256 PKCE 在系统浏览器授权。OAuth resource 绑定该 HTTPS Origin。访问令牌只保存在内存中，服务端提供的刷新令牌加密保存在免备份的设备绑定目录中。

## 签名

- 声明持有二维码设备的签名对 `cloudssh-mobile-pair-claim-v1`、Origin、码的 SHA-256 base64url、P-256 公钥 x9.63 base64url 和设备名签名；UTF‑8 换行分隔，无尾换行。
- 已绑定设备每次用独立的签名证明：按顺序拼接 `cloudssh-mobile-request-v1`、Origin、HTTP 方法、绝对路径和原始查询、设备 ID、Unix 毫秒、16 字节随机 nonce 的 base64url、原始请求体 SHA-256 的 base64url。无正文也签空字节摘要。ECDSA P-256/SHA-256 原始 64 字节签名放在 `Authorization: CloudSSH-Device deviceId.time.nonce.signature`。字段均使用规范编码。
- 服务端核对当前实例、设备、账号、认证代际/allowlist 与时间，验证后原子消费 nonce；客户端不跟随重定向，不把任何口令记入日志。撤销后不依赖客户端刷新才生效；异步读取和加密返回前也要复核。网络错误不会清空绑定；明确的服务端失效才清掉本机云状态。
- 在 Access 模式，`Authorization: Bearer …` 交给站点边缘处理。CloudSSH 设备证明的四段值放在独立的 `X-CloudSSH-Device`，Worker 核对 Cloudflare 已验证的人员账号和应用 AUD。Access 要求重新授权时保留设备绑定，明确的 `device_unbound` 才清除绑定。

## 资源与秘密

- `GET /me` 和 `GET /servers` 返回账号标识与本人 SSH 目录。每页 40 条，`after` 按 ID 倒序。 配套 Worker 在 `GET /me` 公布 `sshDirectorySearch: true`。App 对 `GET /servers` 使用 `order=name|recent` 和可选 `q`，按名称、主机和标签字面匹配。过滤先于分页，名称排序的 `after` 为上一页最后一条档案的 ID，最近连接排序继续使用时间和 ID 游标。`PUT /servers/:id` 只接收 `{ editRevision, name, tags }`，对当前名称/标签做条件更新，不会让落后设备恢复已删档案。
- `GET /me` 返回 `connectionHistory: true` 时，App 可用 `GET /servers?order=recent` 按最近连接时间和档案 ID 倒序请求整个目录，下一页沿用响应中的 `nextRecentCursor`。SSH 和 Windows 清单提供可空的 `lastConnectedAtMS`。原有目录路径继续用于查找跳板。
- App 在 SSH Shell 就绪或 Windows 直连、Tunnel 收到首帧后，分别签名调用 `POST /servers/:id/connected` 和 `POST /rdp/:id/connected`。请求只包含当前线路或档案的 `revision`，Worker 复核账户、档案修订和指纹后用服务器时间更新网页共用的记录。Windows Connector 沿用信令房间的桌面就绪事件。
- `GET /data/{rdp,snippets,theme,mobile-shortcuts,known-hosts,ai-config}` 以及按目标的记忆、分享审计、MCP 元数据和活动使用账户资源白名单。各资源保留原有业务约束和可见范围。
- 升级 Worker 后，配对设备可在 `/data/ssh-profiles` 管理 SSH 档案，在 `/data/snippets`、`/data/theme`、`/data/mobile-shortcuts` 同步用户设置。清单中的 `profileRouteEditing: true` 启用新版档案协议，覆盖直连、已保存的跳板与 Tunnel。编辑和删除使用原档案修订。Tunnel Access 凭据可保留、清除或替换，读取档案和复制操作都不会返回保存的 Secret，也不会继承登录秘密。
- 分享使用 `POST /data/servers/:id/shares` 创建，`DELETE /data/shares/:id` 撤销，`DELETE /data/shares/:id/audit` 清理已结束分享的审计。MCP 配置复制和轮换只接收密钥代际 ID，由原账户权限控制。
- MCP 元数据返回 `grantEditing: true` 时，App 可用 `POST /data/mcp/config` 初始化一份账号配置，再用 `PUT /data/mcp/config/grants/:serverId` 保存单台服务器的权限。请求比较 `expectedId` 和该服务器之前的 `expectedScopes`。空的 `scopes` 撤销授权。Access 实例初始化时需提供服务令牌，`PUT /data/mcp/config/access` 核对 `expectedRevision` 后可替换。显式复制配置只交付给已签名的账号设备。
- `mcpTerminalContext: true` 表示设备可签名调用 `POST /data/mcp/context/:serverID` 开启终端文本共享。每次共享只属于一个云 SSH 标签页，服务端返回 `contextID` 与绝对到期时间。App 向同路径加 `/:contextID` 发签名 `PUT` 更新最多 200 行、16,000 字节，按 `DELETE` 停止。外部 MCP 用原有 `session_output` 读取，并重新核对账户、服务器授权与发布设备。快照保留在内存中，30 秒无更新即失效，单次最多 30 分钟。
- App 使用 `GET /data/servers/:id/memory?view=mobile` 分页读取工作历程和知识备忘，凭据值在 Worker 侧剔除。写入使用同资源的 `PUT` 并核对修订。
- 设备一次绑定即可在连接时获取支持的凭据。SSH 使用短时申请并单次兑换。密文在 UserDB 内按临时 P-256 接收公钥、账号、设备、Origin、目标及修订、nonce/期限封装（ECDH/HKDF-SHA-256/AES-GCM）。清单和本机档案均不保存云端连接凭据。已核验的 Windows 直连及 Tunnel 档案使用独立的 `/rdp/:id/connection` 合同。设备解绑不能撤回已交付的远端长效秘密和独立有效的 MCP 密钥。
- 本机档案、显式保存的 SSH 密码和信任记录独立保存，与云端和其他设备无关。完整发布范围以 [全功能清单](06-capability-parity.md) 验收。

### 已保存的 SSH 线路

密码与 `none` 的直连档案继续使用 `cloudssh-mobile-ssh-v1`。新版 Worker 为公钥或多跳档案附加 `routeStatus`，旧客户端仍看到原来的 `status: unsupported`。App 仅在 `routeStatus: ready` 时给 `POST /grants/challenge` 增加 `routeVersion: 2`，随后用原来的 nonce 兑换接口选择 `cloudssh-mobile-ssh-route-v2` 解密。密文内的 `route` 数组按拨号顺序排列，最后一项是所选档案。

每台主机及目标使用原有网页路径对应的已验证指纹。最多三台跳板，跳板、目标、路径指纹及加密凭据共同计算连接修订号。UserDBDO 在加密前核对修订，返回前再次核对整条路径。手机在每一跳完成独立 SSH 握手并核对指纹后才认证，下一跳由当前 SSH 的 `direct-tcpip` 通道连接。

新版清单用 `hostProbe: true` 公布原生指纹探测。签名 `POST /servers/:id/host-probe` 按当前线路修订与一次性 P-256 接收密钥封装 30 秒响应。App 先核对并登录已受信任的上游跳板，随后观察首个未核验节点的公钥。线路已全部核验时，档案菜单可重新探测目标；若它的指纹变更，App 并列显示原有和新指纹。目标连接在 SSH 密钥交换阶段结束。探测密文只含必要的上游凭据或 Tunnel 外层 Access 凭据。

用户独立核对后，设备签名 `PUT /servers/:id/host-pin`，提交线路修订、预期旧指纹与新指纹。Worker 比较整条线路和旧指纹，用与 Web 相同的 `known_hosts` 路径写入，接着 App 刷新清单。原有 Worker 仍可通过 `PUT /servers/:id/trust` 首次核验支持的直连档案。

### SSH 键盘交互认证

设备本机的档案可选用键盘交互认证。已保存密码的云端档案可在本次连接选择键盘交互，目标 SSH 服务器只收到用户当轮提交的回答。跳板继续使用各自配置的认证方式。App 核对当前 SSH 主机指纹后才显示该主机的提示，并按提示配置显示或隐藏输入。空字符串是有效回答，无提示的轮次也需要用户确认。取消或超时结束本次认证。回答只在本次会话中使用，Worker 接口和云档案格式无需升级。协议见 [RFC 4256](https://www.rfc-editor.org/rfc/rfc4256.html)。

使用公钥或密码的档案可为本次连接显式启用双因素，加入键盘交互。默认顺序根据服务器公布的方法选择，两个因素同时可用时先提交已配置的凭据。也可手动选择公钥或密码在前，或者键盘交互在前。客户端只在服务器确认第一因素通过后提交另一因素，两个因素均完成才进入 Shell。本机档案与支持 `jumpServerID` 的云端档案都可在本次连接逐台选择。App 在使用云端选项前核对解密后线路中的档案 ID、端点和认证方式。旧 Worker 提供的云端档案仍可为目标机器选择认证方式。

在 `Tools/SSHKeyboardInterop` 运行 `go build -o /tmp/cloudssh-keyboard-interop .`。返回仓库根目录，以 `CLOUDSSH_TEST_SSH_KBD_FIXTURE=/tmp/cloudssh-keyboard-interop swift run MobileChecks` 验证本机回环中的多轮问答、空回答、取消、上限、跳板和 Tunnel。

### SSH RSA 和主机证书

App 支持 2048 至 8192 位 RSA 密钥和 SHA-2 256/512 签名。可导入 OpenSSH、PKCS#1 和 PKCS#8 私钥，以及已支持的加密 OpenSSH 和 PKCS#8 文件。RSA 用户证书使用匹配的私钥签名。主机 RSA 指纹按 SSH 公钥格式计算。算法定义见 [RFC 8332](https://www.rfc-editor.org/rfc/rfc8332.html)。

连接收到 OpenSSH 主机证书时，App 核对证书用途、有效期、字段编码及签发签名，再用证书中的原始主机公钥比对已存指纹。证书续签或更换签发者时，同一主机公钥继续使用原来的指纹。证书签发签名用于验证完整性，主机的信任仍由用户核对的指纹决定。原始证书字节参与密钥交换。OpenSSH 服务端配置见 [HostCertificate](https://man.openbsd.org/sshd_config#HostCertificate)。

在 macOS 设置 `CLOUDSSH_TEST_OPENSSH=1` 后运行 `swift run MobileChecks`，可验证 RSA 密钥导入和签名、主机证书续签、过期及指纹不匹配。加上 `CLOUDSSH_TEST_SSH_KBD_FIXTURE` 可验证 Go SSH 与含不透明字段和错误签发签名的证书。

### Cloudflare 短期 SSH 用户证书

Access 站点配置 `MOBILE_ACCESS_TEAM` 后，可为符合条件的云端 SSH 档案公布 `sshCaStatus`。App 在内存生成本次连接专用的 P-256 SSH 私钥，调用签名 `POST /servers/:id/ssh-ca` 提交档案修订、SSH 公钥与临时密文接收公钥。Worker 核对 Access 应用断言、人员账号和保存的线路，再向配置的团队签发用户证书。密文只包含证书、已核验指纹以及必要的上游登录或外层 Tunnel Access 凭据。

`profileSSHCAEditing: true` 启用「Cloudflare SSH 证书」档案选项。原生新增、编辑及复制以 `authMethod: cloudflare-ca` 写入，对应的 `credential` 为 `null`。团队由实例配置决定。切换至证书认证会清除该档案此前保存的 SSH 凭据。切回密码或静态密钥认证时需提供匹配的凭据。

App 检查证书签名、有效期和公钥匹配。每跳指纹通过后才认证，实际 SSH 用户名仍由保存档案和远端 OpenSSH 授权配置决定。证书线路支持直连、普通跳板链后的目标和单目标 Tunnel。实网签发与 Connector WebSocket 需在配置了相同 Access 策略的测试实例验收。[Cloudflare 旧版短期证书](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/non-http/short-lived-certificates-legacy/)

### SSH Tunnel 凭据

升级后的 Worker 为对应档案提供 `tunnelHost` 和 `tunnelStatus`，App 以 `routeVersion: 3` 申请所选档案凭据。`cloudssh-mobile-ssh-tunnel-v3` 密文绑定实例、账户、设备、档案、修订、Tunnel 域名和单次申请期限。UserDBDO 只封装该档案的 SSH 登录，以及该档案保存的完整 Tunnel Access Service Token。登录目标沿用 Web 和 App 共用的主机和端口指纹。

App 从手机连接 `wss://<tunnelHost>/`。载体在 SSH 加密后切分二进制消息，每条最多 16 KiB。TLS 通过系统校验，Access 凭据只随该域名的初始握手发送。SSH 会话核对所选档案的指纹，通过后才认证并启用终端和 SFTP。目前 Tunnel 线路使用单目标 WebSocket 传输。

`swift run MobileChecks` 用回环线路验证指纹拒绝、空密码、Shell 二进制往返和 SFTP。额外设置 `CLOUDSSH_TEST_OPENSSH=1` 与 `CLOUDSSH_TEST_SSH_WS_MODULE`（指向本机 Node.js `ws` 模块目录的绝对路径），同一检查会启用短期回环 TLS、严格 WebSocket 和本机 OpenSSH，验证证书和重定向处理。

### Windows Tunnel 凭据

升级后的 Worker 在对应档案中提供 `nativeTunnel: true`。App 只为该档案发送包含 `route: tunnel` 的签名申请。Tunnel 凭据使用 `cloudssh-mobile-rdp-tunnel-v2` 上下文，绑定账户、设备、档案 ID 与修订、线路、Tunnel 主机、Windows 证书指纹、nonce 和期限。密文包含 Windows 登录信息。只有该档案配置了完整 Service Token 时，密文才包含它的 Access Client ID 和 Secret。手机仅向绑定的 Tunnel 主机发送这对服务凭据，并在提交 Windows 登录信息前核对 Windows 证书指纹。直连仍使用原 v1 格式，连接器档案使用独立的连接流程。

### Windows Connector 信令

连接器档案带有 `nativeConnector: true`。连接需要已核对的 Windows 证书指纹、保存的登录信息和当前在线的已绑定 Windows Connector。App 用配对设备签名 `POST /rdp/:id/peer-ticket`，提交档案 `revision` 与临时 P-256 `recipientKey`。响应含 30 秒单次票据和密封的 Windows 登录信息。`cloudssh-mobile-rdp-peer-v1` 上下文绑定 HTTPS Origin、账户、设备、档案 ID 与修订、线路、指纹、票据、nonce 和失效时间。

App 先签名打开 `GET /rdp/:id/peer-session` 的 WSS 升级，协商 `cloudssh-rdp-peer-v2`，再将票据交给已有信令房间。本次连接的活动租约通过 `POST /rdp/:id/peer-renew` 签名刷新。票据和租约只接受同一账户、设备及档案。设备解绑后无法继续续租，Windows Connector 在现有租约期限到达后关闭会话。桌面数据走有序 WebRTC 通道，Windows 登录前核对已保存的证书指纹。

同一账号、档案和实例域名有在线的已绑定 Connector 时，直连和 Tunnel 档案可带可选字段 `nativeConnectorPreferred: true`。App 优先申请 Connector 票据。启动 FreeRDP 前，若服务明确返回 Connector 不可用，或已验证的信令完成应答后未在规定时间内建立数据通道，App 关闭这次 Connector 会话，并重新领取档案原有线路的加密凭据和证书指纹。设备授权、档案修订、证书或协议错误会终止连接。专用 Connector 档案只使用 Connector。

## Access 站点的分享访客

一次性分享链接沿用原来的格式。站点提示 Managed OAuth 时，访客可在系统浏览器通过该站点的 IdP 授权，再确认认领。访问令牌仅随同一实例的认领、终端、恢复和 SFTP 请求发送。分享本身继续用访客设备密钥和原有的权限期限。

### Windows 证书探测

配套 Worker 通过 `nativeCertificateProbe: true` 公布线路支持。Tunnel 的 `POST /rdp/:id/tunnel-probe` 与 `POST /rdp/:id/tunnel-probe-redeem` 单次密封交付目标域名及该档案的外层 Access 凭据。Connector 的 `POST /rdp/:id/peer-probe-ticket` 和 `GET /rdp/:id/peer-probe-session` 使用专用 30 秒票据，连接租约最长 32 秒。探测协商到 TLS 叶证书就关闭连接，全程无需交付 Windows 登录信息。用户需独立核对 SHA-256 后才能保存，探测本身不修改证书记录或连接历史。
