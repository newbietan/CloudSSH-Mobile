# 07｜实施进度与本地验证

本页记录 v1.0.0 开发版。发布前统一在本地模拟器和配套本地服务做回归。当前范围见 [v1.0.0 功能清单](06-capability-parity.md)。

## 当前范围调整

- 本机与云端共用 SSH／Windows 切换组件。服务器列表沿用 Web 的系统品牌图标。本机 SSH 在认证后识别系统，设置中的私密模式隐藏列表地址。
- 本机 Windows 档案直接提供选填密码框，填写的密码随档案保存到设备钥匙串。证书指纹由 App 在首次连接或证书变更时读取，用户核对并确认后即可登录。
- 本机 SSH 档案直接显示密码框。填写后随档案保存，连接时输入的密码在连接成功后保存。删除档案会同时移除密码。
- HTTPS 分享链接仍由浏览器打开。v1.0.0 App 的文件入口统一使用 SFTP，Windows 通过预览入口连接。
- 主题提供普通终端和赛博朋克。App 设置中的 CloudSSH 实例地址可进入 Web，低频管理和完整 Agent 在 Web 操作。
- 云端 SSH 全目录搜索由配套 Worker 按名称或最近连接分页。App 为云端档案变更、Access 登录及主机指纹异常提供恢复入口，原生粘贴和外接键盘粘贴均经过同一确认界面。

## 历史实现与验证

下表包含功能收拢前开发版的记录。

| 工作项 | 当前状态 |
| --- | --- |
| Swift / iOS 工程 | 已建立。SwiftUI 原生列表、编辑、连接、指纹核对、终端、远程文件和实例探测；三语 String Catalog；宣告 iOS 17+。Xcode 27.2 已成功完整构建 arm64 iOS Simulator 和未签名 iPhone App。旧预览已由维护者配对并安装到 iPhone；更新版打包了 `CloudSSH` 显示名称和原生图标，待覆盖安装后按 [首轮真机清单](08-iphone-preview-checklist.md) 验收。 |
| App 界面 | 原生目录区分本机与云端，支持标签搜索、按名称或最近连接排序、复制本机档案与隐藏列表地址。打开终端后可切换、重命名、复制和关闭会话。可回到目录选择其他服务器。 |
| 本机 Windows 目录 | 与本机 SSH 共用列表交互，支持标签搜索、复制、按名称或最近连接排序。每次连接显示首帧后在本机 Keychain 更新连接时间。iOS 模拟器从实际 App 复制旧格式档案并保存标签，通过本地 TLS/NLA 测试桌面验证首帧、排序、重启后的记录和标签搜索。 |
| 云端最近连接 | App 和网页共用 SSH 与 Windows 档案的最近连接时间。SSH Shell 就绪、Windows 收到首帧后才记录。配套 Worker 提供整个 SSH 目录的服务端排序及分页，App 也可按最近连接排列 Windows 档案。 |
| 本机 SSH | 设备 TCP、最多三台跳板机、每跳独立校验指纹、密码含显式空密码、`none`、Ed25519/ECDSA/RSA 私钥及 OpenSSH 用户和主机证书。支持在本机解锁 bcrypt/AES-CTR OpenSSH 和 PBES2/PBKDF2/AES-CBC PKCS#8。键盘交互认证已验证直连、跳板和 Tunnel。双因素支持公钥或密码与键盘交互的两种顺序，由 Go 回环和 iOS 模拟器验证。真实 OpenSSH 验证了公钥部分成功后进入键盘交互、RSA-SHA2-256/512 用户和主机认证，以及证书续签保留原公钥指纹。 |
| 本机数据与启动 | 本机档案、历史连接、片段、主机指纹和用户选择保存的 SSH 密码保存在设备 Keychain。启动时异步读取，修改目标和登录身份时会清除旧密码。 |
| 终端 | 支持横屏、字号和固定 80 列，有界历史可搜索、清空和导出。自定义快捷栏、Theme V4 终端配色和带预览的粘贴可选。活跃 SSH 标签显示从手机到已认证目标的往返延迟，涵盖直连、跳板和 Tunnel。使用现有 SSH 连接发出专用探针，超时时隐藏读数。OSC 52 只在用户主动监听后接受一次文本，并需再次确认写入剪贴板。 |
| SSH 重新连接 | 断开或进入后台后，标签页在内存保留当前终端输出，用户可以手动重连或打开连接设置。云档案每次重新申请凭据。本机档案有可用的凭据时可直接重连，需要密码、私钥或线路已变更时回到连接设置。每次连接重新校验指纹并创建独立的 Shell，之前的输出可单独查看，上一会话的粘贴和片段确认随原会话失效。模拟器从 App 手动断开并重连后，本地测试端点记录了第二次认证和新 Shell，App 显示了上一会话输出入口。 |
| SSH 标签管理 | 长按任意标签可重命名、复制、关闭或关闭其他会话，会话菜单也提供这些操作。批量关闭前显示要保留的标签并请求确认。模拟器从实际 App 建立三个 SSH 会话并验证取消时保留全部连接，确认时仅断开另外两个连接。保留的 SSH 连接继续接收终端按键并提供 SFTP。 |
| 本机 SFTP | 同一 SSH 连接上的独立 SFTP v3 子通道，支持目录浏览、多选、双向传输、进度和取消、安全续传、重名保护、软链接、改名和递归删除。文本支持 UTF-8、GB18030、BOM 和换行保留。覆盖保存使用 OpenSSH POSIX rename 扩展。回环、真实 OpenSSH 和模拟器布局已验证。模拟器从 App 的实际终端打开了远程文件列表，并经本机 OpenSSH SFTP 子系统读取文本和核对内容。 |
| 系统文件导入与导出 | SFTP 和终端文件传输在关闭前提示未保存下载。取消系统导出保留下载，系统确认整批保存后才释放临时副本。在 iOS 模拟器从实际 App 批量下载二进制和文本，分别取消关闭与导出，再保存到「文件」。之后取消一次上传选择，从「文件」重新选取二进制并上传到另一目录。两个导出副本和回传文件均与服务端源文件逐字节一致。第三方文件提供方仍需真机验收。 |
| 终端文件传输 | App 从当前 SSH 终端启动 `trz` 或 `tsz`，通过系统文件选择器和导出处理本机文件。已覆盖 POSIX Shell 中的单文件模式。iOS 模拟器使用生产 Swift 协议实现，在独立测试界面与本机 `trz`/`tsz` 双向传输，各 96,015 字节均逐字节一致。生产 App 的完整传输入口和 tmux 组合仍待模拟器回归。 |
| 设备配对 | 网页本地二维码、相机/相册/同机入口、六位确认、Secure Enclave 签名和逐设备解绑；安装密钥销毁后不能恢复旧授权。Worker/SQLite + Chromium/移动 WebKit 与跨端合同已验，托管 Cloudflare 和真机待联调。 |
| 云端服务器 | 与 Web 共用 UserDBDO，配套 Worker 下可新建、修改、复制和删除直连、跳板与 Tunnel SSH 档案。App 可按线路顺序核对新主机、核对已知主机和更换指纹。探测只向已核验的跳板登录，并在目标密钥交换阶段结束。已核对指纹的线路按档案领取连接密文，可逐台选择跳板的本次认证方式。SSH Tunnel 通过本地 TLS WebSocket 与真实 OpenSSH 验证了指纹、用户证书、分帧和重定向，实网 Cloudflare 环境待验收。 |
| 云端设置与协作 | 片段、主题和快捷键走设备签名及版本检查。一次性 SSH 分享支持创建、撤销、审计和从 App 粘贴链接认领。MCP 支持创建配置、逐服务器编辑权限、配置 Access 服务令牌、查看日志、复制配置和轮换密钥。旧 Worker 可使用原有的配对和只读能力。 |
| MCP 终端上下文 | 当前云 SSH 标签页可主动开启只读共享，复制 `session_output` 参数。App 仅在前台且标签页可见时发布最近终端文本，切换标签、断开或离开前台时停止。Worker 在每次读取时核对服务器上下文权限和配对设备。 |
| 分享访客 SFTP | 配套 Worker 为允许文件操作的分享会话开放设备证明绑定的文件通道。已用隔离 OpenSSH 核对浏览、双向传输、文本编辑和经 SHA-256 验证的上传续传。续传先校验原前缀，整文件与原文件复核通过后使用 POSIX rename 扩展原子替换。连接骤断可能留下隐藏临时文件。已部署实例的真机联调仍待完成。 |
| Windows | App 使用同一 FreeRDP 引擎处理直连、Cloudflare Tunnel 和 Windows Connector。直连真实 Windows 测试机取得 1280×800 首帧。模拟器验证了 Tunnel 转发、Connector 的签名信令和续租，以及 Pion 数据通道双向按序传输各约 2 MiB。另以本地 NLA 桌面端点经 Connector 验证了 1280×800 首帧像素、按键按下与抬起、指针坐标。连接器 RTT、Windows RTT 与首帧耗时独立显示。真机触控、动态分辨率、实网 Tunnel、真实 Windows Connector 和多版本 Windows 仍需验收。 |
| Windows 输入 | 已适配硬件键盘扫描码、屏幕快捷键，以及触控板和鼠标的悬停、右键与滚轮。iOS 模拟器从正式 App 的 Windows 档案接入本地 RDP 桌面，经 TLS 证书校验和 NLA 登录后，服务端确认了 A、↑、Ctrl+A 和屏幕快捷栏 Tab 的按下与释放顺序。原生队列回归检查了积压时为释放事件预留空间，以及组合键完整入队。iPhone 外接键盘、触控板与鼠标实物仍需验收。 |
| Windows 连接恢复 | 等待凭据或桌面时可取消。已连接的桌面可主动断开，线路中断和 App 进入后台有对应提示。用户可从原档案手动重连，本机档案重新输入密码，云档案重新领取该线路的凭据。证书变更或云档案修订冲突时返回目录处理。在 iOS 模拟器从实际 App 验证了取消后关闭握手连接、线路中断、重新进行 TLS/NLA 并取得首帧、切后台断开，以及证书变化后停在重新核对入口。 |
| Windows Connector 回退 | 直连和 Tunnel 档案在已有在线绑定时优先使用 Connector。确认连接器不可用或已收到有效应答但数据通道超时后，App 可在启动 FreeRDP 前关闭该连接并重新领取原线路凭据。在 iOS 模拟器用生产远程桌面界面模拟票据接口返回不可用，本地直连端点确认了 TLS/NLA、首帧和按键收发。设备授权失效、证书未核验和专用 Connector 档案均停在各自提示页。模拟器另以本地 WSS 和 Pion 验证了关闭原因区分与 ICE 超时。配套 Worker 回归覆盖直连和 Tunnel 的账号、域名、修订和票据绑定。 |
| Windows 档案与证书 | 配套 Worker 支持原生云档案增删改、Connector 状态、安装 ZIP 签发及解绑。直连、Tunnel 和 Connector 均可读取实际 TLS 叶证书的 SHA-256。模拟器使用本地 TLS 与 Pion 验证了两条载体线路能在发送登录信息前关闭。用户独立核对后可保存或轮换指纹。安装 ZIP 已用合成归档完成签发和注册联调，真机文件导出和真实 Windows 安装仍需验收。 |
| 云端 Windows 档案复制 | 原生目录可复制线路、地址、标签和登录身份。副本用重新输入的密码新建，单独验证证书及绑定 Connector。模拟器使用生产界面验证了从目录长按复制一个 Tunnel 档案、带入配置、要求新密码并走新建回调。配套 Worker 的设备签名路由回归通过，托管实例仍待联调。 |
| 助手 | App 可用自备的 Responses API 密钥分析用户确认的终端选区或手动输入。每条活动 SSH 会话在内存中保留最近六轮完整问答。用户可选择将最多 24 KiB 的近期问答带入追问，终端选区由每次请求单独确认。断开 SSH 或切换模型、地址或凭据时清除对话。凭据保存在设备钥匙串。 |
| 助手模型配置 | 支持取消模型获取、按名称搜索和选择模型，模型列表为空时保留手动输入。更换 API 地址时清除正在输入的旧密钥，更换地址或密钥会取消请求并清除旧列表。实际 App 在 iOS 模拟器连接本地 HTTPS 服务，验证了取消、同一地址复用保存的密钥、改址后凭据隔离、搜索保存和空列表处理。 |
| CloudSSH 在线接口 | 最低配对版本为 v2.14.0。新增写入路由需要配套 Worker。已接入站点级 Managed OAuth 及短期 SSH CA。OAuth 客户端使用本地模拟授权服务验证，SSH 证书通过真实 OpenSSH 回环。包含系统文件导出修复的开发签名版已在 iPhone 15 Pro 安装并启动，已有测试实例上的 Access、配对及 SideStore 联调待验收。 |

iOS 图标以 [CloudSSH 渐变云端终端 SVG](../artwork/CloudSSH-AppIcon.svg) 为设计源，构建直接使用 `Assets.xcassets/AppIcon.appiconset` 中的 1024×1024、不透明 sRGB PNG；圆角由 iOS 应用，不预切圆角、不在构建时生成图片。

SSH 引擎使用本地固定的 SwiftNIO SSH 源码。RFC 4256 客户端扩展沿用原有主机校验、跳板、Tunnel 和 SFTP 通道。源码修订、修改说明与许可证见 [依赖声明](../Vendor/swift-nio-ssh/NOTICE)。

## 可直接在 macOS 运行

在 `CloudSSH-Mobile/` 下：

```sh
swift run --only-use-versions-from-resolved-file MobileChecks
```

包括地址/信任存储格式、终端宽度/字号计算与字节过滤、实例能力、二维码、签名、安装密钥及 SSH/RDP 密文合同，以及一次性回环 SSH/SFTP 测试服务（仅监听 `127.0.0.1` 的临时端口，不调用真实 Shell，不读取或修改系统 SSH 配置）。覆盖指纹在认证前阻断、认证方式不降级、实际列数的首次 PTY 和单次 `window-change`、分片 SFTP、目录上限、文件大小核对、取消和错误关闭不影响 Shell。

`CLOUDSSH_TEST_OPENSSH=1 swift run --only-use-versions-from-resolved-file MobileChecks` 加跑隔离 OpenSSH。终端内文件传输可用 [trzsz 互操作检查](../Tools/TrzszInterop/README.md) 验证，并在 [原生 RDP 构建说明](../iOS/RDP/README.md) 中查看 Windows 协议检查和打包方法。

完成 arm64 模拟器构建后，`bash iOS/Checks/check-viewport.sh` 验证真实 UIKit 画布的 80 列、缩放后的应用光标/鼠标模式、中文字符、横向滑条和启动资源。`bash iOS/Checks/check-workspace.sh` 在临时 iPhone 模拟器中用离线样例渲染同一 SwiftUI 视图，检查来源/协议隔离、连接和加载文字的居中位置，以及深浅色与大字号。可设 `CLOUDSSH_WORKSPACE_SCREENSHOTS` 保留测试截图。两个脚本只创建和回收自己的模拟器。未签名模拟器启动可进入受保护存储重试页；模拟器不能代替已签名 iPhone 的 Keychain、Secure Enclave、实际冷启动和触控验收。

## 用完整 Xcode 启动 iPhone 工程

1. 安装或选用完整 Xcode；归档使用 [CI 固定的 Xcode 与依赖](10-ios-release.md)。只装 Command Line Tools 不够。SwiftTerm 打包着色器需要 Xcode 的 Metal Toolchain（Xcode → Settings → Components，或 `xcodebuild -downloadComponent MetalToolchain`）；这是编译组件，不是 iOS 模拟器运行时。
2. 打开 `iOS/CloudSSHMobile.xcodeproj`，方案 `CloudSSHMobile`。依赖已锁定；SwiftTerm 使用构建插件，先核对来源与锁定版本，再按 Xcode 提示审查/授权。不全局跳过插件检查。
3. 先选择 iPhone Simulator；若没有可用设备，在 Xcode → Settings → Components 下载 iOS 运行时。用 Xcode 调试真机可在仅本地的 `iOS/LocalSigning.xcconfig` 设置 `DEVELOPMENT_TEAM`；若换成自己可签名的开发 Bundle ID，不代表能覆盖 SideStore 安装或接收固定的云端同机回调。预览分发按 [SideStore 说明](11-ios-sideload.md)。使用专用 SSH 测试机，先核对管理员提供的 ED25519/ECDSA 指纹，再重连。连接内网时检查 iOS 局域网权限。无需 CloudSSH 实例即可验证本机连接。
4. 已连接 SSH 后点「远程文件」：验证主目录、上级、一个目录软链接与空文件；分别测试下载取消、系统导出取消/保存，比较导出文件字节。文件子通道退出之后终端应仍可输入；切后台、断开或重进连接时应清理未完成下载。下载完成核对 SFTP 读到的字节与已知大小、可用的远端修改时间，不宣称校验远端文件内容哈希或生成远端快照。
5. 云端 Demo 另按 [云端试用清单](09-cloud-demo.md) 升级选定测试实例，用已有 Web 账号生成二维码，再验证多设备、本人目录、冲突、重装重新扫码、直连和解绑。不要配置 ATS 例外、接受任意 TLS 证书或放宽站点 Access。

## 下一批工作

1. 使用本地 Xcode 模拟器完善 SSH、多会话、系统文件导入导出和终端传输的运行回归，覆盖前后台切换、终端输入和连接异常。
2. 使用本地服务补齐云端目录、设备撤销、Access 登录续期和短期 SSH 证书等配套合同验证，并记录模拟器可运行的路径。
3. 核对 SSH Tunnel、Windows 各线路及连接器的本地互操作。按 [实施计划](05-delivery-and-qa.md) 和 [对齐清单](06-capability-parity.md) 记录已覆盖场景和未覆盖的实网或硬件行为。
