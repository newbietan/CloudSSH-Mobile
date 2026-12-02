# 07｜实施进度与本地验证

本轮是云端扫码绑定、同步与已保存档案直连 Demo，不是功能完整的 iOS 版本。设计和验收仍以 [全功能清单](06-capability-parity.md) 为目标。

| 工作项 | 当前状态 |
| --- | --- |
| Swift / iOS 工程 | 已建立。SwiftUI 原生列表、编辑、连接、指纹核对、终端、远程文件和实例探测；三语 String Catalog；宣告 iOS 17+。Xcode 27.2 已成功完整构建 arm64 iOS Simulator 和未签名 iPhone App。旧预览已由维护者配对并安装到 iPhone；更新版打包了 `CloudSSH` 显示名称和原生图标，待覆盖安装后按 [首轮真机清单](08-iphone-preview-checklist.md) 验收。 |
| App 界面 | 顶部区分本地/云端，云端独立切换 SSH 与只读 Windows 档案。新版 iOS 使用原生玻璃导航、搜索与操作按钮，旧版保留原生回退；连接、凭据进度、配对和文件下载操作居中。仅改变展示和导航，不改变存储、凭据交付、连接或 Workers 接口。 |
| 本机 SSH | SwiftNIO SSH 试作：设备 TCP、不经过 Worker，密码（含显式空密码）和显式 `none`，Ed25519/ECDSA 原始主机密钥，独立核对首次/变更指纹，PTY / Shell 确认后才接受输入。只做当前会话，不自动恢复。使用本机回环 SSH 测试服务做验证，不等同 OpenSSH 互操作或 iPhone 真机。 |
| 本机数据与启动 | 本机档案、按 host/port 区分的信任记录及用户选择保存的密码仍在 `ThisDeviceOnly` Keychain。系统静态启动资源与 App 同色同标志；首屏读取不阻塞主线程、不等云端，无强制动画时长，更改目标或身份后不继承旧密码。 |
| 终端 | SwiftTerm 测量后才请求 PTY；支持横屏、本机 11–20pt 字号（菜单或双指释放时提交）和当前终端可选的固定 80 列。横向位置只作用于本机画布；远端鼠标模式/选区可用分离滑条或菜单。保留有界输出与控制串过滤；`trzsz`、OSC 52、多会话、真机 IME 与长会话的全部场景尚未验收。 |
| 本机 SFTP | 已接入同一 SSH 连接的独立 **SFTP v3 子通道**：从远端主目录开始浏览、打开目录与软链接、下载点选的普通文件、取消、通过 iOS「文件」导出已下载文件。下载逐块写入应用私有临时文件，最多 100 MiB；取消/失败不导出半文件。单文件串行，未实现上传、编辑、续传或远端删除。回环已验证，系统文件选择器和真 OpenSSH 尚待验收。 |
| 设备配对 | 网页本地二维码、相机/相册/同机入口、六位确认、Secure Enclave 签名和逐设备解绑；安装密钥销毁后不能恢复旧授权。Worker/SQLite + Chromium/移动 WebKit 与跨端合同已验，托管 Cloudflare 和真机待联调。 |
| 云端服务器 | iPhone 从原 UserDBDO 读取本人 SSH/Windows 档案与命令片段；SSH 名称/标签支持版本冲突检查。已核对指纹的直连密码/`none` 自动领取单目标密文，然后原生 SSH/SFTP；Windows 已有密文合同，桌面引擎尚未接通。 |
| CloudSSH 在线接口 | 升级后已有 GitHub 或管理员密码登录的实例默认可绑定，无需新增变量或逐台授权。账户数据白名单与原 Web 独立，不新增 SSH 中继。Cloudflare Access 暂不支持；所需 Worker 源码最低为 v2.14.0，托管 Cloudflare 和该 iOS 候选的真机联合验收尚未完成。 |

iOS 图标以 [CloudSSH 渐变云端终端 SVG](../artwork/CloudSSH-AppIcon.svg) 为设计源，构建直接使用 `Assets.xcassets/AppIcon.appiconset` 中的 1024×1024、不透明 sRGB PNG；圆角由 iOS 应用，不预切圆角、不在构建时生成图片。

SwiftNIO SSH 是此切片的候选引擎，**不是全量依赖决策**。公网、私网、IPv6、OpenSSH、跨端底层构建、完整公/私钥及证书、交互认证、跳板与 Tunnel、自定义承载等仍按 [架构验证](02-architecture.md) 做选型。不要降低服务器算法要求或绕过主机验证，只为让预览连通。

## 可直接在 macOS 运行

在 `CloudSSH-Mobile/` 下：

```sh
swift run --only-use-versions-from-resolved-file MobileChecks
```

包括地址/信任存储格式、终端宽度/字号计算与字节过滤、实例能力、二维码、签名、安装密钥及 SSH/RDP 密文合同，以及一次性回环 SSH/SFTP 测试服务（仅监听 `127.0.0.1` 的临时端口，不调用真实 Shell，不读取或修改系统 SSH 配置）。覆盖指纹在认证前阻断、认证方式不降级、实际列数的首次 PTY 和单次 `window-change`、分片 SFTP、目录上限、文件大小核对、取消和错误关闭不影响 Shell。

完成 arm64 模拟器构建后，`bash iOS/Checks/check-viewport.sh` 验证真实 UIKit 画布的 80 列、缩放后的应用光标/鼠标模式、中文字符、横向滑条和启动资源。`bash iOS/Checks/check-workspace.sh` 在临时 iPhone 模拟器中用离线样例渲染同一 SwiftUI 视图，检查来源/协议隔离、连接和加载文字的居中位置，以及深浅色与大字号。可设 `CLOUDSSH_WORKSPACE_SCREENSHOTS` 保留测试截图。两个脚本只创建和回收自己的模拟器。未签名模拟器启动可进入受保护存储重试页；模拟器不能代替已签名 iPhone 的 Keychain、Secure Enclave、实际冷启动和触控验收。

## 用完整 Xcode 启动 iPhone 工程

1. 安装或选用完整 Xcode；归档使用 [CI 固定的 Xcode 与依赖](10-ios-release.md)。只装 Command Line Tools 不够。SwiftTerm 打包着色器需要 Xcode 的 Metal Toolchain（Xcode → Settings → Components，或 `xcodebuild -downloadComponent MetalToolchain`）；这是编译组件，不是 iOS 模拟器运行时。
2. 打开 `iOS/CloudSSHMobile.xcodeproj`，方案 `CloudSSHMobile`。依赖已锁定；SwiftTerm 使用构建插件，先核对来源与锁定版本，再按 Xcode 提示审查/授权。不全局跳过插件检查。
3. 先选择 iPhone Simulator；若没有可用设备，在 Xcode → Settings → Components 下载 iOS 运行时。用 Xcode 调试真机可在仅本地的 `iOS/LocalSigning.xcconfig` 设置 `DEVELOPMENT_TEAM`；若换成自己可签名的开发 Bundle ID，不代表能覆盖 SideStore 安装或接收固定的云端同机回调。预览分发按 [SideStore 说明](11-ios-sideload.md)。使用专用 SSH 测试机，先核对管理员提供的 ED25519/ECDSA 指纹，再重连。连接内网时检查 iOS 局域网权限。无需 CloudSSH 实例即可验证本机连接。
4. 已连接 SSH 后点「远程文件」：验证主目录、上级、一个目录软链接与空文件；分别测试下载取消、系统导出取消/保存，比较导出文件字节。文件子通道退出之后终端应仍可输入；切后台、断开或重进连接时应清理未完成下载。下载完成核对 SFTP 读到的字节与已知大小、可用的远端修改时间，不宣称校验远端文件内容哈希或生成远端快照。
5. 云端 Demo 另按 [云端试用清单](09-cloud-demo.md) 升级选定测试实例，用已有 Web 账号生成二维码，再验证多设备、本人目录、冲突、重装重新扫码、直连和解绑。不要配置 ATS 例外、接受任意 TLS 证书或放宽站点 Access。

## 下一批工作

1. **真实设备验收**：构建 / 真机安装，SSH/SFTP 与 OpenSSH 互操作；测 LAN/VPN、系统文件导出、前后台、Xcode 弱网、SwiftTerm 安全边界和中文 IME / 硬件键盘。SDK 构建不能替代这些运行验证。
2. **云端真机联调**：验证相机/相册/同机入口、Secure Enclave、Wi-Fi 与蜂窝、删除重装、逐设备解绑、真实目录和带指纹直连。Cloudflare Access、其余档案和信任管理仍需独立实施。
3. 余下的 SSH 兼容、SFTP 全操作、`trzsz`、RDP、Agent、MCP、分享，继续按 [实施计划](05-delivery-and-qa.md) 和 [对齐清单](06-capability-parity.md) 验收，不宣称预览已具备这些能力。
