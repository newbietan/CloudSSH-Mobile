# CloudSSH｜本机直连优先的移动客户端

**状态：iPhone 开发预览。** 旧版本的本机 SSH 和 SFTP 下载已在 iPhone 验收；当前候选接通网页扫码绑定、逐设备撤销、云档案读取及名称/标签同步，仍待 SideStore 真机验收。功能对齐基线为 CloudSSH `2.13.2`（`f0e4afe`）；云端配对需要 [CloudSSH Worker v2.14.0](https://github.com/newbietan/CloudSSH/commit/6b5292668cb2590185fbb9854a78d7e885f81590) 和 `v5` 迁移。

## 下载与安装

从 [CloudSSH-Mobile Releases](https://github.com/newbietan/CloudSSH-Mobile/releases) 获取通过验收的 iPhone Beta（工程最低 iOS 17.0）。我们提供未签名 IPA，用户用自己的免费 Apple 账号在 SideStore 重签，不需要 Xcode、TestFlight 或付费开发者账号。暂无公开版时，候选只放 CI artifact 和草稿，不进入 SideStore 订阅源。

- [SideStore 安装、更新与续签](docs/11-ios-sideload.md)
- [构建、草稿发布与真机验收](docs/10-ios-release.md)

当前实现本机直连 SSH、SFTP 浏览与下载，不支持 SFTP 上传、原生 RDP 或站点级 Cloudflare Access。更多能力是路线目标，不是当前 Beta 的功能。

## 核心决策

| 问题 | 新方案 |
| --- | --- |
| 手机怎么连自己的服务器？ | **默认由手机执行连接。** 公网、局域网、VPN、跳板和已配置的 Tunnel 由端侧发起，SSH 终端、SFTP、终端内传输都不绕 CloudSSH Worker。不通时说明原因，不暗中改走中继。RDP 也优先采用手机可用的直连、Tunnel 或已配置的 WebRTC 连接器。 |
| CloudSSH 还负责什么？ | 保留原有网页登录，给 App 通过一次性二维码绑定设备；绑定后允许访问同账号的服务器/主题/片段等，连接时自动取得需要的凭据；一次性分享、审计、外部 MCP、Windows 连接器信令和 Agent 后台记忆继续由服务端负责。 |
| 怎样读取保存的凭据？ | **绑定时一次授权，连接不重复确认。** 连接对应档案时再加密交付所需的保存凭据，不放进列表或持久缓存。未绑定也能使用本机档案，并选择在本机钥匙串保存密码。 |
| 什么叫首版完整？ | iOS 先做。开发分阶段，可先有内部技术预览；首个宣称完整的 iOS 版本，以 [功能对齐清单](docs/06-capability-parity.md) 逐项验收，不能只做 SSH/SFTP 就算完成。体验可按原生交互重新设计，不要求照搬网页。 |
| Android 如何接续？ | 复用协议、测试向量和通过兼容性验证的底层库；UI、扫码与设备密钥、系统文件与权限按平台设计，不为 UI 复用牺牲终端/桌面体验。 |

## 文档

1. [立项书：目标、范围、优先级和成功条件](docs/01-product-brief.md)
2. [技术架构：网络路径、本机引擎与云端边界](docs/02-architecture.md)
3. [账号与凭据协议：设备绑定、签名和撤销](docs/03-mobile-api.md)
4. [iPhone 交互方案：服务器、终端、文件、桌面与协作](docs/04-ux.md)
5. [实施与验收：可行性验证、里程碑和发布门槛](docs/05-delivery-and-qa.md)
6. [功能对齐清单：本地执行、云同步、服务端能力](docs/06-capability-parity.md)
7. [当前实施进度、运行方法和下一批工作](docs/07-implementation.md)
8. [iPhone 预览：首轮本机真机测试清单](docs/08-iphone-preview-checklist.md)
9. [云端 Demo：试用和验收](docs/09-cloud-demo.md)

在此目录运行 `swift run --only-use-versions-from-resolved-file MobileChecks`，可在 macOS 验证本机 SSH/SFTP、指纹拦截、实例探测及设备配对的跨端合同。iPhone 工程是 [`iOS/CloudSSHMobile.xcodeproj`](iOS/CloudSSHMobile.xcodeproj)。用升级过且已设置 GitHub 或管理员密码登录的 Cloudflare 实例可试用云端 Demo，无需新增部署变量。本机 SSH 不依赖账号或 Worker。

## 许可证

[Apache-2.0](LICENSE) · [项目署名与第三方声明](NOTICE)
