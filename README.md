# CloudSSH｜本机直连优先的移动客户端

**CloudSSH iOS v1.0.0** 支持本机 SSH、SFTP 和已配对的 CloudSSH 云端目录。基础配对需要 CloudSSH Worker v2.14.0 和 `v5` 迁移。云端 SSH 全目录搜索及最近连接同步需要 v2.14.2。[v1.0.0 说明](docs/releases/ios-v1.0.0.md)记录功能与配套要求。

## 下载与安装

已公开的 iPhone 版本可从 [CloudSSH-Mobile Releases](https://github.com/newbietan/CloudSSH-Mobile/releases) 获取。工程最低支持 iOS 17.0。用自己的 Apple 账号在 SideStore 重签未签名 IPA，即可侧载。验收中的候选通过 CI 产物和 GitHub 草稿提供。

- [SideStore 安装、更新与续签](docs/11-ios-sideload.md)
- [构建、草稿发布与真机验收](docs/10-ios-release.md)

SSH 支持多会话、最多三跳、键盘交互、RSA-SHA2、OpenSSH 用户和主机证书。SFTP 支持双向传输和文件编辑。App 提供命令片段、两套终端主题和快捷键。原生 RDP 通过 Windows 预览入口提供。云端档案写入、Tunnel 和 Windows Connector 取决于实例的 Worker 能力。

## 核心决策

| 问题 | 新方案 |
| --- | --- |
| 手机怎么连自己的服务器？ | **默认由手机执行连接。** 公网、局域网、VPN、跳板和已配置的 Tunnel 由端侧发起，SSH 终端与 SFTP 由手机连接目标。连接中断时提供原因和恢复入口。RDP 也优先采用手机可用的直连、Tunnel 或已配置的 WebRTC 连接器。 |
| CloudSSH 还负责什么？ | 保留原有网页登录，给 App 通过一次性二维码绑定设备；绑定后允许访问同账号的服务器和片段等，连接时自动取得需要的凭据；一次性 SSH 分享、审计、MCP、Connector 安装和完整 Agent 通过 Web 使用。 |
| 怎样读取保存的凭据？ | **绑定时一次授权。** 云端凭据在连接对应档案时加密交付。本机档案可在未绑定时使用，已填写的密码随档案保存到设备钥匙串。 |
| 什么叫首版完整？ | 以 [已确认的 v1.0.0 功能范围](docs/06-capability-parity.md) 为准，集中验证配对、目录、SSH、终端、SFTP 和失败恢复。 |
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
