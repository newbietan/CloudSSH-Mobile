CloudSSH 原生 iPhone 开发预览，不是功能完整版本。附件为未签名 arm64 真机 IPA；用自己的免费 Apple 账号通过 SideStore 重签并定期续签，不需要 Xcode 或 TestFlight。

- **最低系统（编译目标）：** iPhone，iOS 17.0+；尚无该包在最低系统上的验收结果。
- **云端配对最低要求：** [CloudSSH Worker v2.14.0 (`6b52926`)](https://github.com/newbietan/CloudSSH/commit/6b5292668cb2590185fbb9854a78d7e885f81590) 及 `v5` 迁移，HTTPS 并启用 GitHub 或管理员密码登录。代码支持该接口，当前候选尚未通过托管 Worker + 真机联合验收。本机直连不依赖 Worker。
- **当前范围：** iPhone 可达的 SSH 主机（密码或显式 `none`），独立指纹核对、终端、SFTP 浏览/下载/导出；云端设备绑定、撤销、同账号档案和片段读取，SSH 名称与标签编辑。Windows 档案只读，**不是原生 RDP**。
- **已知限制：** 不支持 SFTP 上传、编辑、续传，不支持站点级 Cloudflare Access；私钥登录、跳板、Tunnel 及更广的 OpenSSH 兼容性未纳入本候选。不能用回环测试、模拟器或 archive 成功代替 iPhone 上的续签、更新或凭据保留验证。

[安装与续签](https://github.com/newbietan/CloudSSH-Mobile/blob/ios-v0.1.0/docs/11-ios-sideload.md) · [发布/验收清单](https://github.com/newbietan/CloudSSH-Mobile/blob/ios-v0.1.0/docs/10-ios-release.md)

**公开验收状态：未通过。** 当前缺少 SFTP 上传，且未完成 Windows + 免费 Apple 账号的真机首装、Worker 联调、续签和覆盖更新。此候选只能留作草稿和内部测试。若修复需要换包，发布新版本、构建号和 tag，不能替换此 IPA。
