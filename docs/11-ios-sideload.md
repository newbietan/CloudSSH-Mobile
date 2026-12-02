# 11｜在 iPhone 上侧载 CloudSSH

此渠道是开发预览，不是 App Store 或 TestFlight。仓库里的 Release 资产在验收通过前保持草稿；如果 [公开 Releases](https://github.com/newbietan/CloudSSH-Mobile/releases) 还没有 iOS 版，请等待，不要使用来路不明的 IPA。

1. **首次需要电脑，但不需要 Xcode。** 按 [SideStore 官方安装教程](https://docs.sidestore.io/docs/installation/install)，用 iLoader 安装、配对，按系统提示启用开发者模式，配置 LocalDevVPN。只用自己的 Apple 账号；CloudSSH 不需要也不收集 Apple 账号密码或 SideStore 设备配对文件。若无法安装所需工具，考虑按 [AltStore Classic 官方说明](https://faq.altstore.io/altstore-classic/your-altstore) 手动导入，或先使用 CloudSSH 网页。
2. 在 SideStore → Sources 添加以下固定地址，选 CloudSSH → Install：

   ```text
   https://github.com/newbietan/CloudSSH-Mobile/releases/latest/download/cloudssh-altstore.json
   ```

   也可从官方 Release 下载 `CloudSSH-iOS-*-unsigned.ipa`，连同 `SHA256SUMS.txt` 校验原始文件后在 SideStore 手动导入。macOS / Linux 在同一目录执行 `shasum -a 256 -c SHA256SUMS.txt`（或 `sha256sum -c SHA256SUMS.txt`）；Windows PowerShell 用 `Get-FileHash -Algorithm SHA256 .\CloudSSH-iOS-0.1.0-unsigned.ipa` 对照文本。**未签名 IPA 不能直接点装**，SHA-256 校验的是重签前文件。
3. 本机 SSH 不需要 CloudSSH 账号。要绑定云端，从你自己的 CloudSSH 网页生成短时设备绑定二维码，用 App 扫描并在网页确认六位代码。云功能要求 Worker **v2.14.0 / `v5` 迁移**及支持的登录方式，首版不支持站点级 Cloudflare Access。CloudSSH 绑定不是 iLoader 的侧载设备配对。
4. **免费签名有效期为 7 天。** 在 SideStore 的 My Apps 查看剩余时间，必要时点 Refresh All；保持 SideStore 自身签名有效。安装、更新、刷新按官方教程开启 LocalDevVPN 并保持 Wi-Fi，不要假定自动刷新一定成功。到期 App 可能打不开，先按官方教程恢复，不要先删除 App，以免丢失资料。
5. **更新不是续签。** 更新是安装新版 IPA；续签只延长现有版本的有效期。用同一侧载工具、同一 Apple 账号、同一安装标识覆盖更新。加入更新源不会像 App Store 一样自动安装更新。

**排错：** 下载成功但装不上，先检查是否已用 SideStore 重签、开发者模式、SideStore 自身签名、LocalDevVPN/Wi-Fi、侧载槽位和 iOS 版本。能打开但绑定失败，先重新生成 CloudSSH 二维码，再核对 Worker 版本和网络；不要关闭主机指纹校验或尝试绕过 Cloudflare Access。若覆盖更新后本机凭据不可用，停止测试并保留旧安装和诊断信息；报告版本与步骤，不附密码、私钥、配对文件、令牌或二维码。
