# 10｜iOS Beta 发布规范

CloudSSH 的 iPhone 预览从独立的公开原生仓库 [`newbietan/CloudSSH-Mobile`](https://github.com/newbietan/CloudSSH-Mobile) 发布，不使用 TestFlight、付费开发者账号或项目方的签名证书。按 Termoso 的侧载模式分发**未签名的 iPhone IPA**，由用户用自己的 Apple 账号通过 SideStore 重签。不要在 [Worker / Windows Connector 仓库](https://github.com/newbietan/CloudSSH) 建 iOS Release，也不改动它的 Latest 或部署流程。

## 构建约定

| 项目 | 约定 |
| --- | --- |
| 工程 / 共享 Scheme | [`iOS/CloudSSHMobile.xcodeproj`](../iOS/CloudSSHMobile.xcodeproj) / `CloudSSHMobile`，`Release`，`generic/platform=iOS` |
| CI 工具链 | GitHub-hosted `macos-26`（arm64）、Xcode **26.6（17F113）**、同版本的 Metal Toolchain；不自动回退到其他 Xcode |
| 应用标识 | `org.cloudssh.mobile.development` 固定不变，同机绑定回调也使用它；SideStore 重签后的实际标识和钥匙串访问组以真机为准 |
| 版本 | 在 [`iOS/Development.xcconfig`](../iOS/Development.xcconfig) 提交 `MARKETING_VERSION`（`X.Y.Z`）和递增的 `CURRENT_PROJECT_VERSION`；首个候选为 `0.1.0` / `1`，tag 为 `ios-v0.1.0`，不在 tag 上加 `-beta` |
| 最低系统 / Worker | 工程声明 **iPhone / iOS 17.0+**，不等于已实测兼容。本机 SSH 不需要 Worker；云功能最低需要 [CloudSSH Worker v2.14.0 (`6b52926`)](https://github.com/newbietan/CloudSSH/commit/6b5292668cb2590185fbb9854a78d7e885f81590) 和 `v5` 迁移，正式记录实际验收过的 Worker 版本。 |
| 依赖和签名 | 同时提交根目录和 Xcode workspace 内的两个 `Package.resolved`；固定到兼容工具链的版本。当前无扩展或额外 entitlement，CI 不签名。若依赖、框架、权限或隐私声明变化，先审计并调整校验和真机矩阵。 |

两个锁文件必须同步；例如当前将 `swift-collections` 锁在与发行工具链兼容的 `1.7.1`，不要在较新的 Xcode 上解析后只提交其中一份。升级锁文件或 Xcode 前，用发行 runner 重新试跑。

准备完整 Xcode（不是仅 Command Line Tools）。SwiftTerm 需要 Metal Toolchain（Xcode → Settings → Components，或 `xcodebuild -downloadComponent MetalToolchain`）。在 Xcode 中先审阅并信任锁定版本的 SwiftTerm 构建插件；只有隔离的 CI 对单次 archive 跳过交互验证。项目不提交个人 Apple Team；如需在 Xcode 运行 Debug，可在仅本地的 `iOS/LocalSigning.xcconfig` 设置 `DEVELOPMENT_TEAM`。Release 不读取该文件。

在干净检出中复现（只构建，不发布；输出目录不可复用来覆盖同名资产）：

```bash
export DEVELOPER_DIR=/Applications/Xcode_26.6.app/Contents/Developer
xcodebuild -list -project iOS/CloudSSHMobile.xcodeproj
swift run --only-use-versions-from-resolved-file MobileChecks
scripts/build-ios-ipa.sh dist-ios/0.1.0
python3 scripts/ios_release.py generate newbietan/CloudSSH-Mobile ios-v0.1.0 dist-ios/0.1.0
python3 scripts/ios_release.py verify newbietan/CloudSSH-Mobile ios-v0.1.0 dist-ios/0.1.0
```

打包脚本验证单一 `Payload/*.app`、arm64、Mach-O 的 iOS 真机平台、最低系统、Bundle ID 与版本号，记录动态链接依赖；拒绝 App 签名、描述文件、扩展和未审计的二进制。Xcode 内嵌的 `libswiftCompatibilitySpan.dylib` 单独校验真机架构、平台和权限，随 App 一起参加重签和验收。许可证及依赖声明随 App 分发。相机、局域网等隐私描述、版本、最低 iOS、大小和 SHA-256 从最终 IPA 生成。不要上传 `.xcarchive` 或模拟器 `.app`，不要提交 IPA、Apple 账号、证书、配对文件、SSH 密钥、生产 token 或二维码，也不要在日志/Release 上传含这些信息的文件。不得为侧载放宽 SSH 主机核对或降低钥匙串保护。

## 试跑 → 草稿 → 人工公开

1. **试跑：** `main`、PR 和 `workflow_dispatch` 只跑检查并上传候选 GitHub Actions artifact，不创建 Release，无写权限。测试者可下载解包，在 SideStore 手动导入 IPA；不要订阅试跑里的候选 JSON。记录源 commit 和 Xcode 版本。
2. **准备 tag：** 审核并将版本、锁文件和 `docs/releases/ios-vX.Y.Z.md` 的说明合入 `main`。确认版本和构建号未用过，仅给审核过的 `main` 提交打 tag 并推送，例如 `git tag -a ios-v0.1.0 -m 'CloudSSH iOS 0.1.0 Beta'`，然后 `git push origin ios-v0.1.0`。不要移动、重打或删掉已进入发行流程的 tag。
3. **只建草稿：** 同一 tag 串行执行。构建 job 只读；只有正式 tag 的草稿 job 有 Release 写权限，它不检出源码，只接收本次构建的唯一 artifact。CI 拒绝覆盖任何现存 Release；如草稿不完整，核对同一运行的产物和校验再补齐，不能换包。草稿正文含源码 commit、工具链和构建日志。附件必须恰好为：
   - `CloudSSH-iOS-0.1.0-unsigned.ipa`：最终未签名的真机包；
   - `cloudssh-altstore.json`：SideStore 图标、权限和版本元数据；IPA 链接指向**具体 tag**，图标也固定到该 tag；
   - `SHA256SUMS.txt`：重签前 IPA 的 SHA-256。
4. **人工验收和公开：** 用草稿的原始 IPA 完成下列验收，并在 Release Notes 填写 iOS、SideStore、Worker 实测版本、结果和限制。只有验收通过才在 GitHub UI 公开；不要勾选 *pre-release*，并将该 Release 设为 *Latest*。标题和正文仍叫 Beta / 开发预览：GitHub 的 *pre-release* 会使固定 `latest` 更新源跳过它。未验收时草稿和附件不对外，固定源返回 404 属预期。
5. **匿名验证：** 公开后执行 `python3 scripts/ios_release.py verify-public newbietan/CloudSSH-Mobile ios-v0.1.0`。它匿名下载固定源、指向该 tag 的 IPA、校验文件和图标，核对 URL、版本、大小与 SHA-256。另用真实 SideStore 添加固定源并测一次更新。初版只列一个版本；以后保留旧包兼容性时，按 [AltStore 格式](https://faq.altstore.io/developers/updating-apps) 新版在前，并更新校验脚本。

固定订阅地址：<https://github.com/newbietan/CloudSSH-Mobile/releases/latest/download/cloudssh-altstore.json>。

## 公开 Beta 前必须完成的验收

只用专用 HTTPS Worker 测试实例、低权限 SSH 测试账号、非敏感文件。此表不能用自动化构建日志替代。

- [ ] 外部测试者用 **Windows + 免费 Apple 账号**，不装 Xcode，用 SideStore 重签草稿 IPA，首次安装并打开。
- [ ] 在 iPhone 可达的测试机上核对主机指纹，使用直连 SSH 终端，SFTP 上传并下载一个小文件，核对字节。不支持的配置有明确提示。**当前仅能下载，上传缺失是公开阻塞项。**
- [ ] 在指定 Worker 上完成绑定、过期二维码重新生成、逐设备撤销；旧授权失去后续 Worker 访问，其他设备正常。本机档案、已交付的 SSH 私钥和服务器端凭据不会因此自动失效，需要时从服务器侧撤销或轮换。
- [ ] 手动续签后仍能打开，配对和本机凭据保留；同一侧载工具、同一 Apple 账号至少测一次覆盖更新，不删 App、不丢凭据。没有前一公开版时可用同 Bundle ID 的较低版本内部候选作起点。
- [ ] 在最低支持 iOS 或能取得的最接近设备上测试；在说明里明确实际测试版本与未测兼容性。保留原始包的安装和校验结果，不上传账号、凭据或二维码。
- [ ] 草稿三件附件核对通过，安装说明和实际最低 Worker 写明；公开后匿名验证固定源、图标和 IPA，再用 SideStore 实测订阅更新。

这一切片不支持站点级 Cloudflare Access；Windows 档案只读，不提供原生 RDP。当前验证情况和已知限制见 [首版说明](releases/ios-v0.1.0.md) 与 [安装指南](11-ios-sideload.md)。

发布后若发现包错误，停止推荐该版。修复必须启用**新版本、新构建号、新 tag**，不能替换同名 IPA；若已有前一已验收版本，可临时将其恢复为 Latest，但不承诺自动或无损降级。

参考：[Termoso iOS 侧载](https://github.com/termoso/termoso/blob/v0.9.0/docs/IOS_SIDELOAD.md) · [AltStore 源格式](https://faq.altstore.io/developers/make-a-source) · [Apple Personal Team](https://developer.apple.com/help/account/basics/about-your-developer-account)。
