# iOS 原生 RDP

`CloudSSHRDP.c` 将 FreeRDP 的 TCP、TLS、CredSSP 和软件 GDI 接到 iOS，可使用直连 TCP 或接收 App 提供的已连接流套接字。`RDPDirectSurface.swift` 将 BGRA 帧交给 UIKit，支持点按、长按、单指拖动和键盘文本，以及本地双指缩放和平移。FreeRDP 固定为 `3.34.0`，OpenSSL 固定为 `4.0.1` 并校验官方发布归档的 SHA-256。`CloudSSHPeer.c` 使用固定版本 `0.24.6` 的 libdatachannel，为连接器提供有序、可靠的 WebRTC 数据通道。

在 Apple Silicon Mac 上安装完整 Xcode、CMake 3.30 或更新版本和 Ninja。从仓库根目录运行：

```sh
bash scripts/package-ios-rdp.sh
bash scripts/check-ios-rdp.sh
```

脚本默认在 `DerivedData/freerdp-static/CloudRDPEngine.xcframework` 生成 iOS 17.0 起可用的 arm64 真机和模拟器静态切片。可用 `CLOUDSSH_RDP_CMAKE` 和 `CLOUDSSH_RDP_NINJA` 指定工具路径。两个切片的 `CloudSSHRDPShim` 模块公开 `CloudSSHRDP.h` 和 `CloudSSHPeer.h`，链接时还需 `libc++`、`libz`、`Foundation` 和 `CoreFoundation`。两个引擎共享同一份 OpenSSL。生成目录包含 FreeRDP、OpenSSL、libdatachannel、libjuice、usrsctp 和 plog 的许可证。

连接仅接受 NLA 和 TLS 1.2 或更新版本。iOS 保存的 SHA-256 指纹按 TLS 叶证书的 DER 字节校验。FreeRDP 回调确认主机、端口和指纹后，才接收 Windows 凭据以启动 CredSSP。Server Redirection、RD Gateway 和图形或设备转接通道未启用。调用 `RDPDirectController.connect(_:streamFD:)` 时，FreeRDP 接管一次复制的描述符，调用端继续管理原始描述符及转发端。

有效的 MS-RDPEDISP 能力允许客户端请求单屏布局。窗口尺寸稳定 300 毫秒后才发送请求，两次请求至少间隔 700 毫秒。支持的最大边长为 1920 像素，远端帧不超过 2,304,000 像素。软件键盘打开时暂停请求，本地缩放独立于远端分辨率。

外接键盘的字母、功能键、方向键和修饰键以 RDP 扫描码发送，文字布局由 Windows 决定。屏幕键盘仍提交 Unicode 文本，并提供方向键、翻页、Windows 键和 Windows 安全选项等快捷键。鼠标和触控板可移动远程指针、右击及纵向滚动。失去焦点时发送已按下键的释放事件，输入队列预留释放空间，屏幕快捷键批量入队。

`RDPCertificateProbe.observe(host:port:)` 使用独立连接获取实际 TLS 叶证书的 DER SHA-256。探测只请求 NLA，取得指纹后即终止连接，并支持取消及 8 秒超时。指纹须经用户核对后才可保存。

检查脚本创建并回收独立模拟器，验证输入队列满时仍能发送键鼠释放事件、组合键顺序和已按下修饰键的状态，并通过专用回环服务验证 TLS/NLA、证书和探测。完整验收需要授权的 Windows 2022/2025 主机，覆盖登录、首帧、键鼠、解锁和竖横屏切换后的重绘。

`bash scripts/check-ios-rdp-peer.sh` 使用 CloudSSH 的 `tools/rdp-peer` Go 依赖运行本地 Pion 测试，可通过 `CLOUDSSH_RDP_PION_MODULE` 指向该目录。测试不使用 STUN，覆盖选定的直连 ICE 候选对、2 MiB 二进制帧按序传输、文本控制消息、拒绝中继候选和 DTLS 指纹不匹配。连接器仅构建数据通道功能，使用现有 CloudSSH 信令，并在开始发送 RDP 字节前和数据交付时检查所选 ICE 路径。libdatachannel 和 libjuice 的对应源代码可从固定版本获取，构建脚本会核对 libjuice、usrsctp 和 plog 子模块的提交。[libdatachannel v0.24.6](https://github.com/paullouisageneau/libdatachannel/tree/6b1e2e620f1e37f0eafeee702eaea0043cb305fd)
