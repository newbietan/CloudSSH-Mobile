# 02｜技术架构：本机执行，云端协调

```text
 iPhone
   ├─ HTTPS → CloudSSH Worker → 设备绑定、本人目录、按需连接凭据、同步、协作
   ├─ SSH / SFTP / trzsz → TCP → 目标主机（公网 / LAN / 系统 VPN）
   ├─ SSH → TCP → 跳板 → SSH direct-tcpip → 目标 SSH
   ├─ SSH 或 RDP → WSS → 已保存的目标 Cloudflare Tunnel → 目标
   ├─ FreeRDP → TCP → Windows；或 WebRTC → Windows 连接器 → Windows 本机 RDP
   └─ 本机 Agent → 已绑定模型服务；exec/SFTP 通过本机当前 SSH 会话

 外部助手 ── /mcp ────────→ CloudSSH Worker → 独立无头连接 / 显式共享的短时上下文
 分享接收方 ── 一次性会话 → CloudSSH Worker → 目标（凭据不出 Worker，服务端撤销/审计）
```

设备和目标 Tunnel 之间仍可能有 Cloudflare 边缘，**它不等于绕到用户的 CloudSSH Worker**。RDP 连接器需要云端信令、鉴权和续租，不把桌面流量送进信令。已配置且用户主动启用的 RDP 中继是另一路线，不是直连的隐形后备。

## iOS 组件与依赖决策

- **页面与终端**：SwiftUI + UIKit 终端容器。优先验证 [SwiftTerm](https://github.com/migueldeicaza/SwiftTerm)；终端只接收有界字节流和用户动作，不知道账号、私钥和底层线路。若真实 IME、鼠标、触屏选择或兼容序列无法达标，可用随包本地 xterm.js 渲染器比较；不加载站点网页、不把秘密送入 JS，不需要 Worker 承载渲染器。
- **SSH/SFTP 引擎**：不自行重写加密或假定现有 Worker TypeScript 能直接搬进 iOS。先以 [libssh2](https://github.com/libssh2/libssh2) / [libssh](https://www.libssh.org/) 做小型比较，选择许可证、供应链和 iOS/Android 构建可接受，且通过字节载体、证书、算法与认证实测的库。以 Swift 封装 SSH 会话和通道，跨平台库归入依赖层。尤其不预设候选已经支持 OpenSSH **主机证书**、**用户证书**、`none`、空密码、交互认证、外部字节流和嵌套 `direct-tcpip`；缺一个就不能宣称对齐，也不能降级到弱算法补齐。
- **Windows 桌面**：评估原生 [FreeRDP](https://github.com/FreeRDP/FreeRDP) 构建和自定义 I/O，用现有 CloudSSH FreeRDP 补丁及回归作兼容基线，而不是直接移植 Worker/WASM 桥。需要在真机 Windows Server 2022/2025 上验证 NLA、证书确认、首帧和输入，连接器另验 WebRTC 数据通道和信令。
- **边界模块**：`DevicePairing`、`SyncStore`（实例/主体隔离）、`CredentialBroker`（短时会话秘密）、`Transport`（本机 TCP / Tunnel / WebRTC）、`SSHSession`、`TerminalUI`、`FileWorkspace`、`RDPWorkspace`、`AgentRuntime`、`CloudCollaboration`。每条会话有独立代际、取消域和有界缓冲；协议回调不直接更新原生视图。界面不依赖 SSH 连接对象的生命周期。

## 本机的网络与信任

1. **直连**：仅对用户选择的主机发起连接；允许设备可达的私网与 IPv6。需要时解释并请求 iOS 局域网访问（[Apple TN3179](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy)），使用既有系统 VPN，不内置 VPN 或扫描局域网。已同步但变更的目标须明确确认；拒绝权限、DNS 失败、无路由与认证失败分别提示。Worker 发起的请求仍遵守原有 DNS/SSRF 策略；仅本机可达的档案可留在本机，不伪装成 Worker 可连的云档案。
2. **跳板**：沿用最多 3 跳、完整线路身份和每跳独立认证，App 在手机侧以 SSH `direct-tcpip` 加密通道承载下一跳，不在跳板启动 shell。每一跳在密码/私钥签名前完成主机密钥签名、所选算法及已知指纹的检查。以同一规范化逻辑兼容云端 known-hosts；裸公钥和主机证书保持现有指纹语义。首次/变更须显式核对，拒绝不覆写；重协商中发现变化结束连接，不二次换信。
3. **目标 Tunnel**：WSS 载体处理有序流和背压，兼容现有 `cloudflared` 的**加密后**单消息 ≤16 KiB 分帧限制。保存的 Service Token 仅为这个目标隧道的 HTTPS Origin 使用，握手不跟重定向，不与站点/模型凭据混用；连接地址不从远端消息改写。隧道和跳板组合限制沿用已保存档案规则。
4. **终端与 SFTP**：以 Shell 就绪前禁止输入、明确会话代际、分片 UTF‑8、键盘/选区/粘贴与 `trzsz` 一致管道实现多标签终端。SFTP 在同一 SSH 会话的独立子系统上工作，不另建 CloudSSH SFTP WebSocket；分片读写、临时文件、校验/续传和变更冲突与终端流各有限额。对软链接保留逻辑路径，并区分打开目标和删除链接本体。
5. **网络与后台**：后台、锁屏、切网要锁住输入并处理系统挂起；只有同一底层连接和有界活性探测确认后才继续。TCP 断开即为新 Shell；普通 SSH 不具备重附着原 PTY 的能力，不承诺 iOS 后台保活。显式重连不重发命令或写文件；可建议用户主动使用服务端 `tmux` 保留工作区。分享接收端继续用其独立的服务端会话恢复协议。

## RDP、Agent 与云协作

- **RDP**：手机直连指定公网/LAN/VPN 主机，或在设备上连接目标 Tunnel；连接器用现有配对、邀请和租约体系承载 WebRTC，保留无 TURN 约束。设备端在实际 Windows TLS 叶证书核对成功前不得进入 CredSSP；保留 NLA、显式换信和原档案用途约束。只有启用了备用路线且还未启动 RDP 引擎/发送任何 RDP 字节，才允许前置传输失败后切换；指纹、登录、激活及连接后故障不是回退理由。
- **内置 Agent**：前台编排和工具绑定在本机当前 SSH 会话上，调用其非 PTY exec 和有界 SFTP，不维持第二条 Worker Shell。模型仅访问用户确认且绑定密钥的 Responses endpoint，不跟跳转、不自动带旧密钥到新端点；保持现有地址安全边界，若端侧无法验证，则保留实例侧的模型代理能力，不改 SSH 线路。保留 `store:false` 语义、工具完整配对、输出预算、危险命令确认/阻断、停止以及未知结果不重放。继续使用实例的统一记忆及 Alarm 后台提炼；App 退出不意味着本机 Agent 继续运行。远端输出/文件/网页仅为非可信输入，不具备操作授权；网页抓取可保留有界的服务端只读实现，不能获得手机文件系统或局域网访问能力。
- **一次性分享**：所有者在 App 创建、查看、撤销、审计。接收方进入单独、有明确标识的云分享会话；拿受限票据而非 SSH 凭据，设备绑定与服务端审计/恢复规则不变。不假定 App 能接管任意自托管域；在 App 中可由用户显式导入原有 HTTPS 分享链接、核对实例后再认领，支持 Associated Domains 的部署则可加系统联动。无 Worker 可达路径的本机档案不提供分享。
- **外部 MCP**：管理、复制和轮换配置在 App；`/mcp` 的身份、权限和独立连接池不下放给手机。若用户主动共享手机当前终端上下文，使用云端短时、有界、仅输出的快照通道，同时验证账户/设备/服务器和 `context` 授权；默认不上传，主动关闭立即失效，离线最迟短租约到期失效。它不生成为外部助手代执行命令的手机桥，也不是永久审计。

## Android 接续

iOS 先磨通首条链路。Android 时评估 Kotlin/Compose，复用通过验证的 SSH/RDP 库、CloudSSH 移动数据协议、封装向量、主题/片段规则及验收夹具；相机、系统链接、硬件密钥、文件导出、软键盘和后台策略分别验证，不要求 SwiftUI 跨平台。依赖性能与许可证通过前不为复用引入额外公共服务。
