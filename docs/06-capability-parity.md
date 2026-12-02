# 06｜CloudSSH 功能对齐清单（iOS 完整版发布门槛）

基线：[CloudSSH 2.13.2 功能清单](https://github.com/newbietan/CloudSSH/blob/f0e4afe55535bc4fd2f84426e29dd56edec5d961/README.md#功能特性)。下表均为**待实现/待验收**，不是已支持声明。完整对齐以用户能完成同等任务为准，不要求 iPhone 照搬网页视觉、鼠标手势或 Worker 数据路径。外部身份提供方、Windows 安装和 Pages 主题编辑器可以使用原有外部入口；不能靠 Web 套壳补齐终端、桌面、文件、Agent 和云端管理的主要路径。

| 能力 | 应在何处执行 | 完整版验收 |
| --- | --- | --- |
| 接入、绑定、本机使用 | Web 认证和设备管理；App 扫码；无实例时完全本机 | GitHub、管理员密码含 Turnstile；站点 Cloudflare Access 后续独立验证。持久绑定/撤销/重装/换号不串数据。仅本机档案加密保存近期连接，不调用被 `REQUIRE_AUTH` 保护的实例能力。 |
| 服务器目录与配置 | 本机原生 CRUD；用户选择同步时由 UserDBDO 落权威写入 | SSH / Windows 统一卡片、名称/标签搜索/排序、复制与克隆、主机隐私掩码、最近连接、OS 图标、默认端口与可配线路；区分本机与云。同步冲突和删除不复活旧记录。Worker 区域提示只影响相关云端连接，设备直连不额外发 IPinfo 查询。 |
| SSH 连接与认证 | 手机 TCP / VPN / 跳板 / 目标 Tunnel | 公网 v4/v6、LAN/VPN、DNS、任意受支持端口、最多 3 跳；密码含显式空串、`none`、键盘交互多轮/空回复、公钥 Ed25519/ECDSA/RSA‑SHA2、静态用户证书和 Access 短期 SSH CA；加密 OpenSSH/PKCS#8 私钥有界导入解锁，口令不上传；原始公钥/主机证书兼容和各跳 TOFU。 |
| 多会话与终端 | 手机本地 | 独立标签/重命名/克隆/关闭、软硬键盘、IME、搜索/清屏/导出、字号、触摸选区、显式去向的粘贴，以及受前台手势约束的 OSC 52。延迟显示所选线路的真实探针，不把手机直连伪装成旧的 Worker 双段 RTT。 |
| SFTP 文件与编辑 | 手机当前 SSH 的 SFTP 子系统；系统「文件」输入输出 | 目录/面包屑/排序、多选、上传/下载、进度取消、重名保护、续传与校验、软链接打开/删除语义、新建/重命名、批量/递归删除；文本编辑按现有文本上限、UTF‑8/GB18030、BOM/EOL 与冲突规则。远端写操作有界，不能静默覆盖。 |
| `trzsz` | 手机端终端输入输出路径 | 真机用 `trz`/`tsz` 与 tmux 验证；系统文件选择/导出代替网页拖拽，Shell 与执行代际正确，文件失败不损坏协议流。 |
| 命令片段、快捷键与主题 | 本机管理和应用；可云同步 | 片段分类、搜索、`{{var}}` 参数、复制/填入/明确执行；快捷键配置及系统键盘保护；四个主题、Theme V4 自定义导入/预览/删除/同步、降低动效、编辑器链接和三语。导入不执行 CSS/JS。 |
| Windows 远程桌面 | 手机 FreeRDP；直接/Tunnel/WebRTC，连接器信令及可选中继由 CloudSSH | 三条线路、安装包绑定/解绑、受控回退、TLS/NLA 与首次/变更证书、Windows 2022/2025 首帧、触控键鼠、全屏与 DISP、线路和 Windows 延迟诊断。`连接器` 档案不假装有可直拨目标。 |
| 内置 Agent 与 AI 设置 | 手机前台会话与本机 SSH 工具；现有模型和云端记忆 | BYOK endpoint、模型列表/配置、Responses 流、选区附加、现有工具与允许/确认/停止语义、历史和上下文预算；任务结果未知不重放。可读工作历程和知识 CRUD、后台提炼、可控使用已有凭据类知识；普通终端、外部 MCP 与 Agent 请求彼此隔离。 |
| 一次性 SSH 分享 | App 原生管理/接收；CloudSSH 权威认领/审计及受限远程连接 | 创建、系统分享、撤销、过期、审计与清理；认领/设备绑定/有界恢复、终端和可选 SFTP 用户路径。验证任意合规自托管链接的 App 显式导入与确认；系统自动打开仅对具备域关联的部署承诺。 |
| 外部 MCP | App 原生管理；CloudSSH `/mcp`、执行池和活动 | 账户唯一配置、逐服务器权限、复制与轮换、Access 接入提示和操作日志；只在用户开启时共享当前手机终端的有界输出，断线失效。外部调用不会借手机联络局域网目标。 |
| 运维体验与限制 | 本机可观测状态 + 原有实例能力 | 清楚显示线路、实例能力/兼容版本以及隐私与权限区别，错误语义三语化；本机重连与旧 Web 弱网恢复不是同一机制。iOS 不保证后台持有 TCP，不宣称已断线 PTY 可原地恢复；可用 `tmux` 保留远端工作区。 |

基线细节：[SSH 兼容性](https://github.com/newbietan/CloudSSH/blob/f0e4afe55535bc4fd2f84426e29dd56edec5d961/docs/ssh-compatibility.md)、[移动网页交互](https://github.com/newbietan/CloudSSH/blob/f0e4afe55535bc4fd2f84426e29dd56edec5d961/docs/mobile-ux.md)、[RDP](https://github.com/newbietan/CloudSSH/blob/f0e4afe55535bc4fd2f84426e29dd56edec5d961/docs/rdp.md)、[Windows 连接器](https://github.com/newbietan/CloudSSH/blob/f0e4afe55535bc4fd2f84426e29dd56edec5d961/docs/rdp-peer.md)、[Agent 上下文和记忆](https://github.com/newbietan/CloudSSH/blob/f0e4afe55535bc4fd2f84426e29dd56edec5d961/docs/agent-context-memory.md)、[外部 MCP](https://github.com/newbietan/CloudSSH/blob/f0e4afe55535bc4fd2f84426e29dd56edec5d961/docs/mcp.md)。
