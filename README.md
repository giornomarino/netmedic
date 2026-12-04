# NetMedic · 网络代理急救箱

面向 macOS 和 Windows 的桌面网络诊断与修复小工具，专门用于排查和一键修复代理软件异常退出或配置错误导致的断网问题。

## 下载使用

在 [Releases](../../releases) 下载对应的安装包：

| 系统 | 文件 |
|---|---|
| Mac（Intel 和 Apple 芯片通用） | `NetMedic-macOS-universal.dmg` |
| Windows | `NetMedic-Windows-amd64-Setup.exe`（推荐）或免安装版 `NetMedic.exe` |

Mac：打开 `.dmg`，把「NetMedic」拖进「应用程序」。应用没有苹果开发者签名，第一次打开会被系统拦截：

- 提示“无法验证开发者”：到「系统设置 → 隐私与安全性」点「仍要打开」
- 提示“已损坏”：在终端执行 `xattr -dr com.apple.quarantine /Applications/NetMedic.app`

Windows：运行安装程序即可（或直接运行免安装版 `NetMedic.exe`）；如出现 SmartScreen 提示，点「更多信息 → 仍要运行」。执行「清理路由」「重置 DNS」「重置 Winsock」等系统级修复时，右键以「管理员身份运行」即可（Mac 会在需要时自动弹出管理员密码授权框）。

## 核心功能

1. **系统代理与端口存活检测**
   - 自动检查 macOS 与 Windows 的 HTTP、HTTPS、SOCKS、PAC 代理配置。
   - 实时探测代理端口是否仍在监听，精准识别最常见的「幽灵代理（系统代理未关闭但代理软件已退出）」。
   - 检查环境变量残留 (`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`)。
   - 一键关闭全部系统代理并立即通知浏览器刷新生效。

2. **虚拟网卡与路由异常排查**
   - 识别常见的 TUN / TAP / VPN 虚拟网卡（Clash / Mihomo / Sing-box / Wintun / Surge / WireGuard 等）。
   - 检测残留的 Fake-IP (`198.18.0.0/15`)、全局分片接管路由 (`0.0.0.0/1`、`128.0.0.0/1`) 以及指向虚拟网卡的默认路由。
   - 一键清理残留虚拟路由（需要管理员授权）。

3. **DNS 与网络栈修复**
   - 检测本地/Fake-IP 异常 DNS (`127.0.0.1`、`198.18.x.x`) 并执行真实域名解析测试。
   - 检查系统 `hosts` 文件是否存在常见域名劫持或 Fake-IP 残留条目。
   - 一键重置 DNS 为自动获取 (DHCP)、刷新系统 DNS 缓存，Windows 端额外支持深度重置 Winsock / TCP-IP 网络栈。

4. **直连 vs 代理连通性对比与诊断报告导出**
   - 自动对比「绕过代理直连」与「经系统代理访问」的连通状态，直接给出明确结论。
   - 支持一键复制或导出 Markdown 诊断报告，方便发给朋友远程排查。
