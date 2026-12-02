# NetMedic · 网络代理急救箱

面向 macOS 和 Windows 的原生桌面网络诊断与修复小工具（基于 Go + Wails v2），专门用于排查和一键修复代理软件异常退出或配置错误导致的断网问题。

## 核心功能

1. **系统代理与端口存活检测**
   - 自动检查 macOS (`networksetup` / `scutil`) 与 Windows (WinINET 注册表 / WinHTTP) 的 HTTP、HTTPS、SOCKS、PAC 代理配置。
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
   - 支持一键复制或导出 Markdown 诊断报告，方便朋友发给你远程排查。

## 本地构建

### 构建 macOS 原生桌面应用 (`.app`)

```bash
wails build
# 生成产物：build/bin/NetMedic.app
```

构建 Universal（同时支持 Apple Silicon 和 Intel Mac）：

```bash
wails build -platform darwin/universal
```

### 构建 Windows 原生桌面应用 (`.exe`)

在 Windows 机器上（或使用仓库自带的 `.github/workflows/release.yml` 自动构建）：

```bash
wails build -platform windows/amd64
# 生成产物：build/bin/NetMedic.exe
```

> **提示**：Windows 上执行「清理路由」「重置 DNS」「重置 Winsock」等系统级修复时，右键以「管理员身份运行」`NetMedic.exe` 即可；macOS 会在需要时自动弹出系统管理员密码授权框。

### 命令行版本（可选）

```bash
go run ./cmd/netmedic-cli
go run ./cmd/netmedic-cli -export report.md -fix
```

## 发布签名

发布流程使用 Ed25519 为安装包生成独立的 \`.sig\` 签名。首次配置时，可在本机运行 \`go run ./tools/release-sign --generate-keypair\`。将公钥置于 NetMedic 与两个 Clash 仓库的 Actions 变量 \`NETMEDIC_UPDATE_PUBLIC_KEY\`，将种子仅置于 NetMedic 仓库的 Actions Secret \`NETMEDIC_SIGNING_SEED\`。保管签名种子，公开发布时不要记录其值。

批量修复仅关闭确认已停止监听的本机代理。重置 DNS 和清理虚拟路由需要确认界面显示的目标，操作前保存配置快照。导出报告默认脱敏并省略原始快照，如有需要可在导出前勾选。
