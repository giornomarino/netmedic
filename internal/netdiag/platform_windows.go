//go:build windows

package netdiag

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type windowsDriver struct{}

func NewPlatformDriver() PlatformDriver {
	return &windowsDriver{}
}

func (w *windowsDriver) IsAdmin() bool {
	// "net session" succeeds only when running with elevated Administrator privileges.
	_, err := runCmd(4*time.Second, "net", "session")
	return err == nil
}

func (w *windowsDriver) HostsFilePath() string {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "drivers", "etc", "hosts")
}

const winInetRegKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`

func (w *windowsDriver) GetSystemProxy() (*ProxyState, error) {
	state := &ProxyState{
		EnvProxies: collectEnvProxies(),
	}

	var rawBuilder strings.Builder

	// 1. Read WinINET registry settings
	regOut, err := runCmd(5*time.Second, "reg", "query", winInetRegKey)
	if err == nil {
		rawBuilder.WriteString("=== WinINET Registry ===\n")
		rawBuilder.WriteString(regOut)
		rawBuilder.WriteString("\n\n")

		var proxyEnable bool
		var proxyServer string
		var autoConfigURL string
		var proxyOverride string

		for _, line := range strings.Split(regOut, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			key := fields[0]
			val := strings.Join(fields[2:], " ")
			switch key {
			case "ProxyEnable":
				proxyEnable = (val == "0x1" || val == "1")
			case "ProxyServer":
				proxyServer = val
			case "AutoConfigURL":
				autoConfigURL = val
			case "ProxyOverride":
				proxyOverride = val
			}
		}

		if proxyEnable && proxyServer != "" {
			for _, ep := range parseWindowsProxyServer("WinINET", proxyServer) {
				alive, _, probeErr, refused := probeTCP(ep.Host, ep.Port, 1500*time.Millisecond)
				ep.Alive = alive
				ep.ProbeErr = probeErr
				ep.Refused = refused
				state.Endpoints = append(state.Endpoints, ep)
			}
		}
		if autoConfigURL != "" {
			state.PACUrls = append(state.PACUrls, "WinINET: "+autoConfigURL)
		}
		if proxyOverride != "" {
			for _, b := range strings.Split(proxyOverride, ";") {
				b = strings.TrimSpace(b)
				if b != "" {
					state.BypassList = append(state.BypassList, b)
				}
			}
		}
	}

	// 2. Read WinHTTP proxy settings
	if winhttpOut, err := runCmd(5*time.Second, "netsh", "winhttp", "show", "proxy"); err == nil {
		rawBuilder.WriteString("=== WinHTTP Proxy ===\n")
		rawBuilder.WriteString(winhttpOut)
		rawBuilder.WriteString("\n")

		re := regexp.MustCompile(`(?i)Proxy Server\(s\)\s*:\s*(\S+)`)
		if m := re.FindStringSubmatch(winhttpOut); len(m) == 2 {
			for _, ep := range parseWindowsProxyServer("WinHTTP", m[1]) {
				alive, _, probeErr, refused := probeTCP(ep.Host, ep.Port, 1500*time.Millisecond)
				ep.Alive = alive
				ep.ProbeErr = probeErr
				ep.Refused = refused
				state.Endpoints = append(state.Endpoints, ep)
			}
		}
	}

	state.RawOutput = rawBuilder.String()
	return state, err
}

// parseWindowsProxyServer parses formats like "127.0.0.1:7890" or "http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891".
func parseWindowsProxyServer(service, raw string) []ProxyEndpoint {
	var eps []ProxyEndpoint
	parts := strings.Split(raw, ";")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		proto := "HTTP"
		addr := part
		if idx := strings.Index(part, "="); idx >= 0 {
			proto = strings.ToUpper(strings.TrimSpace(part[:idx]))
			addr = strings.TrimSpace(part[idx+1:])
		}
		addr = strings.TrimPrefix(addr, "http://")
		addr = strings.TrimPrefix(addr, "https://")
		addr = strings.TrimPrefix(addr, "socks5://")
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 {
			continue
		}
		eps = append(eps, ProxyEndpoint{
			Service:  service,
			Protocol: proto,
			Host:     host,
			Port:     port,
			Enabled:  true,
		})
	}
	return eps
}

func (w *windowsDriver) DisableDeadProxy(ep ProxyEndpoint) error {
	if ep.Service != "WinINET" {
		return fmt.Errorf("此系统代理需要手动确认")
	}
	// WinINET has a single enable switch. Read the group again before changing it.
	state, err := w.GetSystemProxy()
	if err != nil {
		return err
	}
	for _, pac := range state.PACUrls {
		if strings.HasPrefix(pac, "WinINET:") {
			return fmt.Errorf("WinINET 还有 PAC 配置，请手动确认")
		}
	}
	for _, current := range state.Endpoints {
		if current.Service == "WinINET" && !isDeadLocalProxy(current) {
			return fmt.Errorf("WinINET 还有其他启用的代理，请手动确认")
		}
	}
	if _, err := runCmd(5*time.Second, "reg", "add", winInetRegKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"); err != nil {
		return err
	}
	notifyWinInet()
	return nil
}

func (w *windowsDriver) ClearSystemProxy() (*FixResult, error) {
	var logs []string

	// Disable WinINET proxy
	if out, err := runCmd(5*time.Second, "reg", "add", winInetRegKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"); err != nil {
		return &FixResult{
			FixID:   "clear_system_proxy",
			Title:   "关闭系统代理",
			Success: false,
			Message: fmt.Sprintf("关闭 WinINET 代理失败: %v", err),
			Output:  out,
		}, nil
	}
	logs = append(logs, "已禁用 WinINET 系统代理 (ProxyEnable=0)")

	// Remove PAC AutoConfigURL if present
	_, _ = runCmd(5*time.Second, "reg", "delete", winInetRegKey, "/v", "AutoConfigURL", "/f")
	logs = append(logs, "已清理 PAC 自动代理地址 (AutoConfigURL)")

	notifyWinInet()

	if out, err := runCmd(5*time.Second, "netsh", "winhttp", "reset", "proxy"); err == nil {
		logs = append(logs, "已重置 WinHTTP 代理为直连")
	} else {
		logs = append(logs, fmt.Sprintf("WinHTTP 代理未重置: %s", out))
	}
	after, err := w.GetSystemProxy()
	return &FixResult{
		FixID: "clear_system_proxy", Title: "关闭系统代理",
		Success: err == nil && len(after.Endpoints) == 0 && len(after.PACUrls) == 0,
		Message: "已重新读取 Windows 系统代理配置", Output: strings.Join(logs, "\n"),
	}, err
}

func notifyWinInet() {
	notifyScript := `
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class WinInet {
    [DllImport("wininet.dll", SetLastError = true)]
    public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
}
"@
[WinInet]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
[WinInet]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
`
	_, _ = runCmd(8*time.Second, "powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", notifyScript)

}

func (w *windowsDriver) GetAdaptersAndRoutes() (*AdapterRouteState, error) {
	state := &AdapterRouteState{
		ActiveProxyProcesses: detectActiveProxyProcesses(),
	}

	// 1. Inspect network adapters via PowerShell
	psAdapters := `Get-NetAdapter | Select-Object Name,InterfaceDescription,Status | Format-Table -HideTableHeaders -AutoSize`
	if out, err := runCmd(8*time.Second, "powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psAdapters); err == nil {
		state.RawAdapters = out
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			isVirt, kind := isVirtualAdapterKeyword(line)
			if !isVirt {
				continue
			}
			fields := strings.Fields(line)
			name := fields[0]
			status := "unknown"
			if len(fields) > 1 {
				status = fields[len(fields)-1]
			}
			va := VirtualAdapter{
				Name:        name,
				Description: line,
				Type:        kind,
				Status:      strings.ToLower(status),
			}
			if strings.EqualFold(status, "Up") {
				va.Suspicious = true
				va.Reason = "虚拟网卡当前处于启用状态，若代理软件已退出请检查是否残留接管"
			}
			state.VirtualAdapters = append(state.VirtualAdapters, va)
		}
	}

	// 2. Parse IPv4 routing table via route print -4
	routeOut, err := runCmd(6*time.Second, "route", "print", "-4")
	if err != nil {
		return state, err
	}
	state.RawRoutes = routeOut

	for _, line := range strings.Split(routeOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		dest, mask, gw, iface, metric := fields[0], fields[1], fields[2], fields[3], fields[4]
		if net.ParseIP(dest) == nil || net.ParseIP(mask) == nil {
			continue
		}
		entry := RouteEntry{
			Destination: dest + "/" + mask,
			Gateway:     gw,
			Interface:   iface,
			Metric:      metric,
		}

		if dest == "0.0.0.0" && mask == "0.0.0.0" {
			if strings.HasPrefix(iface, "198.18.") || strings.HasPrefix(gw, "198.18.") {
				entry.Suspicious = true
				entry.Reason = "默认路由指向 Fake-IP 虚拟网卡，代理异常退出会导致断网"
				state.AnomalousRoutes = append(state.AnomalousRoutes, entry)
			}
			state.DefaultRoutes = append(state.DefaultRoutes, entry)
		} else if (dest == "0.0.0.0" && mask == "128.0.0.0") || (dest == "128.0.0.0" && mask == "128.0.0.0") {
			entry.Suspicious = true
			entry.Reason = "检测到 TUN/VPN 分片全局接管路由"
			state.AnomalousRoutes = append(state.AnomalousRoutes, entry)
		} else if strings.HasPrefix(dest, "198.18.") {
			entry.Suspicious = true
			entry.Reason = "检测到代理 Fake-IP 残留路由 (198.18.0.0/15)"
			state.AnomalousRoutes = append(state.AnomalousRoutes, entry)
		}
	}

	return state, nil
}

func (w *windowsDriver) FixRoutesAndAdapters(fixID string) (*FixResult, error) {
	if !w.IsAdmin() {
		return &FixResult{
			FixID:         fixID,
			Title:         "清理异常虚拟路由",
			Success:       false,
			RequiresAdmin: true,
			Message:       "清理 Windows 路由表和禁用虚拟网卡需要以「管理员身份运行」本工具",
		}, nil
	}

	state, err := w.GetAdaptersAndRoutes()
	if err != nil {
		return nil, err
	}
	result := &FixResult{FixID: fixID, Title: "清理已确认的虚拟路由"}
	if len(state.ActiveProxyProcesses) != 0 {
		result.Message = "仍检测到活动代理进程，路由未修改"
		return result, nil
	}
	var targets []RouteEntry
	var logs []string
	for _, route := range state.AnomalousRoutes {
		if !isRouteRepairTarget(route) {
			continue
		}
		dest, mask, ok := strings.Cut(route.Destination, "/")
		if !ok {
			continue
		}
		bits, _ := net.IPMask(net.ParseIP(mask).To4()).Size()
		gateway := route.Gateway
		if net.ParseIP(gateway) == nil {
			gateway = "0.0.0.0"
		}
		targets = append(targets, route)
		script := fmt.Sprintf(`$ErrorActionPreference='Stop'; $i=@(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '%s'); if ($i.Count -ne 1) { throw 'Ambiguous interface' }; $r=@(Get-NetRoute -InterfaceIndex $i[0].InterfaceIndex -DestinationPrefix '%s/%d' -NextHop '%s'); if ($r.Count -ne 1) { throw 'Ambiguous route' }; $r[0] | Remove-NetRoute -Confirm:$false`, route.Interface, dest, bits, gateway)
		if out, err := runCmd(8*time.Second, "powershell", "-NoProfile", "-NonInteractive", "-Command", script); err != nil {
			logs = append(logs, fmt.Sprintf("%s (%s): %s %v", route.Destination, route.Interface, out, err))
		}
	}
	if len(targets) == 0 {
		result.Message = "没有可定位到具体 Fake-IP 网卡的路由"
		return result, nil
	}
	after, err := w.GetAdaptersAndRoutes()
	if err != nil {
		return result, err
	}
	result.Success = !routesRemain(after, targets)
	result.Message = "已重新检查目标路由"
	result.Output = strings.Join(logs, "\n")
	return result, nil
}

func isRouteRepairTarget(route RouteEntry) bool {
	ip := net.ParseIP(route.Interface).To4()
	return ip != nil && ip[0] == 198 && (ip[1] == 18 || ip[1] == 19)
}

func (w *windowsDriver) GetDNSState() (*DNSState, error) {
	state := &DNSState{
		HostsPath: w.HostsFilePath(),
	}

	psDNS := `$ErrorActionPreference='Stop'; $items=@(Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { $a=$_; $s=@(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ }); [pscustomobject]@{id=[string]$a.ifIndex;name=$a.Name;servers=$s} }); ConvertTo-Json -InputObject $items -Compress`
	out, err := runCmd(8*time.Second, "powershell", "-NoProfile", "-NonInteractive", "-Command", psDNS)
	if err != nil {
		return state, err
	}
	state.RawDNS = out
	if err := json.Unmarshal([]byte(out), &state.Services); err != nil {
		return state, err
	}
	seen := map[string]bool{}
	for _, service := range state.Services {
		for _, server := range service.Servers {
			if net.ParseIP(server) != nil && !seen[server] {
				seen[server] = true
				state.Servers = append(state.Servers, server)
				if isSuspiciousDNS(server) {
					state.SuspiciousServers = append(state.SuspiciousServers, server)
				}
			}
		}
	}

	ok, ms, resolveErr := probeDNS("www.baidu.com", 3*time.Second)
	state.ResolveOK = ok
	state.ResolveLatencyMs = ms
	state.ResolveErr = resolveErr

	customCount, warnings := inspectHostsFile(state.HostsPath)
	state.HostsCustomCount = customCount
	state.HostsWarnings = warnings

	return state, nil
}

func (w *windowsDriver) FixDNSAndStack(fixID string) (*FixResult, error) {
	switch fixID {
	case "flush_dns":
		out, err := runCmd(8*time.Second, "ipconfig", "/flushdns")
		return &FixResult{
			FixID:   fixID,
			Title:   "刷新系统 DNS 缓存",
			Success: err == nil,
			Message: "已执行 ipconfig /flushdns 刷新 DNS 缓存",
			Output:  out,
		}, nil

	case "reset_dns":
		if !w.IsAdmin() {
			return &FixResult{
				FixID:         fixID,
				Title:         "重置 DNS 为自动获取",
				Success:       false,
				RequiresAdmin: true,
				Message:       "重置网卡 DNS 需要以「管理员身份运行」本工具",
			}, nil
		}
		state, err := w.GetDNSState()
		if err != nil {
			return nil, err
		}
		targets := suspiciousDNSSettings(state)
		result := &FixResult{FixID: fixID, Title: "重置选定网卡的 DNS"}
		if len(targets) == 0 {
			result.Message = "没有可定位的异常 DNS"
			return result, nil
		}
		var logs []string
		for _, svc := range targets {
			index, err := strconv.Atoi(svc.ID)
			if err != nil || index < 1 {
				return result, fmt.Errorf("无法确认网卡编号")
			}
			script := fmt.Sprintf("$ErrorActionPreference='Stop'; Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses", index)
			if out, err := runCmd(10*time.Second, "powershell", "-NoProfile", "-NonInteractive", "-Command", script); err != nil {
				logs = append(logs, fmt.Sprintf("%s: %s %v", svc.Name, out, err))
			}
		}
		_, _ = runCmd(5*time.Second, "ipconfig", "/flushdns")
		after, err := w.GetDNSState()
		if err != nil {
			return result, err
		}
		result.Success = dnsTargetsReset(after, targets)
		result.Message = "已重新读取目标网卡的 DNS"
		result.Output = strings.Join(logs, "\n")
		return result, nil

	case "reset_winsock":
		if !w.IsAdmin() {
			return &FixResult{
				FixID:         fixID,
				Title:         "重置 Windows 网络栈 (Winsock / TCP-IP)",
				Success:       false,
				RequiresAdmin: true,
				Message:       "重置 Winsock 需要以「管理员身份运行」本工具",
			}, nil
		}
		out1, err1 := runCmd(15*time.Second, "netsh", "winsock", "reset")
		out2, err2 := runCmd(15*time.Second, "netsh", "int", "ip", "reset")
		_, _ = runCmd(5*time.Second, "ipconfig", "/flushdns")
		combined := strings.TrimSpace(out1 + "\n" + out2)
		if err1 != nil || err2 != nil {
			return &FixResult{
				FixID:       fixID,
				Title:       "重置 Windows 网络栈",
				Success:     false,
				Message:     "执行网络栈重置时出现错误",
				Output:      combined,
				NeedsReboot: true,
			}, nil
		}
		return &FixResult{
			FixID:       fixID,
			Title:       "重置 Windows 网络栈 (Winsock / TCP-IP)",
			Success:     true,
			Message:     "已重置 Winsock 目录和 TCP/IP 协议栈，请重启电脑使修复完全生效",
			Output:      combined,
			NeedsReboot: true,
		}, nil

	default:
		return &FixResult{
			FixID:   fixID,
			Title:   "网络栈修复",
			Success: false,
			Message: "未知的修复项: " + fixID,
		}, nil
	}
}
