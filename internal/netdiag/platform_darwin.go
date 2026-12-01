//go:build darwin

package netdiag

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type darwinDriver struct{}

func NewPlatformDriver() PlatformDriver {
	return &darwinDriver{}
}

func (d *darwinDriver) IsAdmin() bool {
	return os.Geteuid() == 0
}

func (d *darwinDriver) HostsFilePath() string {
	return "/etc/hosts"
}

// listActiveNetworkServices returns enabled macOS network services (e.g. Wi-Fi, Ethernet).
func (d *darwinDriver) listActiveNetworkServices() ([]string, error) {
	out, err := runCmd(5*time.Second, "networksetup", "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	var services []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services, nil
}

func parseNetworksetupProxy(service, protocol, out string) (ProxyEndpoint, bool) {
	ep := ProxyEndpoint{
		Service:  service,
		Protocol: protocol,
	}
	for _, line := range strings.Split(out, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		switch k {
		case "Enabled":
			ep.Enabled = strings.EqualFold(v, "Yes")
		case "Server":
			ep.Host = v
		case "Port":
			if p, err := strconv.Atoi(v); err == nil {
				ep.Port = p
			}
		}
	}
	return ep, ep.Enabled && ep.Host != "" && ep.Port > 0
}

func (d *darwinDriver) GetSystemProxy() (*ProxyState, error) {
	state := &ProxyState{
		EnvProxies: collectEnvProxies(),
	}

	var rawBuilder strings.Builder
	if scOut, err := runCmd(5*time.Second, "scutil", "--proxy"); err == nil {
		rawBuilder.WriteString("=== scutil --proxy ===\n")
		rawBuilder.WriteString(scOut)
		rawBuilder.WriteString("\n\n")
	}

	services, err := d.listActiveNetworkServices()
	if err != nil {
		state.RawOutput = rawBuilder.String()
		return state, err
	}

	for _, svc := range services {
		checks := []struct {
			flag  string
			proto string
		}{
			{"-getwebproxy", "HTTP"},
			{"-getsecurewebproxy", "HTTPS"},
			{"-getsocksfirewallproxy", "SOCKS"},
		}
		for _, c := range checks {
			out, err := runCmd(4*time.Second, "networksetup", c.flag, svc)
			if err != nil {
				continue
			}
			if ep, active := parseNetworksetupProxy(svc, c.proto, out); active {
				alive, _, probeErr := probeTCP(ep.Host, ep.Port, 1500*time.Millisecond)
				ep.Alive = alive
				ep.ProbeErr = probeErr
				state.Endpoints = append(state.Endpoints, ep)
			}
		}

		// Check PAC auto proxy
		if pacOut, err := runCmd(4*time.Second, "networksetup", "-getautoproxyurl", svc); err == nil {
			var pacEnabled bool
			var pacURL string
			for _, line := range strings.Split(pacOut, "\n") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) != 2 {
					continue
				}
				k := strings.TrimSpace(parts[0])
				v := strings.TrimSpace(parts[1])
				if k == "Enabled" && strings.EqualFold(v, "Yes") {
					pacEnabled = true
				}
				if k == "URL" && v != "(null)" && v != "" {
					pacURL = v
				}
			}
			if pacEnabled && pacURL != "" {
				state.PACUrls = append(state.PACUrls, fmt.Sprintf("%s: %s", svc, pacURL))
			}
		}

		// Bypass domains
		if bypassOut, err := runCmd(4*time.Second, "networksetup", "-getproxybypassdomains", svc); err == nil {
			for _, line := range strings.Split(bypassOut, "\n") {
				line = strings.TrimSpace(line)
				if line != "" && !strings.Contains(line, "There aren't any bypass domains") {
					state.BypassList = append(state.BypassList, line)
				}
			}
		}
	}

	state.RawOutput = rawBuilder.String()
	return state, nil
}

func (d *darwinDriver) ClearSystemProxy() (*FixResult, error) {
	services, err := d.listActiveNetworkServices()
	if err != nil {
		return &FixResult{
			FixID:   "clear_system_proxy",
			Title:   "关闭系统代理",
			Success: false,
			Message: fmt.Sprintf("获取网络服务列表失败: %v", err),
		}, err
	}

	var logs []string
	var failed []string
	for _, svc := range services {
		cmds := [][]string{
			{"-setwebproxystate", svc, "off"},
			{"-setsecurewebproxystate", svc, "off"},
			{"-setsocksfirewallproxystate", svc, "off"},
			{"-setautoproxystate", svc, "off"},
		}
		for _, args := range cmds {
			out, err := runCmd(5*time.Second, "networksetup", args...)
			if err != nil {
				failed = append(failed, fmt.Sprintf("%s (%s): %v %s", svc, args[0], err, out))
			}
		}
		logs = append(logs, fmt.Sprintf("已清理网络服务 [%s] 的 HTTP/HTTPS/SOCKS/PAC 代理", svc))
	}

	if len(failed) > 0 {
		// Retry with macOS admin authorization dialog if permission denied
		if err := d.runElevatedClearProxy(services); err == nil {
			return &FixResult{
				FixID:   "clear_system_proxy",
				Title:   "关闭系统代理",
				Success: true,
				Message: fmt.Sprintf("已通过管理员授权关闭 %d 个网络服务的系统代理", len(services)),
				Output:  strings.Join(logs, "\n"),
			}, nil
		}
		return &FixResult{
			FixID:         "clear_system_proxy",
			Title:         "关闭系统代理",
			Success:       false,
			RequiresAdmin: true,
			Message:       "部分网络服务代理清理失败，需要管理员权限",
			Output:        strings.Join(failed, "\n"),
		}, nil
	}

	return &FixResult{
		FixID:   "clear_system_proxy",
		Title:   "关闭系统代理",
		Success: true,
		Message: fmt.Sprintf("已成功关闭 %d 个网络服务的系统代理（HTTP/HTTPS/SOCKS/PAC）", len(services)),
		Output:  strings.Join(logs, "\n"),
	}, nil
}

func (d *darwinDriver) runElevatedClearProxy(services []string) error {
	var parts []string
	for _, svc := range services {
		esc := strings.ReplaceAll(svc, "'", "'\\''")
		parts = append(parts,
			fmt.Sprintf("networksetup -setwebproxystate '%s' off", esc),
			fmt.Sprintf("networksetup -setsecurewebproxystate '%s' off", esc),
			fmt.Sprintf("networksetup -setsocksfirewallproxystate '%s' off", esc),
			fmt.Sprintf("networksetup -setautoproxystate '%s' off", esc),
		)
	}
	return runDarwinAdminShell(strings.Join(parts, " && "))
}

func (d *darwinDriver) GetAdaptersAndRoutes() (*AdapterRouteState, error) {
	state := &AdapterRouteState{
		ActiveProxyProcesses: detectActiveProxyProcesses(),
	}

	// 1. Inspect interfaces via Go net.Interfaces + ifconfig
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			isVirt, kind := isVirtualAdapterKeyword(iface.Name)
			if !isVirt {
				continue
			}
			addrs, _ := iface.Addrs()
			var addrStrs []string
			hasFakeIP := false
			hasIPv4 := false
			for _, a := range addrs {
				s := a.String()
				addrStrs = append(addrStrs, s)
				if strings.HasPrefix(s, "198.18.") || strings.HasPrefix(s, "198.19.") {
					hasFakeIP = true
				}
				if ip, _, err := net.ParseCIDR(s); err == nil && ip.To4() != nil {
					hasIPv4 = true
				}
			}
			// macOS always creates several system utun interfaces with only link-local IPv6;
			// focus on interfaces with IPv4 or Fake-IP addresses.
			if strings.HasPrefix(iface.Name, "utun") && !hasIPv4 {
				continue
			}

			status := "down"
			if iface.Flags&net.FlagUp != 0 {
				status = "up"
			}
			va := VirtualAdapter{
				Name:        iface.Name,
				Description: "macOS 虚拟隧道网卡",
				Type:        kind,
				Status:      status,
				Addresses:   addrStrs,
			}
			if hasFakeIP {
				va.Suspicious = true
				va.Reason = "绑定了 198.18.x.x Fake-IP 网段，通常由代理 TUN 模式创建"
			}
			state.VirtualAdapters = append(state.VirtualAdapters, va)
		}
	}

	if ifOut, err := runCmd(5*time.Second, "ifconfig"); err == nil {
		state.RawAdapters = ifOut
	}

	// 2. Parse IPv4 routes via netstat -rn -f inet
	routeOut, err := runCmd(5*time.Second, "netstat", "-rn", "-f", "inet")
	if err != nil {
		return state, err
	}
	state.RawRoutes = routeOut

	for _, line := range strings.Split(routeOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		dest, gw, flags, netif := fields[0], fields[1], fields[2], fields[3]
		if dest == "Destination" || dest == "Internet:" || dest == "Routing" {
			continue
		}
		entry := RouteEntry{
			Destination: dest,
			Gateway:     gw,
			Flags:       flags,
			Interface:   netif,
		}

		if dest == "default" {
			if strings.HasPrefix(netif, "utun") || strings.HasPrefix(netif, "ppp") {
				entry.Suspicious = true
				entry.Reason = fmt.Sprintf("默认路由指向虚拟网卡 %s，若代理软件已退出会导致完全断网", netif)
				state.AnomalousRoutes = append(state.AnomalousRoutes, entry)
			}
			state.DefaultRoutes = append(state.DefaultRoutes, entry)
			continue
		}

		// Detect split-tunnel / Fake-IP hijack routes commonly left behind by TUN mode
		if dest == "0/1" || dest == "0.0.0.0/1" || dest == "128.0/1" || dest == "128.0.0.0/1" {
			entry.Suspicious = true
			entry.Reason = fmt.Sprintf("检测到接管全局流量的分片路由 (%s -> %s)，常见于 VPN/TUN 异常退出残留", dest, netif)
			state.AnomalousRoutes = append(state.AnomalousRoutes, entry)
		} else if strings.HasPrefix(dest, "198.18") {
			entry.Suspicious = true
			entry.Reason = fmt.Sprintf("检测到代理 Fake-IP 路由 (%s -> %s)", dest, netif)
			state.AnomalousRoutes = append(state.AnomalousRoutes, entry)
		}
	}

	return state, nil
}

func (d *darwinDriver) FixRoutesAndAdapters(fixID string) (*FixResult, error) {
	// Clean up lingering TUN/Fake-IP routes (ignore errors for routes that don't exist)
	cmds := []string{
		"route -n delete -net 198.18.0.0/15 2>/dev/null || true",
		"route -n delete -net 0.0.0.0/1 2>/dev/null || true",
		"route -n delete -net 128.0.0.0/1 2>/dev/null || true",
	}
	// If default route is stuck on a utun interface, remove only that utun default route
	if ar, err := d.GetAdaptersAndRoutes(); err == nil {
		for _, r := range ar.DefaultRoutes {
			if strings.HasPrefix(r.Interface, "utun") {
				cmds = append(cmds, fmt.Sprintf("route -n delete default -ifscope %s 2>/dev/null || route -n delete default -interface %s 2>/dev/null || true", r.Interface, r.Interface))
			}
		}
	}

	script := strings.Join(cmds, "; ")
	var err error
	var out string
	if d.IsAdmin() {
		out, err = runCmd(10*time.Second, "sh", "-c", script)
	} else {
		err = runDarwinAdminShell(script)
	}
	if err != nil {
		return &FixResult{
			FixID:         fixID,
			Title:         "清理异常虚拟路由",
			Success:       false,
			RequiresAdmin: true,
			Message:       fmt.Sprintf("清理路由失败（需要管理员授权）: %v", err),
			Output:        out,
		}, nil
	}

	return &FixResult{
		FixID:   fixID,
		Title:   "清理异常虚拟路由",
		Success: true,
		Message: "已清理残留的 TUN / Fake-IP 异常路由（198.18.0.0/15、0.0.0.0/1、128.0.0.0/1）",
		Output:  out,
	}, nil
}

func (d *darwinDriver) GetDNSState() (*DNSState, error) {
	state := &DNSState{
		HostsPath: d.HostsFilePath(),
	}

	dnsOut, _ := runCmd(5*time.Second, "scutil", "--dns")
	state.RawDNS = dnsOut

	seen := map[string]bool{}
	re := regexp.MustCompile(`nameserver\[\d+\]\s*:\s*([0-9a-fA-F:.]+)`)
	for _, m := range re.FindAllStringSubmatch(dnsOut, -1) {
		ip := strings.TrimSpace(m[1])
		if ip != "" && !seen[ip] {
			seen[ip] = true
			state.Servers = append(state.Servers, ip)
			if isSuspiciousDNS(ip) {
				state.SuspiciousServers = append(state.SuspiciousServers, ip)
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

func (d *darwinDriver) FixDNSAndStack(fixID string) (*FixResult, error) {
	switch fixID {
	case "reset_dns":
		services, err := d.listActiveNetworkServices()
		if err != nil {
			return &FixResult{FixID: fixID, Title: "重置 DNS 为自动获取", Success: false, Message: err.Error()}, err
		}
		var parts []string
		for _, svc := range services {
			if _, err := runCmd(5*time.Second, "networksetup", "-setdnsservers", svc, "Empty"); err != nil {
				esc := strings.ReplaceAll(svc, "'", "'\\''")
				parts = append(parts, fmt.Sprintf("networksetup -setdnsservers '%s' Empty", esc))
			}
		}
		if len(parts) > 0 {
			if err := runDarwinAdminShell(strings.Join(parts, " && ")); err != nil {
				return &FixResult{
					FixID:         fixID,
					Title:         "重置 DNS 为自动获取",
					Success:       false,
					RequiresAdmin: true,
					Message:       fmt.Sprintf("重置 DNS 需要管理员授权: %v", err),
				}, nil
			}
		}
		// Also flush cache
		_, _ = runCmd(5*time.Second, "dscacheutil", "-flushcache")
		return &FixResult{
			FixID:   fixID,
			Title:   "重置 DNS 为自动获取",
			Success: true,
			Message: fmt.Sprintf("已将 %d 个网络服务的 DNS 重置为自动获取（DHCP）并刷新缓存", len(services)),
		}, nil

	case "flush_dns":
		script := "dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true"
		var err error
		if d.IsAdmin() {
			_, err = runCmd(8*time.Second, "sh", "-c", script)
		} else {
			err = runDarwinAdminShell(script)
		}
		if err != nil {
			return &FixResult{
				FixID:         fixID,
				Title:         "刷新系统 DNS 缓存",
				Success:       false,
				RequiresAdmin: true,
				Message:       fmt.Sprintf("刷新 DNS 缓存需要管理员授权: %v", err),
			}, nil
		}
		return &FixResult{
			FixID:   fixID,
			Title:   "刷新系统 DNS 缓存",
			Success: true,
			Message: "已刷新 macOS DNS 缓存并重启 mDNSResponder",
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

// runDarwinAdminShell prompts macOS native authorization dialog via osascript.
func runDarwinAdminShell(shellCmd string) error {
	escaped := strings.ReplaceAll(shellCmd, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	appleScript := fmt.Sprintf(`do shell script "%s" with administrator privileges`, escaped)
	_, err := runCmd(30*time.Second, "osascript", "-e", appleScript)
	return err
}
