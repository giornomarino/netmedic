package netdiag

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// PlatformDriver abstracts OS-specific network inspection and repair commands.
type PlatformDriver interface {
	IsAdmin() bool
	GetSystemProxy() (*ProxyState, error)
	ClearSystemProxy() (*FixResult, error)
	DisableDeadProxy(ProxyEndpoint) error
	GetAdaptersAndRoutes() (*AdapterRouteState, error)
	FixRoutesAndAdapters(fixID string) (*FixResult, error)
	GetDNSState() (*DNSState, error)
	FixDNSAndStack(fixID string) (*FixResult, error)
	HostsFilePath() string
}

// runCmd executes a command with a timeout and returns combined stdout/stderr.
func runCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	hideWindow(cmd)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	output := strings.TrimSpace(out.String())
	if ctx.Err() == context.DeadlineExceeded {
		return output, fmt.Errorf("command timed out: %s %s", name, strings.Join(args, " "))
	}
	return output, err
}

// isSuspiciousDNS returns true if a DNS address is commonly left behind by local
// proxy tools (Fake-IP / local DNS forwarders like 127.0.0.1, 198.18.0.x).
func isSuspiciousDNS(ip string) bool {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return false
	}
	if ip == "127.0.0.1" || ip == "::1" || ip == "0.0.0.0" {
		return true
	}
	if strings.HasPrefix(ip, "198.18.") || strings.HasPrefix(ip, "198.19.") {
		return true
	}
	return false
}

// isVirtualAdapterKeyword checks whether an adapter name or description looks like
// a proxy/VPN virtual interface (TUN/TAP/Wintun/Clash/Mihomo/Sing-box/Surge/etc.).
func isVirtualAdapterKeyword(text string) (bool, string) {
	lower := strings.ToLower(text)
	keywords := []struct {
		match string
		kind  string
	}{
		{"clash", "tun"},
		{"mihomo", "tun"},
		{"sing-box", "tun"},
		{"singbox", "tun"},
		{"wintun", "tun"},
		{"meta", "tun"},
		{"v2ray", "tun"},
		{"xray", "tun"},
		{"shadowsocks", "tun"},
		{"surge", "tun"},
		{"loon", "tun"},
		{"flclash", "tun"},
		{"hiddify", "tun"},
		{"nekoray", "tun"},
		{"nekobox", "tun"},
		{"tap-windows", "tap"},
		{"openvpn", "tap"},
		{"wireguard", "vpn"},
		{"tailscale", "vpn"},
		{"zerotier", "vpn"},
		{"tun", "tun"},
		{"utun", "tun"},
	}
	for _, kw := range keywords {
		if strings.Contains(lower, kw.match) {
			return true, kw.kind
		}
	}
	return false, ""
}

// detectActiveProxyProcesses returns deduplicated names of running proxy/VPN core processes.
func detectActiveProxyProcesses() []string {
	var raw string
	var err error
	if runtime.GOOS == "windows" {
		raw, err = runCmd(3*time.Second, "tasklist", "/FO", "CSV", "/NH")
	} else {
		raw, err = runCmd(3*time.Second, "ps", "-A", "-o", "comm=")
	}
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil
	}
	return parseProxyProcesses(raw, runtime.GOOS == "windows")
}

func parseProxyProcesses(raw string, isWindows bool) []string {
	known := []string{
		"mihomo",
		"clash-meta",
		"clash-verge",
		"verge-mihomo",
		"clash",
		"sing-box",
		"singbox",
		"xray",
		"v2ray",
		"surge",
		"flclash",
		"hiddify",
		"nekobox",
		"nekoray",
		"ss-local",
		"shadowsocks",
		"trojan",
		"wireguard",
		"tailscaled",
		"openvpn",
	}
	seen := map[string]struct{}{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var proc string
		if isWindows {
			if idx := strings.Index(line, ","); idx > 0 {
				proc = strings.Trim(line[:idx], "\" ")
			}
		} else {
			proc = filepath.Base(line)
		}
		lower := strings.ToLower(strings.TrimSuffix(proc, ".exe"))
		if lower == "" || strings.Contains(lower, "netmedic") {
			continue
		}
		for _, kw := range known {
			if lower == kw || strings.Contains(lower, kw) {
				seen[proc] = struct{}{}
				break
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	res := make([]string, 0, len(seen))
	for name := range seen {
		res = append(res, name)
	}
	sort.Strings(res)
	return res
}
