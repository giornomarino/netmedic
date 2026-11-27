package netdiag

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// PlatformDriver abstracts OS-specific network inspection and repair commands.
type PlatformDriver interface {
	IsAdmin() bool
	GetSystemProxy() (*ProxyState, error)
	ClearSystemProxy() (*FixResult, error)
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
