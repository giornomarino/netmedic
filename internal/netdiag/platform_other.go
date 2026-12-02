//go:build !darwin && !windows

package netdiag

import "fmt"

import "os"

type otherDriver struct{}

func NewPlatformDriver() PlatformDriver {
	return &otherDriver{}
}

func (o *otherDriver) IsAdmin() bool {
	return os.Geteuid() == 0
}

func (o *otherDriver) HostsFilePath() string {
	return "/etc/hosts"
}

func (o *otherDriver) GetSystemProxy() (*ProxyState, error) {
	return &ProxyState{EnvProxies: collectEnvProxies()}, nil
}

func (o *otherDriver) ClearSystemProxy() (*FixResult, error) {
	return &FixResult{
		FixID:   "clear_system_proxy",
		Title:   "关闭系统代理",
		Success: false,
		Message: "当前操作系统暂不支持自动清理系统代理",
	}, nil
}

func (o *otherDriver) GetAdaptersAndRoutes() (*AdapterRouteState, error) {
	return &AdapterRouteState{}, nil
}

func (o *otherDriver) FixRoutesAndAdapters(fixID string) (*FixResult, error) {
	return &FixResult{FixID: fixID, Success: false, Message: "当前操作系统暂不支持"}, nil
}

func (o *otherDriver) GetDNSState() (*DNSState, error) {
	return &DNSState{HostsPath: o.HostsFilePath()}, nil
}

func (o *otherDriver) FixDNSAndStack(fixID string) (*FixResult, error) {
	return &FixResult{FixID: fixID, Success: false, Message: "当前操作系统暂不支持"}, nil
}

func (o *otherDriver) DisableDeadProxy(ProxyEndpoint) error {
	return fmt.Errorf("此平台不支持修复系统代理")
}

func isRouteRepairTarget(RouteEntry) bool { return false }
