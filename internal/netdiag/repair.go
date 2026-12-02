package netdiag

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type RepairPlan struct {
	FixID   string       `json:"fixId"`
	Preview string       `json:"preview"`
	Proxy   *ProxyState  `json:"-"`
	Routes  []RouteEntry `json:"-"`
	DNS     []DNSService `json:"-"`
}

func (e *Engine) PrepareFix(fixID string) (*RepairPlan, error) {
	plan := &RepairPlan{FixID: fixID}
	var lines []string
	switch fixID {
	case "clear_system_proxy":
		state, err := e.driver.GetSystemProxy()
		if err != nil {
			return nil, err
		}
		plan.Proxy = state
		lines = append(lines, "关闭下列系统代理设置")
		for _, ep := range state.Endpoints {
			lines = append(lines, fmt.Sprintf("%s %s · %s", ep.Service, ep.Protocol, net.JoinHostPort(ep.Host, fmt.Sprint(ep.Port))))
		}
		for _, pac := range state.PACUrls {
			lines = append(lines, "PAC · "+redactReportURLs(pac))
		}
	case "clean_routes":
		state, err := e.driver.GetAdaptersAndRoutes()
		if err != nil {
			return nil, err
		}
		if len(state.ActiveProxyProcesses) != 0 {
			return nil, fmt.Errorf("活动代理进程仍在运行：%s", strings.Join(state.ActiveProxyProcesses, ", "))
		}
		lines = append(lines, "清理下列虚拟接口路由")
		for _, route := range state.AnomalousRoutes {
			if isRouteRepairTarget(route) {
				plan.Routes = append(plan.Routes, route)
				lines = append(lines, fmt.Sprintf("%s · %s → %s", route.Interface, route.Destination, route.Gateway))
			}
		}
	case "reset_dns":
		state, err := e.driver.GetDNSState()
		if err != nil {
			return nil, err
		}
		lines = append(lines, "将下列接口的 DNS 恢复为自动获取")
		plan.DNS = suspiciousDNSSettings(state)
		for _, service := range plan.DNS {
			lines = append(lines, fmt.Sprintf("%s · %s", service.Name, strings.Join(service.Servers, ", ")))
		}
	case "reset_winsock":
		lines = append(lines, "重置本机的 Winsock 和 TCP/IP 网络栈。完成后需要重启系统。")
		if state, err := e.driver.GetDNSState(); err == nil {
			plan.DNS = state.Services
		}
		if state, err := e.driver.GetAdaptersAndRoutes(); err == nil {
			plan.Routes = append(state.DefaultRoutes, state.AnomalousRoutes...)
		}
	case "flush_dns":
		lines = []string{"刷新本机 DNS 缓存。"}
	default:
		return nil, fmt.Errorf("未知修复项：%s", fixID)
	}
	if len(lines) == 1 && fixID != "reset_winsock" && fixID != "flush_dns" {
		return nil, fmt.Errorf("当前没有可定位的修复目标")
	}
	sort.Strings(lines[1:])
	plan.Preview = strings.Join(lines, "\n")
	return plan, nil
}

func (e *Engine) ExecuteConfirmedFix(plan *RepairPlan) *FixResult {
	if plan == nil {
		return &FixResult{Message: "请先预览并确认修复"}
	}
	current, err := e.PrepareFix(plan.FixID)
	if err != nil || current.Preview != plan.Preview {
		return &FixResult{FixID: plan.FixID, Message: "网络配置已变化，请重新预览"}
	}
	var backup string
	if plan.FixID != "flush_dns" {
		backup, err = saveRepairSnapshot(current)
		if err != nil {
			return &FixResult{FixID: plan.FixID, Message: "无法保存修复前的配置：" + err.Error()}
		}
	}
	result := e.executeFix(plan.FixID)
	result.BackupPath = backup
	return result
}

func saveRepairSnapshot(plan *RepairPlan) (string, error) {
	config, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(config, "NetMedic", "repair-backups")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	file, err := os.CreateTemp(dir, "network-*.json")
	if err != nil {
		return "", err
	}
	var proxy *ProxyState
	if plan.Proxy != nil {
		copy := *plan.Proxy
		copy.EnvProxies = nil
		proxy = &copy
	}
	data := struct {
		FixID  string
		Proxy  *ProxyState
		Routes []RouteEntry
		DNS    []DNSService
	}{plan.FixID, proxy, plan.Routes, plan.DNS}
	enc := json.NewEncoder(file)
	enc.SetIndent("", "  ")
	err = enc.Encode(data)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		_ = os.Remove(file.Name())
		if err == nil {
			err = closeErr
		}
		return "", err
	}
	return file.Name(), nil
}

func suspiciousDNSSettings(state *DNSState) []DNSService {
	var targets []DNSService
	for _, svc := range state.Services {
		for _, server := range svc.Servers {
			if isSuspiciousDNS(server) {
				targets = append(targets, svc)
				break
			}
		}
	}
	return targets
}

func dnsTargetsReset(after *DNSState, targets []DNSService) bool {
	for _, target := range targets {
		found := false
		for _, svc := range after.Services {
			if target.ID != svc.ID {
				continue
			}
			found = true
			for _, server := range svc.Servers {
				if isSuspiciousDNS(server) {
					return false
				}
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func routesRemain(after *AdapterRouteState, targets []RouteEntry) bool {
	for _, target := range targets {
		for _, route := range after.AnomalousRoutes {
			if target.Interface == route.Interface && target.Destination == route.Destination && target.Gateway == route.Gateway {
				return true
			}
		}
	}
	return false
}

var reportURL = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s"<>]+`)

func redactReportURLs(text string) string {
	return reportURL.ReplaceAllStringFunc(text, redactProxyValue)
}

func redactProxyValue(value string) string {
	if strings.ContainsAny(value, "@?#") && !strings.Contains(value, "://") {
		return "[已隐藏]"
	}
	u, err := url.Parse(value)
	if err != nil {
		return "[已隐藏]"
	}
	if u.Host == "" && u.Scheme != "" {
		return value
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	if u.IsAbs() {
		u.Path, u.RawPath = "", ""
	}
	return u.String()
}
