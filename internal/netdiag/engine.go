package netdiag

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Engine coordinates cross-platform network diagnostics, repairs, and report export.
type Engine struct {
	driver PlatformDriver
}

// NewEngine creates a diagnostic engine for the current OS.
func NewEngine() *Engine {
	return &Engine{driver: NewPlatformDriver()}
}

// NewEngineWithDriver creates an engine with a custom driver (useful for tests).
func NewEngineWithDriver(d PlatformDriver) *Engine {
	return &Engine{driver: d}
}

func collectEnvProxies() map[string]string {
	keys := []string{
		"HTTP_PROXY", "http_proxy",
		"HTTPS_PROXY", "https_proxy",
		"ALL_PROXY", "all_proxy",
		"NO_PROXY", "no_proxy",
	}
	res := map[string]string{}
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			res[k] = v
		}
	}
	return res
}

// RunDiagnosis executes all diagnostic checks and builds a complete report.
func (e *Engine) RunDiagnosis() *DiagnosticReport {
	hostname, _ := os.Hostname()
	report := &DiagnosticReport{
		Timestamp:    time.Now(),
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		Hostname:     hostname,
		IsAdmin:      e.driver.IsAdmin(),
		RawSnapshots: map[string]string{},
	}

	proxyState, _ := e.driver.GetSystemProxy()
	if proxyState == nil {
		proxyState = &ProxyState{EnvProxies: collectEnvProxies()}
	}
	report.Proxy = proxyState
	report.RawSnapshots["proxy"] = proxyState.RawOutput

	adapterState, _ := e.driver.GetAdaptersAndRoutes()
	if adapterState == nil {
		adapterState = &AdapterRouteState{}
	}
	report.AdapterRoute = adapterState
	report.RawSnapshots["routes"] = adapterState.RawRoutes
	report.RawSnapshots["adapters"] = adapterState.RawAdapters

	dnsState, _ := e.driver.GetDNSState()
	if dnsState == nil {
		dnsState = &DNSState{HostsPath: e.driver.HostsFilePath()}
	}
	report.DNS = dnsState
	report.RawSnapshots["dns"] = dnsState.RawDNS

	connState := runConnectivityProbes(proxyState)
	report.Connectivity = connState

	// Evaluate findings across all 4 categories
	report.Items = append(report.Items, evaluateProxy(proxyState)...)
	report.Items = append(report.Items, evaluateAdaptersAndRoutes(adapterState, connState)...)
	report.Items = append(report.Items, evaluateDNS(dnsState)...)
	report.Items = append(report.Items, evaluateConnectivity(connState, proxyState)...)

	// Compute summary statistics and health score
	score := 100
	for _, item := range report.Items {
		report.Stats.Total++
		switch item.Status {
		case SeverityOK:
			report.Stats.OK++
		case SeverityInfo:
			report.Stats.Info++
		case SeverityWarn:
			report.Stats.Warn++
			score -= 15
		case SeverityError:
			report.Stats.Error++
			score -= 30
		}
		if item.Fixable {
			report.Stats.Fixable++
		}
	}
	if score < 0 {
		score = 0
	}
	report.HealthScore = score
	report.Conclusion = buildConclusion(report)
	return report
}

func evaluateProxy(p *ProxyState) []CheckItem {
	var items []CheckItem

	// 1. System Proxy & Port Liveness
	if len(p.Endpoints) == 0 && len(p.PACUrls) == 0 {
		items = append(items, CheckItem{
			ID:       "proxy_system",
			Category: CategoryProxy,
			Title:    "系统代理配置",
			Status:   SeverityOK,
			Summary:  "当前未开启系统代理，无代理残留风险",
			Detail:   "系统 HTTP / HTTPS / SOCKS 及 PAC 自动代理均处于关闭状态。",
		})
	} else {
		var deadEps []string
		var liveEps []string
		for _, ep := range p.Endpoints {
			label := fmt.Sprintf("[%s] %s %s:%d", ep.Service, ep.Protocol, ep.Host, ep.Port)
			if ep.Alive {
				liveEps = append(liveEps, label+" (端口正常)")
			} else {
				deadEps = append(deadEps, fmt.Sprintf("%s (端口无响应: %s)", label, ep.ProbeErr))
			}
		}

		if len(deadEps) > 0 {
			items = append(items, CheckItem{
				ID:         "proxy_system",
				Category:   CategoryProxy,
				Title:      "检测到失效的系统代理（幽灵代理）",
				Status:     SeverityError,
				Summary:    fmt.Sprintf("发现 %d 个已开启但端口无响应的系统代理，这是最常见的断网原因！", len(deadEps)),
				Detail:     "失效代理:\n" + strings.Join(deadEps, "\n"),
				Suggestion: "代理软件可能已关闭或异常退出，但未清除系统代理设置。建议点击「一键关闭系统代理」。",
				Fixable:    true,
				FixID:      "clear_system_proxy",
				FixLabel:   "关闭系统代理",
			})
		} else if len(liveEps) > 0 || len(p.PACUrls) > 0 {
			var detailLines []string
			if len(liveEps) > 0 {
				detailLines = append(detailLines, "活动代理:\n"+strings.Join(liveEps, "\n"))
			}
			if len(p.PACUrls) > 0 {
				detailLines = append(detailLines, "PAC 自动代理:\n"+strings.Join(p.PACUrls, "\n"))
			}
			items = append(items, CheckItem{
				ID:         "proxy_system",
				Category:   CategoryProxy,
				Title:      "系统代理已开启",
				Status:     SeverityInfo,
				Summary:    fmt.Sprintf("当前启用了 %d 个代理端口（均在监听）及 %d 个 PAC 配置", len(liveEps), len(p.PACUrls)),
				Detail:     strings.Join(detailLines, "\n\n"),
				Suggestion: "如果当前代理节点不可用导致网页打不开，也可以点击下方按钮临时关闭系统代理恢复直连。",
				Fixable:    true,
				FixID:      "clear_system_proxy",
				FixLabel:   "关闭系统代理",
			})
		}
	}

	// 2. Environment Variable Proxies
	if len(p.EnvProxies) > 0 {
		var keys []string
		for k := range p.EnvProxies {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var lines []string
		for _, k := range keys {
			lines = append(lines, fmt.Sprintf("%s=%s", k, p.EnvProxies[k]))
		}
		items = append(items, CheckItem{
			ID:         "proxy_env",
			Category:   CategoryProxy,
			Title:      "检测到代理环境变量",
			Status:     SeverityWarn,
			Summary:    fmt.Sprintf("发现 %d 个代理环境变量，可能影响终端/开发工具联网", len(p.EnvProxies)),
			Detail:     strings.Join(lines, "\n"),
			Suggestion: "如果终端 git/npm/curl 报错，请检查 ~/.zshrc、~/.bash_profile 或 Windows 系统环境变量中是否残留了上述变量。",
		})
	} else {
		items = append(items, CheckItem{
			ID:       "proxy_env",
			Category: CategoryProxy,
			Title:    "环境变量代理检查",
			Status:   SeverityOK,
			Summary:  "未检测到 HTTP_PROXY / ALL_PROXY 等环境变量残留",
			Detail:   "当前进程环境中没有配置代理变量。",
		})
	}

	return items
}

func evaluateAdaptersAndRoutes(ar *AdapterRouteState, conn *ConnectivityState) []CheckItem {
	var items []CheckItem

	// 1. Virtual Adapters
	var suspiciousAdapters []VirtualAdapter
	for _, va := range ar.VirtualAdapters {
		if va.Suspicious {
			suspiciousAdapters = append(suspiciousAdapters, va)
		}
	}

	if len(ar.VirtualAdapters) == 0 {
		items = append(items, CheckItem{
			ID:       "adapter_virtual",
			Category: CategoryAdapter,
			Title:    "虚拟网卡状态",
			Status:   SeverityOK,
			Summary:  "未发现异常 TUN/TAP 虚拟网卡",
			Detail:   "当前没有活动的代理 TUN/TAP 虚拟接口。",
		})
	} else {
		var lines []string
		for _, va := range ar.VirtualAdapters {
			addrInfo := ""
			if len(va.Addresses) > 0 {
				addrInfo = " [" + strings.Join(va.Addresses, ", ") + "]"
			}
			line := fmt.Sprintf("• %s (%s, %s)%s", va.Name, va.Type, va.Status, addrInfo)
			if va.Reason != "" {
				line += " - " + va.Reason
			}
			lines = append(lines, line)
		}

		status := SeverityInfo
		summary := fmt.Sprintf("检测到 %d 个虚拟网卡（TUN/VPN）处于活动状态", len(ar.VirtualAdapters))
		suggestion := "如果你正在使用 TUN 模式或 VPN，这是正常的；若已关闭代理仍断网，请清理异常路由。"
		if len(suspiciousAdapters) > 0 && conn != nil && !conn.DirectOK {
			status = SeverityError
			summary = fmt.Sprintf("检测到 %d 个虚拟网卡且当前直连不通，疑似 TUN 网卡残留接管流量", len(suspiciousAdapters))
			suggestion = "建议清理异常路由，或重新打开再正常关闭代理软件的 TUN 模式。"
		}

		items = append(items, CheckItem{
			ID:         "adapter_virtual",
			Category:   CategoryAdapter,
			Title:      "虚拟网卡状态 (TUN/TAP/VPN)",
			Status:     status,
			Summary:    summary,
			Detail:     strings.Join(lines, "\n"),
			Suggestion: suggestion,
		})
	}

	// 2. Routing Table Anomalies
	if len(ar.AnomalousRoutes) == 0 {
		var defLines []string
		for _, r := range ar.DefaultRoutes {
			defLines = append(defLines, fmt.Sprintf("default -> 网关 %s (接口 %s)", r.Gateway, r.Interface))
		}
		detail := "未检测到 198.18.0.0/15 (Fake-IP) 或 0.0.0.0/1 分片劫持路由。"
		if len(defLines) > 0 {
			detail += "\n当前默认路由:\n" + strings.Join(defLines, "\n")
		}
		items = append(items, CheckItem{
			ID:       "route_table",
			Category: CategoryAdapter,
			Title:    "系统路由表检查",
			Status:   SeverityOK,
			Summary:  "路由表正常，未发现 TUN/Fake-IP 异常路由劫持",
			Detail:   detail,
		})
	} else {
		var lines []string
		for _, r := range ar.AnomalousRoutes {
			lines = append(lines, fmt.Sprintf("• %s -> 网关 %s (接口 %s): %s", r.Destination, r.Gateway, r.Interface, r.Reason))
		}
		proxyRunning := len(ar.ActiveProxyProcesses) > 0
		networkHealthy := conn == nil || conn.DirectOK || conn.ProxyOK
		if proxyRunning && networkHealthy {
			detail := fmt.Sprintf("活跃代理进程: %s\n%s", strings.Join(ar.ActiveProxyProcesses, ", "), strings.Join(lines, "\n"))
			items = append(items, CheckItem{
				ID:         "route_table",
				Category:   CategoryAdapter,
				Title:      "TUN / Fake-IP 虚拟路由运行中",
				Status:     SeverityInfo,
				Summary:    fmt.Sprintf("检测到 %d 条 TUN / Fake-IP 路由，且代理内核（%s）正在运行，属于正常状态", len(ar.AnomalousRoutes), strings.Join(ar.ActiveProxyProcesses, ", ")),
				Detail:     detail,
				Suggestion: "当前代理正在通过这些虚拟路由接管流量，请勿在代理运行期间清理；若关闭代理后仍残留并导致断网，再点击清理。",
				Fixable:    false,
			})
		} else {
			status := SeverityWarn
			if conn != nil && !conn.DirectOK {
				status = SeverityError
			}
			items = append(items, CheckItem{
				ID:            "route_table",
				Category:      CategoryAdapter,
				Title:         "检测到虚拟网卡异常路由",
				Status:        status,
				Summary:       fmt.Sprintf("发现 %d 条 TUN / Fake-IP 相关路由，未检测到对应代理内核运行，可能导致断网", len(ar.AnomalousRoutes)),
				Detail:        strings.Join(lines, "\n"),
				Suggestion:    "如当前未开启 VPN/TUN 代理，建议点击「清理异常虚拟路由」恢复正常路由表。",
				Fixable:       true,
				FixID:         "clean_routes",
				FixLabel:      "清理异常虚拟路由",
				RequiresAdmin: true,
			})
		}
	}

	return items
}

func evaluateDNS(d *DNSState) []CheckItem {
	var items []CheckItem

	// 1. DNS Servers & Resolution
	if !d.ResolveOK {
		detail := fmt.Sprintf("当前 DNS 服务器: %s\n解析错误: %s", strings.Join(d.Servers, ", "), d.ResolveErr)
		items = append(items, CheckItem{
			ID:            "dns_resolve",
			Category:      CategoryDNS,
			Title:         "DNS 域名解析失败",
			Status:        SeverityError,
			Summary:       "系统无法正常解析域名，网页将提示「找不到服务器 IP」",
			Detail:        detail,
			Suggestion:    "常见原因是代理软件修改了 DNS 为 127.0.0.1 或 198.18.x.x 后异常退出。建议点击「重置 DNS 为自动获取」。",
			Fixable:       true,
			FixID:         "reset_dns",
			FixLabel:      "重置 DNS 为自动获取",
			RequiresAdmin: true,
		})
	} else if len(d.SuspiciousServers) > 0 {
		items = append(items, CheckItem{
			ID:            "dns_resolve",
			Category:      CategoryDNS,
			Title:         "DNS 指向本地/代理地址",
			Status:        SeverityWarn,
			Summary:       fmt.Sprintf("检测到本地或 Fake-IP DNS (%s)，目前可解析但关闭代理后易断网", strings.Join(d.SuspiciousServers, ", ")),
			Detail:        fmt.Sprintf("所有 DNS 服务器: %s\n解析耗时: %dms\n说明: %s", strings.Join(d.Servers, ", "), d.ResolveLatencyMs, d.ResolveErr),
			Suggestion:    "若代理已关闭或遇到部分网站打不开，可点击「重置 DNS 为自动获取」恢复默认 DNS。",
			Fixable:       true,
			FixID:         "reset_dns",
			FixLabel:      "重置 DNS 为自动获取",
			RequiresAdmin: true,
		})
	} else {
		srvList := "自动获取 (DHCP)"
		if len(d.Servers) > 0 {
			srvList = strings.Join(d.Servers, ", ")
		}
		items = append(items, CheckItem{
			ID:       "dns_resolve",
			Category: CategoryDNS,
			Title:    "DNS 配置与解析",
			Status:   SeverityOK,
			Summary:  fmt.Sprintf("DNS 解析正常（耗时 %dms）", d.ResolveLatencyMs),
			Detail:   fmt.Sprintf("当前 DNS 服务器: %s", srvList),
			Fixable:  true,
			FixID:    "flush_dns",
			FixLabel: "刷新 DNS 缓存",
		})
	}

	// 2. Hosts file
	if len(d.HostsWarnings) > 0 {
		items = append(items, CheckItem{
			ID:         "dns_hosts",
			Category:   CategoryDNS,
			Title:      "Hosts 文件存在异常条目",
			Status:     SeverityWarn,
			Summary:    fmt.Sprintf("发现 %d 条可疑 Hosts 映射（共 %d 条自定义记录）", len(d.HostsWarnings), d.HostsCustomCount),
			Detail:     fmt.Sprintf("文件路径: %s\n%s", d.HostsPath, strings.Join(d.HostsWarnings, "\n")),
			Suggestion: "请检查上述域名是否被旧代理或加速工具劫持，必要时手动编辑移除。",
		})
	} else {
		items = append(items, CheckItem{
			ID:       "dns_hosts",
			Category: CategoryDNS,
			Title:    "Hosts 文件检查",
			Status:   SeverityOK,
			Summary:  fmt.Sprintf("Hosts 文件正常（自定义记录 %d 条）", d.HostsCustomCount),
			Detail:   fmt.Sprintf("文件路径: %s，未发现常见域名劫持或 Fake-IP 残留。", d.HostsPath),
		})
	}

	return items
}

func evaluateConnectivity(c *ConnectivityState, p *ProxyState) []CheckItem {
	var items []CheckItem

	var lines []string
	for _, pr := range c.Probes {
		icon := "✓"
		if !pr.Success {
			icon = "✗"
		}
		extra := fmt.Sprintf("%dms", pr.LatencyMs)
		if pr.Error != "" {
			extra += " - " + pr.Error
		}
		lines = append(lines, fmt.Sprintf("%s [%s] %s (%s)", icon, pr.Mode, pr.Name, extra))
	}

	if c.DirectOK && c.ProxyTested && !c.ProxyOK {
		items = append(items, CheckItem{
			ID:         "conn_compare",
			Category:   CategoryConnectivity,
			Title:      "直连正常，但系统代理通道不通",
			Status:     SeverityError,
			Summary:    fmt.Sprintf("绕过代理直连互联网正常，但通过系统代理 %s 访问失败", c.TestedProxyURL),
			Detail:     strings.Join(lines, "\n"),
			Suggestion: "问题 100% 出在代理配置或代理节点失效！点击「关闭系统代理」即可立即恢复正常上网。",
			Fixable:    true,
			FixID:      "clear_system_proxy",
			FixLabel:   "关闭系统代理恢复直连",
		})
	} else if !c.DirectOK {
		fixID := "flush_dns"
		fixLabel := "刷新 DNS 缓存"
		if runtime.GOOS == "windows" {
			fixID = "reset_winsock"
			fixLabel = "重置 Windows 网络栈"
		}
		items = append(items, CheckItem{
			ID:            "conn_compare",
			Category:      CategoryConnectivity,
			Title:         "直连互联网异常",
			Status:        SeverityError,
			Summary:       "绕过系统代理后依然无法访问外部测试地址",
			Detail:        strings.Join(lines, "\n"),
			Suggestion:    "请检查 Wi-Fi/网线连接，或清理上方检测到的虚拟网卡/路由异常与 DNS 异常。",
			Fixable:       true,
			FixID:         fixID,
			FixLabel:      fixLabel,
			RequiresAdmin: true,
		})
	} else {
		summary := "直连互联网正常"
		if c.ProxyTested && c.ProxyOK {
			summary = fmt.Sprintf("直连与系统代理 (%s) 均正常连通", c.TestedProxyURL)
		}
		items = append(items, CheckItem{
			ID:       "conn_compare",
			Category: CategoryConnectivity,
			Title:    "网络连通性对比测试",
			Status:   SeverityOK,
			Summary:  summary,
			Detail:   strings.Join(lines, "\n"),
		})
	}

	return items
}

func buildConclusion(r *DiagnosticReport) string {
	if r.Stats.Error == 0 && r.Stats.Warn == 0 {
		return "网络与代理配置非常健康，未发现异常。"
	}
	if r.Stats.Error > 0 {
		return fmt.Sprintf("发现 %d 个严重网络问题、%d 个警告项，建议优先使用「一键修复」处理。", r.Stats.Error, r.Stats.Warn)
	}
	return fmt.Sprintf("网络基本可用，但发现 %d 个潜在配置隐患，可按需清理。", r.Stats.Warn)
}

// ExecuteFix runs a single repair action by FixID.
func (e *Engine) ExecuteFix(fixID string) *FixResult {
	switch fixID {
	case "clear_system_proxy":
		res, _ := e.driver.ClearSystemProxy()
		return res
	case "clean_routes":
		res, _ := e.driver.FixRoutesAndAdapters(fixID)
		return res
	case "reset_dns", "flush_dns", "reset_winsock":
		res, _ := e.driver.FixDNSAndStack(fixID)
		return res
	default:
		return &FixResult{
			FixID:   fixID,
			Title:   "未知修复项",
			Success: false,
			Message: "不支持的修复操作: " + fixID,
		}
	}
}

// FixAllSafe runs all safe automatic fixes for current error/warn findings.
func (e *Engine) FixAllSafe(report *DiagnosticReport) []*FixResult {
	if report == nil {
		report = e.RunDiagnosis()
	}
	seen := map[string]bool{}
	var results []*FixResult
	for _, item := range report.Items {
		if !item.Fixable || item.FixID == "" || seen[item.FixID] {
			continue
		}
		// Only auto-fix items that actually have error or warn status
		if item.Status != SeverityError && item.Status != SeverityWarn {
			continue
		}
		// Never auto-run Winsock reset without explicit click since it requires reboot
		if item.FixID == "reset_winsock" {
			continue
		}
		seen[item.FixID] = true
		results = append(results, e.ExecuteFix(item.FixID))
	}
	return results
}

// FormatReportMarkdown generates a clean, shareable diagnostic report for troubleshooting.
func FormatReportMarkdown(r *DiagnosticReport) string {
	if r == nil {
		return "暂无诊断数据"
	}
	var b strings.Builder
	b.WriteString("# NetMedic 网络代理诊断报告\n\n")
	b.WriteString(fmt.Sprintf("- **检测时间**: %s\n", r.Timestamp.Format("2006-01-02 15:04:05")))
	b.WriteString(fmt.Sprintf("- **系统环境**: %s / %s\n", r.OS, r.Arch))
	b.WriteString(fmt.Sprintf("- **管理员权限**: %v\n", r.IsAdmin))
	b.WriteString(fmt.Sprintf("- **健康评分**: %d / 100\n", r.HealthScore))
	b.WriteString(fmt.Sprintf("- **诊断结论**: %s\n\n", r.Conclusion))

	b.WriteString("## 检测项摘要\n\n")
	for _, item := range r.Items {
		tag := "[正常]"
		switch item.Status {
		case SeverityError:
			tag = "[异常]"
		case SeverityWarn:
			tag = "[警告]"
		case SeverityInfo:
			tag = "[提示]"
		}
		b.WriteString(fmt.Sprintf("### %s %s\n", tag, item.Title))
		b.WriteString(fmt.Sprintf("- 摘要: %s\n", item.Summary))
		if item.Detail != "" {
			b.WriteString("```text\n" + item.Detail + "\n```\n")
		}
		if item.Suggestion != "" {
			b.WriteString(fmt.Sprintf("- 建议: %s\n", item.Suggestion))
		}
		b.WriteString("\n")
	}

	b.WriteString("## 原始网络快照\n\n")
	for _, key := range []string{"proxy", "dns", "routes"} {
		if snap := strings.TrimSpace(r.RawSnapshots[key]); snap != "" {
			if len(snap) > 4000 {
				snap = snap[:4000] + "\n... (已截断)"
			}
			b.WriteString(fmt.Sprintf("### Snapshot: %s\n```text\n%s\n```\n\n", key, snap))
		}
	}

	return b.String()
}
