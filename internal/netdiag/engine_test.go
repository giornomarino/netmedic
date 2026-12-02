package netdiag

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type mockDriver struct {
	proxy        *ProxyState
	adapterRoute *AdapterRouteState
	dns          *DNSState
	cleared      bool
	fixedRoutes  bool
	fixedDNS     bool
}

func (m *mockDriver) IsAdmin() bool         { return true }
func (m *mockDriver) HostsFilePath() string { return "/etc/hosts" }
func (m *mockDriver) GetSystemProxy() (*ProxyState, error) {
	return m.proxy, nil
}
func (m *mockDriver) ClearSystemProxy() (*FixResult, error) {
	m.cleared = true
	return &FixResult{FixID: "clear_system_proxy", Success: true, Message: "cleared"}, nil
}
func (m *mockDriver) DisableDeadProxy(ProxyEndpoint) error {
	m.cleared = true
	copy := *m.proxy
	copy.Endpoints = nil
	m.proxy = &copy
	return nil
}
func (m *mockDriver) GetAdaptersAndRoutes() (*AdapterRouteState, error) {
	return m.adapterRoute, nil
}
func (m *mockDriver) FixRoutesAndAdapters(fixID string) (*FixResult, error) {
	m.fixedRoutes = true
	return &FixResult{FixID: fixID, Success: true, Message: "routes cleaned"}, nil
}
func (m *mockDriver) GetDNSState() (*DNSState, error) {
	return m.dns, nil
}
func (m *mockDriver) FixDNSAndStack(fixID string) (*FixResult, error) {
	m.fixedDNS = true
	return &FixResult{FixID: fixID, Success: true, Message: "dns fixed"}, nil
}

func TestEvaluateDeadProxyAndFixAll(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	drv := &mockDriver{
		proxy: &ProxyState{
			Endpoints: []ProxyEndpoint{
				{Service: "Wi-Fi", Protocol: "HTTP", Host: "127.0.0.1", Port: 7890, Enabled: true, Alive: false, ProbeErr: "connection refused", Refused: true},
			},
			EnvProxies: map[string]string{},
		},
		adapterRoute: &AdapterRouteState{
			AnomalousRoutes: []RouteEntry{
				{Destination: "198.18.0.0/15", Gateway: "utun3", Interface: "utun3", Suspicious: true, Reason: "Fake-IP"},
			},
		},
		dns: &DNSState{
			Servers:           []string{"198.18.0.2"},
			SuspiciousServers: []string{"198.18.0.2"},
			ResolveOK:         false,
			ResolveErr:        "i/o timeout",
		},
	}

	eng := NewEngineWithDriver(drv)
	report := eng.RunDiagnosis()

	if report.Stats.Error < 2 {
		t.Fatalf("expected at least 2 errors (dead proxy + dns failure), got %d", report.Stats.Error)
	}
	if report.HealthScore >= 70 {
		t.Fatalf("expected low health score for broken proxy+dns, got %d", report.HealthScore)
	}

	results := eng.FixAllSafe(report)
	t.Cleanup(func() {
		for _, result := range results {
			if result.BackupPath != "" {
				_ = os.Remove(result.BackupPath)
			}
		}
	})
	if len(results) != 1 || !drv.cleared || drv.fixedRoutes || drv.fixedDNS {
		t.Fatalf("expected only the dead local proxy to be disabled: %#v", results)
	}

	md := FormatReportMarkdown(report)
	if !strings.Contains(md, "NetMedic 网络代理诊断报告") || !strings.Contains(md, "127.0.0.1:7890") {
		t.Fatalf("markdown report missing expected diagnostic details")
	}
}

func TestInspectHostsFile(t *testing.T) {
	tmp := t.TempDir()
	hostsPath := filepath.Join(tmp, "hosts")
	content := `
127.0.0.1 localhost
198.18.0.5 example.com
1.2.3.4 github.com
`
	if err := os.WriteFile(hostsPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	count, warnings := inspectHostsFile(hostsPath)
	if count != 2 {
		t.Fatalf("expected 2 custom entries, got %d", count)
	}
	if len(warnings) != 2 {
		t.Fatalf("expected 2 warnings (Fake-IP + github.com hijack), got %d: %v", len(warnings), warnings)
	}
}

func TestIsSuspiciousDNS(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1":  true,
		"198.18.0.2": true,
		"198.19.1.1": true,
		"223.5.5.5":  false,
		"8.8.8.8":    false,
	}
	for ip, want := range cases {
		if got := isSuspiciousDNS(ip); got != want {
			t.Errorf("isSuspiciousDNS(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestActiveProxyTunRoutesAreInfo(t *testing.T) {
	ar := &AdapterRouteState{
		ActiveProxyProcesses: []string{"mihomo"},
		AnomalousRoutes: []RouteEntry{
			{Destination: "128.0/1", Gateway: "198.18.0.1", Interface: "utun4", Suspicious: true, Reason: "TUN split route"},
			{Destination: "198.18.0.1", Gateway: "198.18.0.1", Interface: "utun4", Suspicious: true, Reason: "Fake-IP route"},
		},
	}
	conn := &ConnectivityState{DirectOK: true}
	items := evaluateAdaptersAndRoutes(ar, conn)
	var routeItem *CheckItem
	for i := range items {
		if items[i].ID == "route_table" {
			routeItem = &items[i]
			break
		}
	}
	if routeItem == nil {
		t.Fatal("expected route_table check item")
	}
	if routeItem.Status != SeverityInfo {
		t.Fatalf("expected SeverityInfo when proxy core is active, got %s", routeItem.Status)
	}
	if routeItem.Fixable {
		t.Fatalf("expected Fixable=false when proxy core is active")
	}
}

func TestParseProxyProcesses(t *testing.T) {
	macOut := "/usr/libexec/mihomo\n/Applications/NetMedic.app/Contents/MacOS/NetMedic\n/bin/zsh\n"
	got := parseProxyProcesses(macOut, false)
	if len(got) != 1 || got[0] != "mihomo" {
		t.Fatalf("unexpected mac proxy processes: %v", got)
	}
	winOut := "\"mihomo.exe\",\"1234\",\"Console\",\"1\",\"50,000 K\"\n\"NetMedic.exe\",\"5678\",\"Console\",\"1\",\"20,000 K\"\n"
	gotWin := parseProxyProcesses(winOut, true)
	if len(gotWin) != 1 || gotWin[0] != "mihomo.exe" {
		t.Fatalf("unexpected win proxy processes: %v", gotWin)
	}
}

func TestReportsRedactProxyCredentialsAndOptInToSnapshots(t *testing.T) {
	state := &ProxyState{EnvProxies: map[string]string{"HTTP_PROXY": "http://alice:secret@proxy.example:8080/?token=private"}}
	report := &DiagnosticReport{Items: evaluateProxy(state), RawSnapshots: map[string]string{
		"proxy": "http://bob:pwd@other.example/script?key=abc",
	}}
	for _, raw := range []bool{false, true} {
		got := FormatReportMarkdown(report, raw)
		for _, secret := range []string{"alice", "secret", "token", "private", "bob", "pwd", "key=abc"} {
			if strings.Contains(got, secret) {
				t.Errorf("report disclosed %q", secret)
			}
		}
		if strings.Contains(got, "原始网络快照") != raw {
			t.Errorf("unexpected snapshot visibility for includeRaw=%v", raw)
		}
	}
}
