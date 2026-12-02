package netdiag

import "time"

// Severity represents the diagnostic severity level of a check item.
type Severity string

const (
	SeverityOK    Severity = "ok"
	SeverityInfo  Severity = "info"
	SeverityWarn  Severity = "warn"
	SeverityError Severity = "error"
)

// Category groups diagnostic checks into user-friendly sections.
type Category string

const (
	CategoryProxy        Category = "proxy"
	CategoryAdapter      Category = "adapter"
	CategoryDNS          Category = "dns"
	CategoryConnectivity Category = "connectivity"
)

// CheckItem is a single diagnostic finding shown in the UI.
type CheckItem struct {
	ID            string   `json:"id"`
	Category      Category `json:"category"`
	Title         string   `json:"title"`
	Status        Severity `json:"status"`
	Summary       string   `json:"summary"`
	Detail        string   `json:"detail"`
	Suggestion    string   `json:"suggestion,omitempty"`
	AutoFixable   bool     `json:"autoFixable,omitempty"`
	Fixable       bool     `json:"fixable"`
	FixID         string   `json:"fixId,omitempty"`
	FixLabel      string   `json:"fixLabel,omitempty"`
	RequiresAdmin bool     `json:"requiresAdmin,omitempty"`
}

// SummaryStats aggregates check counts by severity.
type SummaryStats struct {
	Total   int `json:"total"`
	OK      int `json:"ok"`
	Info    int `json:"info"`
	Warn    int `json:"warn"`
	Error   int `json:"error"`
	Fixable int `json:"fixable"`
}

// DiagnosticReport is the full output of a diagnostic scan.
type DiagnosticReport struct {
	Timestamp    time.Time          `json:"timestamp"`
	OS           string             `json:"os"`
	Arch         string             `json:"arch"`
	Hostname     string             `json:"hostname"`
	IsAdmin      bool               `json:"isAdmin"`
	HealthScore  int                `json:"healthScore"`
	Conclusion   string             `json:"conclusion"`
	Stats        SummaryStats       `json:"stats"`
	Items        []CheckItem        `json:"items"`
	Proxy        *ProxyState        `json:"proxy"`
	AdapterRoute *AdapterRouteState `json:"adapterRoute"`
	DNS          *DNSState          `json:"dns"`
	Connectivity *ConnectivityState `json:"connectivity"`
	RawSnapshots map[string]string  `json:"rawSnapshots"`
}

// FixResult describes the outcome of executing a repair action.
type FixResult struct {
	BackupPath    string `json:"backupPath,omitempty"`
	FixID         string `json:"fixId"`
	Title         string `json:"title"`
	Success       bool   `json:"success"`
	Message       string `json:"message"`
	Output        string `json:"output,omitempty"`
	RequiresAdmin bool   `json:"requiresAdmin,omitempty"`
	NeedsReboot   bool   `json:"needsReboot,omitempty"`
}

// ProxyEndpoint represents a single configured proxy address.
type ProxyEndpoint struct {
	Service  string `json:"service"` // Network service name (macOS) or "WinINET"/"WinHTTP" (Windows)
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Enabled  bool   `json:"enabled"`
	Alive    bool   `json:"alive"`
	Refused  bool   `json:"-"`
	ProbeErr string `json:"probeErr,omitempty"`
}

// ProxyState holds system and environment proxy configuration.
type ProxyState struct {
	Endpoints  []ProxyEndpoint   `json:"endpoints"`
	PACUrls    []string          `json:"pacUrls"`
	BypassList []string          `json:"bypassList"`
	EnvProxies map[string]string `json:"envProxies"`
	RawOutput  string            `json:"rawOutput"`
}

// VirtualAdapter represents a detected TUN/TAP/VPN virtual interface.
type VirtualAdapter struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Type        string   `json:"type"` // tun, tap, vpn, ppp
	Status      string   `json:"status"`
	Addresses   []string `json:"addresses"`
	Suspicious  bool     `json:"suspicious"`
	Reason      string   `json:"reason,omitempty"`
}

// RouteEntry represents a parsed IPv4 routing table entry.
type RouteEntry struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Interface   string `json:"interface"`
	Flags       string `json:"flags,omitempty"`
	Metric      string `json:"metric,omitempty"`
	Suspicious  bool   `json:"suspicious"`
	Reason      string `json:"reason,omitempty"`
}

// AdapterRouteState holds virtual adapter and routing table findings.
type AdapterRouteState struct {
	VirtualAdapters      []VirtualAdapter `json:"virtualAdapters"`
	DefaultRoutes        []RouteEntry     `json:"defaultRoutes"`
	AnomalousRoutes      []RouteEntry     `json:"anomalousRoutes"`
	ActiveProxyProcesses []string         `json:"activeProxyProcesses,omitempty"`
	RawRoutes            string           `json:"rawRoutes"`
	RawAdapters          string           `json:"rawAdapters"`
}

// DNSState holds system DNS servers and hosts file diagnostics.
type DNSService struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Servers []string `json:"servers"`
}

type DNSState struct {
	Services          []DNSService `json:"services"`
	Servers           []string     `json:"servers"`
	SuspiciousServers []string     `json:"suspiciousServers"`
	ResolveOK         bool         `json:"resolveOk"`
	ResolveLatencyMs  int64        `json:"resolveLatencyMs"`
	ResolveErr        string       `json:"resolveErr,omitempty"`
	HostsPath         string       `json:"hostsPath"`
	HostsCustomCount  int          `json:"hostsCustomCount"`
	HostsWarnings     []string     `json:"hostsWarnings"`
	RawDNS            string       `json:"rawDns"`
}

// ProbeResult represents a single network connectivity probe.
type ProbeResult struct {
	Name      string `json:"name"`
	Target    string `json:"target"`
	Mode      string `json:"mode"` // "direct" or "proxy"
	Kind      string `json:"kind"`
	Success   bool   `json:"success"`
	Status    int    `json:"status,omitempty"`
	LatencyMs int64  `json:"latencyMs"`
	Error     string `json:"error,omitempty"`
}

// ConnectivityState holds direct vs proxy connectivity comparison results.
type ConnectivityState struct {
	DirectTCP      bool          `json:"directTcp"`
	DirectOK       bool          `json:"directOk"`
	ProxyTested    bool          `json:"proxyTested"`
	ProxyOK        bool          `json:"proxyOk"`
	TestedProxyURL string        `json:"testedProxyUrl,omitempty"`
	Probes         []ProbeResult `json:"probes"`
}
