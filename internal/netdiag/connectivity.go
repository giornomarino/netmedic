package netdiag

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// probeTCP tests if a TCP host:port is accepting connections.
func probeTCP(host string, port int, timeout time.Duration) (bool, int64, string, bool) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return false, latency, err.Error(), errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.Errno(10061))
	}
	_ = conn.Close()
	return true, latency, "", false
}

// probeDNS checks whether system DNS resolution works properly.
func probeDNS(domain string, timeout time.Duration) (bool, int64, string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	start := time.Now()
	ips, err := net.DefaultResolver.LookupHost(ctx, domain)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return false, latency, err.Error()
	}
	if len(ips) == 0 {
		return false, latency, "未解析到任何 IP 地址"
	}
	// Check if DNS resolved to Fake-IP range (198.18.0.0/15)
	for _, ip := range ips {
		if isSuspiciousDNS(ip) {
			return true, latency, fmt.Sprintf("解析返回了 Fake-IP (%s)，说明当前流量正被 TUN/代理 DNS 接管", ip)
		}
	}
	return true, latency, ""
}

// runConnectivityProbes compares direct connectivity (bypassing system proxy)
// against proxy connectivity (if an HTTP/HTTPS proxy is configured).
func runConnectivityProbes(proxyState *ProxyState) *ConnectivityState {
	state := &ConnectivityState{
		Probes: make([]ProbeResult, 0, 6),
	}

	// Direct probes (explicitly disable proxy in http.Transport)
	directTransport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout: 3 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 3 * time.Second,
	}
	directClient := &http.Client{
		Transport:     directTransport,
		CheckRedirect: stopRedirect,
		Timeout:       4 * time.Second,
	}

	type httpTarget struct {
		name string
		url  string
	}
	targets := []httpTarget{
		{name: "国内直连检测 (MIUI 204)", url: "http://connect.rom.miui.com/generate_204"},
		{name: "国内 HTTPS 直连 (Baidu)", url: "https://www.baidu.com"},
		{name: "国际直连检测 (Apple Captive)", url: "http://captive.apple.com/hotspot-detect.html"},
	}

	var mu sync.Mutex
	var wg sync.WaitGroup

	// 1. Direct TCP probe to public DNS IP (bypasses both DNS & proxy)
	wg.Add(1)
	go func() {
		defer wg.Done()
		ok, ms, errMsg, _ := probeTCP("223.5.5.5", 53, 2500*time.Millisecond)
		mu.Lock()
		state.Probes = append(state.Probes, ProbeResult{
			Name:      "底层网络直连 (223.5.5.5:53 TCP)",
			Target:    "223.5.5.5:53",
			Mode:      "direct",
			Kind:      "tcp",
			Success:   ok,
			LatencyMs: ms,
			Error:     errMsg,
		})
		mu.Unlock()
	}()

	// 2. Direct HTTP probes
	for _, t := range targets {
		t := t
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := doHTTPProbe(directClient, t.name, t.url, "direct")
			mu.Lock()
			state.Probes = append(state.Probes, res)
			mu.Unlock()
		}()
	}

	// 3. Proxy HTTP probe if an HTTP/HTTPS proxy endpoint is enabled
	var proxyURLStr string
	if proxyState != nil {
		for _, ep := range proxyState.Endpoints {
			if ep.Enabled && ep.Host != "" && ep.Port > 0 && (ep.Protocol == "HTTP" || ep.Protocol == "HTTPS") {
				proxyURLStr = (&url.URL{Scheme: "http", Host: net.JoinHostPort(strings.Trim(ep.Host, "[]"), strconv.Itoa(ep.Port))}).String()
				break
			}
		}
	}

	if proxyURLStr != "" {
		state.ProxyTested = true
		state.TestedProxyURL = proxyURLStr
		if parsed, err := url.Parse(proxyURLStr); err == nil {
			proxyTransport := &http.Transport{
				Proxy: http.ProxyURL(parsed),
				DialContext: (&net.Dialer{
					Timeout: 3 * time.Second,
				}).DialContext,
				TLSHandshakeTimeout: 3 * time.Second,
			}
			proxyClient := &http.Client{
				Transport:     proxyTransport,
				CheckRedirect: stopRedirect,
				Timeout:       4 * time.Second,
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				res := doHTTPProbe(proxyClient, "经系统代理访问检测", "http://connect.rom.miui.com/generate_204", "proxy")
				mu.Lock()
				state.Probes = append(state.Probes, res)
				state.ProxyOK = res.Success
				mu.Unlock()
			}()
		}
	}

	wg.Wait()

	for _, p := range state.Probes {
		if p.Mode != "direct" || !p.Success {
			continue
		}
		if p.Kind == "tcp" {
			state.DirectTCP = true
		} else if p.Kind == "http" {
			state.DirectOK = true
		}
	}

	return state
}

func stopRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

func doHTTPProbe(client *http.Client, name, targetURL, mode string) ProbeResult {
	start := time.Now()
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return ProbeResult{Name: name, Target: targetURL, Mode: mode, Kind: "http", Error: err.Error()}
	}
	req.Header.Set("User-Agent", "NetMedic/1.0")

	resp, err := client.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return ProbeResult{
			Name:      name,
			Target:    targetURL,
			Mode:      mode,
			Kind:      "http",
			Success:   false,
			LatencyMs: latency,
			Error:     err.Error(),
		}
	}
	defer resp.Body.Close()

	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	if strings.HasSuffix(req.URL.Path, "/generate_204") {
		ok = resp.StatusCode == http.StatusNoContent
	} else if req.URL.Hostname() == "captive.apple.com" {
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		ok = resp.StatusCode == http.StatusOK && err == nil && strings.Contains(string(body), "<BODY>Success</BODY>")
	}
	errMsg := ""
	if !ok {
		errMsg = fmt.Sprintf("HTTP 状态码异常: %d", resp.StatusCode)
	}
	return ProbeResult{
		Name:      name,
		Target:    targetURL,
		Mode:      mode,
		Kind:      "http",
		Success:   ok,
		Status:    resp.StatusCode,
		LatencyMs: latency,
		Error:     errMsg,
	}
}
