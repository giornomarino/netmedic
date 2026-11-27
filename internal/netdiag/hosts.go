package netdiag

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// inspectHostsFile parses the system hosts file and flags unusual or hijacked entries.
func inspectHostsFile(path string) (customCount int, warnings []string) {
	f, err := os.Open(path)
	if err != nil {
		return 0, []string{fmt.Sprintf("无法读取 hosts 文件 (%s): %v", path, err)}
	}
	defer f.Close()

	criticalDomains := map[string]bool{
		"github.com":               true,
		"google.com":               true,
		"www.google.com":           true,
		"baidu.com":                true,
		"www.baidu.com":            true,
		"apple.com":                true,
		"www.apple.com":            true,
		"microsoft.com":            true,
		"dns.google":               true,
		"cloudflare-dns.com":       true,
		"api.github.com":           true,
		"raw.githubusercontent.com": true,
	}

	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip inline comments
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := fields[0]
		hosts := fields[1:]

		isDefaultLocal := false
		for _, h := range hosts {
			hl := strings.ToLower(h)
			if hl == "localhost" || hl == "broadcasthost" || hl == "localhost.localdomain" || hl == "ip6-localhost" || hl == "ip6-loopback" {
				isDefaultLocal = true
			}
			if criticalDomains[hl] {
				warnings = append(warnings, fmt.Sprintf("第 %d 行将常见域名 %s 指向了 %s", lineNo, hl, ip))
			}
			if strings.HasPrefix(ip, "198.18.") || strings.HasPrefix(ip, "198.19.") {
				warnings = append(warnings, fmt.Sprintf("第 %d 行存在代理 Fake-IP 残留映射: %s -> %s", lineNo, hl, ip))
			}
		}
		if !isDefaultLocal {
			customCount++
		}
	}

	if customCount > 50 {
		warnings = append(warnings, fmt.Sprintf("hosts 文件包含 %d 条自定义记录，过多自定义规则可能导致部分网站访问异常", customCount))
	}

	return customCount, warnings
}
