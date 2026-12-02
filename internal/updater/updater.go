package updater

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// UpdateInfo describes the result of checking GitHub Releases for a newer version.
type UpdateInfo struct {
	HasUpdate      bool   `json:"hasUpdate"`
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	ReleaseURL     string `json:"releaseUrl"`
	DownloadURL    string `json:"downloadUrl"`
	Notes          string `json:"notes"`
	PublishedAt    string `json:"publishedAt"`
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	HTMLURL     string    `json:"html_url"`
	Body        string    `json:"body"`
	PublishedAt string    `json:"published_at"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	Assets      []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// CheckGitHubRelease queries GitHub's latest release API and compares versions.
func CheckGitHubRelease(repo, currentVersion string) (*UpdateInfo, error) {
	url := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	client := &http.Client{Timeout: 6 * time.Second}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "NetMedic/"+currentVersion)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return &UpdateInfo{
			HasUpdate:      false,
			CurrentVersion: cleanVersion(currentVersion),
			LatestVersion:  cleanVersion(currentVersion),
		}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API returned status %d", resp.StatusCode)
	}

	var rel ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}

	latest := cleanVersion(rel.TagName)
	current := cleanVersion(currentVersion)
	downloadURL := pickAssetURL(rel.Assets, runtime.GOOS, rel.HTMLURL)

	return &UpdateInfo{
		HasUpdate:      !rel.Draft && !rel.Prerelease && isNewerVersion(latest, current),
		CurrentVersion: current,
		LatestVersion:  latest,
		ReleaseURL:     rel.HTMLURL,
		DownloadURL:    downloadURL,
		Notes:          strings.TrimSpace(rel.Body),
		PublishedAt:    rel.PublishedAt,
	}, nil
}

func cleanVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	return v
}

// isNewerVersion returns true if semantic version latest > current.
func isNewerVersion(latest, current string) bool {
	lParts := parseSemver(latest)
	cParts := parseSemver(current)
	for i := 0; i < 3; i++ {
		if lParts[i] > cParts[i] {
			return true
		}
		if lParts[i] < cParts[i] {
			return false
		}
	}
	return false
}

func parseSemver(v string) [3]int {
	var out [3]int
	parts := strings.Split(cleanVersion(v), ".")
	for i := 0; i < len(parts) && i < 3; i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil {
			out[i] = n
		}
	}
	return out
}

func pickAssetURL(assets []ghAsset, goos, fallback string) string {
	if goos == "darwin" {
		var dmgURL string
		for _, a := range assets {
			lower := strings.ToLower(a.Name)
			if !(strings.Contains(lower, "macos") || strings.Contains(lower, "darwin")) {
				continue
			}
			if strings.HasSuffix(lower, ".zip") {
				return a.BrowserDownloadURL
			}
			if dmgURL == "" && strings.HasSuffix(lower, ".dmg") {
				dmgURL = a.BrowserDownloadURL
			}
		}
		if dmgURL != "" {
			return dmgURL
		}
		return fallback
	}
	if goos == "windows" {
		// Prefer the standalone portable NetMedic.exe for in-place replacement;
		// skip NSIS Setup/Installer executables.
		for _, a := range assets {
			lower := strings.ToLower(a.Name)
			if !strings.HasSuffix(lower, ".exe") {
				continue
			}
			if strings.Contains(lower, "setup") || strings.Contains(lower, "installer") {
				continue
			}
			return a.BrowserDownloadURL
		}
	}
	return fallback
}

// InstallUpdate downloads the release asset and schedules an in-place replacement + relaunch.
// Caller should quit the running application immediately after this returns nil.
func InstallUpdate(downloadURL string) error {
	downloadURL = strings.TrimSpace(downloadURL)
	if downloadURL == "" {
		return fmt.Errorf("未找到当前平台的安装包下载地址")
	}
	if !strings.HasPrefix(downloadURL, "https://") {
		return fmt.Errorf("不支持的下载地址: %s", downloadURL)
	}

	tmpDir, err := os.MkdirTemp("", "netmedic-update-*")
	if err != nil {
		return fmt.Errorf("无法创建临时目录: %w", err)
	}

	client := &http.Client{Timeout: 120 * time.Second}
	req, err := http.NewRequest(http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "NetMedic-Updater")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("下载更新失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载更新失败，服务器返回 HTTP %d", resp.StatusCode)
	}

	fileName := resolveDownloadFileName(downloadURL, resp)
	archivePath := filepath.Join(tmpDir, fileName)
	out, err := os.Create(archivePath)
	if err != nil {
		return fmt.Errorf("无法写入安装包: %w", err)
	}
	if _, err := io.Copy(out, resp.Body); err != nil {
		out.Close()
		return fmt.Errorf("保存安装包失败: %w", err)
	}
	if err := out.Close(); err != nil {
		return err
	}

	switch runtime.GOOS {
	case "darwin":
		return applyDarwinUpdate(archivePath, tmpDir)
	case "windows":
		return applyWindowsUpdate(archivePath)
	default:
		return fmt.Errorf("当前平台（%s）暂不支持自动替换，请手动下载安装", runtime.GOOS)
	}
}

func resolveDownloadFileName(downloadURL string, resp *http.Response) string {
	// 1. Prefer Content-Disposition header if present.
	if resp != nil {
		if cd := resp.Header.Get("Content-Disposition"); cd != "" {
			if _, params, err := mime.ParseMediaType(cd); err == nil {
				if name := strings.TrimSpace(params["filename"]); name != "" {
					if base := filepath.Base(name); base != "" && base != "." && base != "/" {
						return base
					}
				}
			}
		}
	}
	// 2. Prefer original download URL path (GitHub redirects to a UUID path without extension).
	if u, err := url.Parse(downloadURL); err == nil {
		if base := filepath.Base(u.Path); base != "" && base != "." && base != "/" && strings.Contains(base, ".") {
			return base
		}
	}
	// 3. Fallback to final redirected URL path.
	if resp != nil && resp.Request != nil && resp.Request.URL != nil {
		if base := filepath.Base(resp.Request.URL.Path); base != "" && base != "." && base != "/" {
			return base
		}
	}
	if runtime.GOOS == "windows" {
		return "NetMedic.exe"
	}
	return "NetMedic-update.zip"
}

func isZipFile(path string) bool {
	if strings.HasSuffix(strings.ToLower(path), ".zip") {
		return true
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [4]byte
	n, _ := f.Read(magic[:])
	return n == 4 && bytes.Equal(magic[:], []byte{'P', 'K', 0x03, 0x04})
}

func currentMacAppBundle() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	dir := filepath.Dir(exe)
	for dir != "/" && dir != "." {
		if strings.HasSuffix(dir, ".app") {
			return dir
		}
		dir = filepath.Dir(dir)
	}
	return ""
}

func applyDarwinUpdate(archivePath, tmpDir string) error {
	appBundle := currentMacAppBundle()
	if appBundle == "" {
		return fmt.Errorf("当前为开发运行模式，已下载安装包到 %s，请手动打开安装", archivePath)
	}

	extractDir := filepath.Join(tmpDir, "extracted")
	if err := os.MkdirAll(extractDir, 0755); err != nil {
		return err
	}
	if isZipFile(archivePath) {
		if out, err := exec.Command("ditto", "-xk", archivePath, extractDir).CombinedOutput(); err != nil {
			return fmt.Errorf("解压更新包失败: %s", strings.TrimSpace(string(out)))
		}
	} else {
		return fmt.Errorf("暂不支持自动安装此格式（%s），请前往发布页手动安装", filepath.Base(archivePath))
	}

	var newApp string
	_ = filepath.Walk(extractDir, func(path string, info os.FileInfo, err error) error {
		if err == nil && info.IsDir() && strings.HasSuffix(info.Name(), ".app") {
			newApp = path
			return filepath.SkipDir
		}
		return nil
	})
	if newApp == "" {
		return fmt.Errorf("更新包中未找到 NetMedic.app")
	}

	// Clear quarantine while the extracted bundle is still in tmpDir (before moving into /Applications).
	_ = exec.Command("xattr", "-dr", "com.apple.quarantine", newApp).Run()

	pid := os.Getpid()
	backupApp := appBundle + ".old"
	script := fmt.Sprintf(`
while kill -0 %d 2>/dev/null; do sleep 0.2; done
rm -rf %q
mv %q %q || exit 1
if mv %q %q; then
  rm -rf %q
else
  mv %q %q
  exit 1
fi
xattr -dr com.apple.quarantine %q 2>/dev/null || true
open %q
rm -rf %q
`, pid, backupApp, appBundle, backupApp, newApp, appBundle, backupApp, backupApp, appBundle, appBundle, appBundle, tmpDir)

	cmd := exec.Command("/bin/sh", "-c", script)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("无法启动更新安装脚本: %w", err)
	}
	return nil
}

func applyWindowsUpdate(newExePath string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("无法定位当前程序路径: %w", err)
	}
	backupExe := exe + ".old"
	script := fmt.Sprintf(
		`ping 127.0.0.1 -n 2 >nul & del /f /q "%s" >nul 2>&1 & move /y "%s" "%s" >nul & move /y "%s" "%s" >nul & start "" "%s" & del /f /q "%s" >nul 2>&1`,
		backupExe, exe, backupExe, newExePath, exe, exe, backupExe,
	)
	cmd := exec.Command("cmd", "/C", script)
	hideWindow(cmd)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("无法启动更新脚本: %w", err)
	}
	return nil
}
