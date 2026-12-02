package updater

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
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
// Linked into release builds. An empty or malformed key disables automatic installation.
var PublicKey string

const maxArtifact = 128 << 20

type UpdateInfo struct {
	tag            string
	name           string
	signature      string
	HasUpdate      bool   `json:"hasUpdate"`
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	ReleaseURL     string `json:"releaseUrl"`
	CanInstall     bool   `json:"canInstall"`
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
	name := artifactName(runtime.GOOS, runtime.GOARCH)
	downloadURL := assetURL(rel.Assets, repo, rel.TagName, name)
	signature := assetURL(rel.Assets, repo, rel.TagName, name+".sig")
	if name == "" {
		downloadURL, signature = "", ""
	}

	return &UpdateInfo{
		tag: rel.TagName, name: name, signature: signature,
		CanInstall:     downloadURL != "" && signature != "" && trustedKey() != nil,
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

func artifactName(goos, arch string) string {
	switch {
	case goos == "darwin" && (arch == "amd64" || arch == "arm64"):
		return "NetMedic-macOS-universal.zip"
	case goos == "windows" && arch == "amd64":
		return "NetMedic.exe"
	default:
		return ""
	}
}

func assetURL(assets []ghAsset, repo, tag, name string) string {
	for _, asset := range assets {
		if asset.Name != name {
			continue
		}
		u, err := url.Parse(asset.BrowserDownloadURL)
		if err == nil && u.Scheme == "https" && u.Host == "github.com" && u.User == nil &&
			u.RawQuery == "" && u.Fragment == "" && u.Path == "/"+repo+"/releases/download/"+tag+"/"+name {
			return u.String()
		}
	}
	return ""
}

func trustedKey() ed25519.PublicKey {
	raw, err := hex.DecodeString(strings.TrimSpace(PublicKey))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(raw)
}

func SignatureMessage(tag, name string, digest []byte) []byte {
	return []byte("netmedic-release-v1\n" + tag + "\n" + name + "\n" + hex.EncodeToString(digest) + "\n")
}

func verifyArtifact(key ed25519.PublicKey, tag, name string, digest []byte, signature string) bool {
	raw, err := hex.DecodeString(strings.TrimSpace(signature))
	return err == nil && len(key) == ed25519.PublicKeySize &&
		ed25519.Verify(key, SignatureMessage(tag, name, digest), raw)
}

func releaseClient() *http.Client {
	return &http.Client{
		Timeout: 120 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			host := strings.ToLower(req.URL.Hostname())
			if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil ||
				(host != "github.com" && !strings.HasSuffix(host, ".githubusercontent.com")) {
				return fmt.Errorf("不受信任的更新下载地址")
			}
			return nil
		},
	}
}

func fetchAsset(client *http.Client, address string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "NetMedic-Updater")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("下载失败，服务器返回 HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

// InstallUpdate resolves the trusted release again and prepares the replacement.
func InstallUpdate(info *UpdateInfo) error {
	if info == nil || !info.HasUpdate || !info.CanInstall || trustedKey() == nil {
		return fmt.Errorf("当前版本或安装包没有可验证的更新签名，请从发布页手动安装")
	}
	client := releaseClient()
	sigResponse, err := fetchAsset(client, info.signature)
	if err != nil {
		return err
	}
	signature, err := io.ReadAll(io.LimitReader(sigResponse.Body, 257))
	sigResponse.Body.Close()
	if err != nil || len(signature) > 256 {
		return fmt.Errorf("无法读取更新签名")
	}
	tmpDir, err := os.MkdirTemp("", "netmedic-download-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	archivePath := filepath.Join(tmpDir, info.name)
	resp, err := fetchAsset(client, info.DownloadURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	out, err := os.OpenFile(archivePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	hash := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(out, hash), io.LimitReader(resp.Body, maxArtifact+1))
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if size > maxArtifact || !verifyArtifact(trustedKey(), info.tag, info.name, hash.Sum(nil), string(signature)) {
		return fmt.Errorf("更新包签名校验失败，已取消安装")
	}
	switch runtime.GOOS {
	case "darwin":
		return applyDarwinUpdate(archivePath)
	case "windows":
		return applyWindowsUpdate(archivePath)
	default:
		return fmt.Errorf("当前平台暂不支持自动更新")
	}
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

// MarkStarted acknowledges that the replacement reached the desktop WebView.
func MarkStarted() {
	path := os.Getenv("NETMEDIC_UPDATE_READY")
	if filepath.Base(path) != "ready" || !strings.HasPrefix(filepath.Base(filepath.Dir(path)), ".netmedic-stage-") {
		return
	}
	if file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); err == nil {
		_ = file.Close()
	}
}

func applyDarwinUpdate(archivePath string) error {
	appBundle := currentMacAppBundle()
	if appBundle == "" {
		return fmt.Errorf("开发运行模式无法原位更新")
	}
	stage, err := os.MkdirTemp(filepath.Dir(appBundle), ".netmedic-stage-")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(stage)
		}
	}()
	if out, err := exec.Command("/usr/bin/ditto", "-xk", archivePath, stage).CombinedOutput(); err != nil {
		return fmt.Errorf("解压更新包失败: %s", strings.TrimSpace(string(out)))
	}
	newApp := filepath.Join(stage, "NetMedic.app")
	if _, err := os.Stat(filepath.Join(newApp, "Contents", "MacOS", "NetMedic")); err != nil {
		return fmt.Errorf("更新包中缺少 NetMedic 应用程序")
	}
	const script = `
pid=$1 app=$2 stage=$3
old="$stage/previous.app"
new="$stage/NetMedic.app"
ready="$stage/ready"
tries=0
while kill -0 "$pid" 2>/dev/null; do
  tries=$((tries + 1))
  if [ "$tries" -ge 180 ]; then rm -rf "$stage"; exit 1; fi
  sleep 0.25
done
if ! mv "$app" "$old"; then rm -rf "$stage"; exit 1; fi
rollback() {
  if [ ! -e "$app" ] && mv "$old" "$app"; then
    rm -rf "$stage"
    /usr/bin/open "$app"
  fi
  exit 1
}
if ! mv "$new" "$app"; then rollback; fi
NETMEDIC_UPDATE_READY="$ready" "$app/Contents/MacOS/NetMedic" &
child=$!
tries=0
while [ ! -f "$ready" ] && kill -0 "$child" 2>/dev/null && [ "$tries" -lt 120 ]; do
  tries=$((tries + 1))
  sleep 0.25
done
if [ -f "$ready" ] && kill -0 "$child" 2>/dev/null; then rm -rf "$stage"; exit 0; fi
kill -KILL "$child" 2>/dev/null || true
wait "$child" 2>/dev/null || true
mv "$app" "$new" || exit 1
rollback
`
	cmd := exec.Command("/bin/sh", "-c", script, "netmedic-update", strconv.Itoa(os.Getpid()), appBundle, stage)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("无法启动更新安装程序: %w", err)
	}
	cleanup = false
	return cmd.Process.Release()
}

func applyWindowsUpdate(archivePath string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(exe), ".netmedic-stage-")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(stage)
		}
	}()
	source, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer source.Close()
	dest, err := os.OpenFile(filepath.Join(stage, "replacement.exe"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dest, source)
	closeErr := dest.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	const script = `
$ErrorActionPreference='Stop'
$exe=$env:NETMEDIC_UPDATE_EXE
$stage=$env:NETMEDIC_UPDATE_STAGE
$old=Join-Path $stage 'previous.exe'
$new=Join-Path $stage 'replacement.exe'
$ready=Join-Path $stage 'ready'
$child=$null
$changed=$false
try {
  $parent=Get-Process -Id ([int]$env:NETMEDIC_UPDATE_PID) -ErrorAction SilentlyContinue
  if ($parent -and !$parent.WaitForExit(45000)) { throw 'NetMedic did not exit' }
  [IO.File]::Move($exe,$old)
  [IO.File]::Move($new,$exe)
  $changed=$true
  $env:NETMEDIC_UPDATE_READY=$ready
  $child=Start-Process -FilePath $exe -PassThru
  for ($attempt=0; $attempt -lt 120; $attempt++) {
    if ($child.HasExited) { throw 'Replacement exited during startup' }
    if ([IO.File]::Exists($ready)) { break }
    Start-Sleep -Milliseconds 250
  }
  if (![IO.File]::Exists($ready) -or $child.HasExited) { throw 'Replacement startup not confirmed' }
} catch {
  if ($child -and !$child.HasExited) {
    Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue
    if (!$child.WaitForExit(5000)) { exit 1 }
  }
  if ([IO.File]::Exists($old)) {
    if ($changed -and [IO.File]::Exists($exe)) { [IO.File]::Move($exe,$new) }
    [IO.File]::Move($old,$exe)
    Remove-Item Env:NETMEDIC_UPDATE_READY -ErrorAction SilentlyContinue
    Start-Process -FilePath $exe
  }
  Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
  exit 1
}
Remove-Item -LiteralPath $stage -Recurse -Force
`
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Env = append(os.Environ(), "NETMEDIC_UPDATE_EXE="+exe, "NETMEDIC_UPDATE_STAGE="+stage, "NETMEDIC_UPDATE_PID="+strconv.Itoa(os.Getpid()))
	hideWindow(cmd)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("无法启动更新安装程序: %w", err)
	}
	cleanup = false
	return cmd.Process.Release()
}
