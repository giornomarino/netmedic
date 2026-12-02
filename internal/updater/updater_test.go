package updater

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestIsNewerVersion(t *testing.T) {
	cases := []struct {
		latest, current string
		want            bool
	}{
		{"1.0.1", "1.0.0", true},
		{"v1.1.0", "1.0.9", true},
		{"2.0.0", "1.9.9", true},
		{"1.0.0", "1.0.0", false},
		{"1.0.0", "1.0.1", false},
		{"0.9.9", "1.0.0", false},
	}
	for _, tc := range cases {
		if got := isNewerVersion(tc.latest, tc.current); got != tc.want {
			t.Errorf("isNewerVersion(%q, %q) = %v, want %v", tc.latest, tc.current, got, tc.want)
		}
	}
}

func TestPickAssetURL(t *testing.T) {
	assets := []ghAsset{
		{Name: "NetMedic-macOS.zip", BrowserDownloadURL: "https://example.com/mac.zip"},
		{Name: "NetMedic-Windows-amd64-Setup.exe", BrowserDownloadURL: "https://example.com/win-setup.exe"},
		{Name: "NetMedic.exe", BrowserDownloadURL: "https://example.com/win.exe"},
	}
	if got := pickAssetURL(assets, "darwin", "https://fallback"); got != "https://example.com/mac.zip" {
		t.Errorf("darwin asset = %q", got)
	}
	if got := pickAssetURL(assets, "windows", "https://fallback"); got != "https://example.com/win.exe" {
		t.Errorf("windows asset = %q", got)
	}
	if got := pickAssetURL(assets, "linux", "https://fallback"); got != "https://fallback" {
		t.Errorf("linux fallback = %q", got)
	}
}

func TestResolveDownloadFileName(t *testing.T) {
	origURL := "https://github.com/giornomarino/netmedic/releases/download/v67.1.7/NetMedic-macOS-universal.zip"
	redirectURL, _ := url.Parse("https://release-assets.githubusercontent.com/github-production-release-asset/1473952170/669c1ed7-7e3e-4d35-bfeb-9a94d575f6fc")

	// With Content-Disposition header
	respWithCD := &http.Response{
		Header:  http.Header{"Content-Disposition": []string{`attachment; filename=NetMedic-macOS-universal.zip`}},
		Request: &http.Request{URL: redirectURL},
	}
	if got := resolveDownloadFileName(origURL, respWithCD); got != "NetMedic-macOS-universal.zip" {
		t.Errorf("with Content-Disposition got %q", got)
	}

	// Without Content-Disposition header (falls back to original URL path, not UUID redirect path)
	respNoCD := &http.Response{
		Header:  http.Header{},
		Request: &http.Request{URL: redirectURL},
	}
	if got := resolveDownloadFileName(origURL, respNoCD); got != "NetMedic-macOS-universal.zip" {
		t.Errorf("without Content-Disposition got %q", got)
	}
}

func TestIsZipFile(t *testing.T) {
	dir := t.TempDir()
	uuidPath := filepath.Join(dir, "669c1ed7-7e3e-4d35-bfeb-9a94d575f6fc")
	if err := os.WriteFile(uuidPath, []byte{'P', 'K', 0x03, 0x04, 0x00, 0x00}, 0644); err != nil {
		t.Fatal(err)
	}
	if !isZipFile(uuidPath) {
		t.Errorf("expected ZIP magic bytes to be detected without .zip extension")
	}
}
