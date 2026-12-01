package updater

import "testing"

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
