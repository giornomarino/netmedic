package updater

import (
	"encoding/json"
	"fmt"
	"net/http"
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
	for _, a := range assets {
		lower := strings.ToLower(a.Name)
		switch goos {
		case "darwin":
			if (strings.Contains(lower, "macos") || strings.Contains(lower, "darwin")) &&
				(strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".dmg")) {
				return a.BrowserDownloadURL
			}
		case "windows":
			if strings.HasSuffix(lower, ".exe") {
				return a.BrowserDownloadURL
			}
		}
	}
	return fallback
}
