package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"

	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"netmedic/internal/netdiag"
	"netmedic/internal/updater"
)

const (
	appVersion = "67.3.0"
	githubRepo = "giornomarino/netmedic"
)

// App exposes Go diagnostic & repair methods to the Wails frontend.
type App struct {
	ctx              context.Context
	engine           *netdiag.Engine
	mu               sync.RWMutex
	lastReport       *netdiag.DiagnosticReport
	pendingFix       *netdiag.RepairPlan
	installingUpdate bool
}

// NewApp creates a new App application struct.
func NewApp() *App {
	return &App{
		engine: netdiag.NewEngine(),
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
}

// AppInfo returns basic runtime metadata for the UI header.
type AppInfo struct {
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
}

func (a *App) GetAppInfo() AppInfo {
	return AppInfo{
		OS:      runtimeOS(),
		Arch:    runtimeArch(),
		Version: appVersion,
	}
}

// CheckForUpdate checks GitHub Releases for a newer version of NetMedic.
func (a *App) CheckForUpdate() (*updater.UpdateInfo, error) {
	return updater.CheckGitHubRelease(githubRepo, appVersion)
}

// InstallUpdate downloads and installs the latest release, then restarts NetMedic.
func (a *App) InstallUpdate() error {
	a.mu.Lock()
	if a.installingUpdate {
		a.mu.Unlock()
		return fmt.Errorf("正在安装更新")
	}
	a.installingUpdate = true
	a.mu.Unlock()
	info, err := updater.CheckGitHubRelease(githubRepo, appVersion)
	if err == nil {
		err = updater.InstallUpdate(info)
	}
	if err != nil {
		a.mu.Lock()
		a.installingUpdate = false
		a.mu.Unlock()
		return err
	}
	go func() {
		time.Sleep(250 * time.Millisecond)
		wailsRuntime.Quit(a.ctx)
	}()
	return nil
}

// OpenURL opens a URL in the system's default browser.
func (a *App) OpenURL(target string) {
	if target == "" {
		return
	}
	wailsRuntime.BrowserOpenURL(a.ctx, target)
}

func runtimeOS() string   { return runtime.GOOS }
func runtimeArch() string { return runtime.GOARCH }

// RunDiagnosis performs a full network and proxy check.
func (a *App) RunDiagnosis() *netdiag.DiagnosticReport {
	report := a.engine.RunDiagnosis()
	a.mu.Lock()
	a.lastReport = report
	a.mu.Unlock()
	return report
}

// ExecuteFix runs a single repair action by FixID.
func (a *App) PrepareFix(fixID string) (string, error) {
	plan, err := a.engine.PrepareFix(fixID)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	a.pendingFix = plan
	a.mu.Unlock()
	return plan.Preview, nil
}

func (a *App) ExecuteFix(fixID string) *netdiag.FixResult {
	a.mu.Lock()
	plan := a.pendingFix
	a.pendingFix = nil
	a.mu.Unlock()
	if plan == nil || plan.FixID != fixID {
		return &netdiag.FixResult{FixID: fixID, Message: "请先预览并确认修复"}
	}
	return a.engine.ExecuteConfirmedFix(plan)
}

// FixAllSafe runs all safe automatic repairs based on the latest scan.
func (a *App) FixAllSafe() []*netdiag.FixResult {
	a.mu.RLock()
	rep := a.lastReport
	a.mu.RUnlock()
	return a.engine.FixAllSafe(rep)
}

// GetReportMarkdown returns the latest diagnostic report formatted as Markdown.
func (a *App) GetReportMarkdown() string {
	a.mu.RLock()
	rep := a.lastReport
	a.mu.RUnlock()
	return netdiag.FormatReportMarkdown(rep)
}

// ExportReport opens a native Save File dialog and writes the Markdown report.
func (a *App) ExportReport(includeRaw bool) (string, error) {
	a.mu.RLock()
	rep := a.lastReport
	a.mu.RUnlock()
	if rep == nil {
		return "", fmt.Errorf("请先运行一次网络体检再导出报告")
	}

	defaultName := fmt.Sprintf("NetMedic-诊断报告-%s.md", time.Now().Format("20060102-150405"))
	path, err := wailsRuntime.SaveFileDialog(a.ctx, wailsRuntime.SaveDialogOptions{
		Title:           "导出网络诊断报告",
		DefaultFilename: defaultName,
		Filters: []wailsRuntime.FileFilter{
			{DisplayName: "Markdown 报告 (*.md)", Pattern: "*.md"},
			{DisplayName: "文本文件 (*.txt)", Pattern: "*.txt"},
		},
	})
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", nil // User cancelled
	}

	content := netdiag.FormatReportMarkdown(rep, includeRaw)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		return "", err
	}
	return path, nil
}
