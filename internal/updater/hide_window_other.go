//go:build !windows

package updater

import "os/exec"

func hideWindow(_ *exec.Cmd) {}
