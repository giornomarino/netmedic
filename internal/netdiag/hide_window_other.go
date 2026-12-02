//go:build !windows

package netdiag

import "os/exec"

func hideWindow(_ *exec.Cmd) {}
