// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package remoteshell

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/VuteTech/Bor/server/pkg/userdb"
	"github.com/creack/pty"
)

// ptyTerminal is a root shell on a pseudo-terminal, inside a transient
// systemd scope when systemd runs the node.
type ptyTerminal struct {
	file *os.File
	cmd  *exec.Cmd
	// unit is the scope the shell runs in; "" without systemd.
	unit string

	waitOnce sync.Once
	code     int
	closed   sync.Once
}

// StartRootShell starts root's login shell on a new pseudo-terminal.
//
// The shell is started directly, not through login or su: a session
// opened by the agent has no password to give, and the PAM stacks of
// those programs refuse or behave differently between distributions. It
// runs in a scope of its own so that stopping the scope ends everything
// the operator left running, and so that the processes are not counted
// as part of the agent's service.
func StartRootShell(sessionID string, cols, rows uint16) (Terminal, string, error) {
	shell := "/bin/bash"
	if _, err := os.Stat(shell); err != nil {
		shell = "/bin/sh"
	}
	home := "/root"
	if u, err := userdb.LookupUserID(0); err == nil && u.HomeDir != "" {
		home = u.HomeDir
	}
	lang := os.Getenv("LANG")
	if lang == "" {
		lang = "C.UTF-8"
	}

	t := &ptyTerminal{}
	argv := []string{shell, "-l"}
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		if runner, lerr := exec.LookPath("systemd-run"); lerr == nil {
			t.unit = "bor-remote-shell-" + sessionID[:12] + ".scope"
			argv = append([]string{
				runner, "--scope", "--quiet", "--collect", "--unit=" + t.unit,
				"--description=Bor remote shell session", "--",
			}, argv...)
		}
	}
	cmd := exec.Command(argv[0], argv[1:]...) //nolint:gosec // fixed programs; the session id is validated hex
	cmd.Dir = home
	cmd.Env = []string{
		"HOME=" + home, "USER=root", "LOGNAME=root", "SHELL=" + shell,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"TERM=xterm-256color", "LANG=" + lang,
	}
	file, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: cols, Rows: rows})
	if err != nil {
		return nil, "", fmt.Errorf("start %s on a pseudo-terminal: %w", shell, err)
	}
	t.file, t.cmd = file, cmd
	return t, shell, nil
}

func (t *ptyTerminal) Read(p []byte) (int, error)  { return t.file.Read(p) }
func (t *ptyTerminal) Write(p []byte) (int, error) { return t.file.Write(p) }

func (t *ptyTerminal) Resize(cols, rows uint16) error {
	return pty.Setsize(t.file, &pty.Winsize{Cols: cols, Rows: rows})
}

// Wait returns when the shell process has exited. The end of the
// terminal's output is not used for that: a background process the
// operator started can keep the terminal open.
func (t *ptyTerminal) Wait() int {
	t.waitOnce.Do(func() {
		err := t.cmd.Wait()
		var exit *exec.ExitError
		switch {
		case err == nil:
			t.code = 0
		case errors.As(err, &exit):
			t.code = exit.ExitCode()
		default:
			t.code = -1
		}
	})
	return t.code
}

// Close hangs up the shell and stops its scope, which ends whatever is
// still running in it.
func (t *ptyTerminal) Close() error {
	t.closed.Do(func() {
		if t.cmd.Process != nil {
			_ = t.cmd.Process.Signal(syscall.SIGHUP)
		}
		if t.unit != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			// The scope is already gone when the shell was its last process.
			_ = exec.CommandContext(ctx, "systemctl", "stop", t.unit).Run() //nolint:gosec // unit name built from validated hex
		} else if t.cmd.Process != nil {
			_ = t.cmd.Process.Kill()
		}
		_ = t.file.Close()
		go t.Wait()
	})
	return nil
}
