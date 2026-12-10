// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/VuteTech/Bor/agent/internal/config"
	"github.com/VuteTech/Bor/agent/internal/logind"
	"github.com/VuteTech/Bor/agent/internal/policyclient"
	"github.com/VuteTech/Bor/agent/internal/remotedesktop"
	"github.com/VuteTech/Bor/agent/internal/remoteshell"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// desktopHelperCommand is the argument that makes this program the
// helper of a desktop session instead of the agent.
const desktopHelperCommand = "desktop-helper"

var (
	// remoteDesktopRunner and remoteDesktopFact are set once, under
	// remoteShellMu, together with the remote shell runner.
	remoteDesktopRunner *remotedesktop.Runner
	remoteDesktopFact   *pb.RemoteDesktopCapability
)

// initRemoteDesktop builds the runner of desktop sessions. consent is
// nil on a node without a desktop login service; such a node can show
// no screen. remoteShellMu is held.
func initRemoteDesktop(cfg *config.Config, desktop *remoteshell.SystemDesktop, consent *remoteshell.Consent, minConsent pb.RemoteShellConsent, maxDuration time.Duration) {
	fact := &pb.RemoteDesktopCapability{Enabled: cfg.RemoteDesktop.Enabled, Available: true, Control: cfg.RemoteDesktop.AllowControl}
	opts := remotedesktop.Options{
		Enabled:      cfg.RemoteDesktop.Enabled,
		AllowControl: cfg.RemoteDesktop.AllowControl,
		MinConsent:   minConsent,
		MaxDuration:  maxDuration,
		StartHelper:  startDesktopHelper,
		LockChanges:  logind.WatchLockChanges,
	}
	switch {
	case consent == nil || desktop == nil:
		fact.Available, fact.Reason = false, "no_login_service"
	case !remotedesktop.LibraryInstalled():
		fact.Available, fact.Reason = false, "no_pipewire"
	}
	if consent != nil && desktop != nil {
		opts.Approved = consent.ApprovedScreen
		opts.ControlApproved = consent.ScreenControl
		opts.Session = consent.ScreenSessionStarted
		opts.Declined = consent.Decline
		opts.Asking = consent.HideNotice
		opts.Current = func(id string) (remoteshell.DesktopSession, bool) {
			for _, s := range desktop.Sessions() {
				if s.ID == id {
					return s, true
				}
			}
			return remoteshell.DesktopSession{}, false
		}
	}
	remoteDesktopFact = fact
	remoteDesktopRunner = remotedesktop.NewRunner(opts)
}

// remoteDesktopCapability is the node facts section of desktop
// assistance. A node that has not built its runner yet reports the
// feature as off.
func remoteDesktopCapability() *pb.RemoteDesktopCapability {
	remoteShellMu.Lock()
	defer remoteShellMu.Unlock()
	if remoteDesktopFact == nil {
		return &pb.RemoteDesktopCapability{}
	}
	return remoteDesktopFact
}

// runRemoteDesktop serves one desktop session requested from the node
// page, on a connection of its own.
func runRemoteDesktop(ctx context.Context, client *policyclient.Client, start *pb.RemoteDesktopStart) {
	remoteShellMu.Lock()
	runner := remoteDesktopRunner
	remoteShellMu.Unlock()
	if runner == nil {
		return
	}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, closeConn, err := client.OpenRemoteDesktop(sctx)
	if err != nil {
		log.Printf("remote desktop: %v", err)
		return
	}
	defer closeConn()
	runner.Run(sctx, start, stream)
}

// helperLink is the agent's end of the socket pair to a helper. Closing
// it ends the helper.
type helperLink struct {
	*os.File
	cmd  *exec.Cmd
	once sync.Once
}

func (l *helperLink) Close() error {
	err := l.File.Close()
	l.once.Do(func() {
		// The helper ends by itself when the socket closes; it is killed
		// in case it does not.
		_ = l.cmd.Process.Kill()
		go func() { _ = l.cmd.Wait() }()
	})
	return err
}

// startDesktopHelper starts this program as the helper of desktop
// session s: with the identity of its user, an environment that only
// names the user's runtime directory and session bus, and one end of a
// socket pair as its only link to the agent. The helper is the part
// that talks to the desktop and loads the PipeWire library; it runs
// without any of the agent's privileges, and what it sends is treated
// as coming from that user.
func startDesktopHelper(s *remoteshell.DesktopSession) (io.ReadWriteCloser, error) {
	if s.UID == 0 {
		return nil, fmt.Errorf("refusing to show the screen of root")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("own executable: %w", err)
	}
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("socket pair: %w", err)
	}
	agentEnd := os.NewFile(uintptr(fds[0]), "desktop-helper")
	helperEnd := os.NewFile(uintptr(fds[1]), "agent")
	defer func() { _ = helperEnd.Close() }()

	runtimeDir := fmt.Sprintf("/run/user/%d", s.UID)
	cmd := exec.Command(exe, desktopHelperCommand) //nolint:gosec // G204: this program's own path and a constant argument
	cmd.Dir = "/"
	cmd.Env = []string{
		"XDG_RUNTIME_DIR=" + runtimeDir,
		"DBUS_SESSION_BUS_ADDRESS=unix:path=" + runtimeDir + "/bus",
		"PATH=/usr/bin:/bin",
	}
	// The link is descriptor 3 of the helper.
	cmd.ExtraFiles = []*os.File{helperEnd}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: s.UID, Gid: s.GID, Groups: []uint32{s.GID}},
		Setsid:     true,
	}
	if err = cmd.Start(); err != nil {
		_ = agentEnd.Close()
		return nil, fmt.Errorf("start helper: %w", err)
	}
	return &helperLink{File: agentEnd, cmd: cmd}, nil
}

// runDesktopHelper is the helper process: see startDesktopHelper.
func runDesktopHelper() {
	if os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "the desktop helper does not run as root")
		os.Exit(2)
	}
	link := os.NewFile(3, "agent")
	if _, err := link.Stat(); err != nil {
		fmt.Fprintln(os.Stderr, "the desktop helper is started by the agent")
		os.Exit(2)
	}
	if err := remotedesktop.RunHelper(link); err != nil {
		fmt.Fprintln(os.Stderr, "desktop helper:", err)
		os.Exit(1)
	}
}
