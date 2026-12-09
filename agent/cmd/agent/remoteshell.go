// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"context"
	"fmt"
	"html"
	"log"
	"sync"

	"github.com/VuteTech/Bor/agent/internal/config"
	"github.com/VuteTech/Bor/agent/internal/logind"
	"github.com/VuteTech/Bor/agent/internal/notify"
	"github.com/VuteTech/Bor/agent/internal/policyclient"
	"github.com/VuteTech/Bor/agent/internal/remoteshell"
	"github.com/VuteTech/Bor/agent/internal/updates"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const remoteShellAppName = "Bor Remote Access"

var (
	remoteShellMu     sync.Mutex
	remoteShellRunner *remoteshell.Runner
)

// initRemoteShell builds the session runner from the node's configuration,
// once: the runner knows whether a session is open and must outlive a
// reconnect of the policy stream.
// An unreadable min_consent is treated as the strictest value: a typing
// mistake must not open the node further than its administrator meant.
func initRemoteShell(cfg *config.Config) {
	remoteShellMu.Lock()
	defer remoteShellMu.Unlock()
	if remoteShellRunner != nil {
		return
	}
	minConsent, ok := remoteshell.ParseConsent(cfg.RemoteShell.MinConsent)
	if !ok {
		log.Printf("remote shell: unknown remote_shell.min_consent %q; using approval_password", cfg.RemoteShell.MinConsent)
		minConsent = pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL_PASSWORD
	}
	maxDuration := cfg.RemoteShell.MaxDuration
	if maxDuration < 0 {
		maxDuration = 0
	}
	remoteShellRunner = remoteshell.NewRunner(remoteshell.Options{
		Enabled:     cfg.RemoteShell.Enabled,
		MinConsent:  minConsent,
		MaxDuration: maxDuration,
		Start:       remoteshell.StartRootShell,
		Notify:      notifyRemoteShell,
	})
}

func currentRemoteShellRunner() *remoteshell.Runner {
	remoteShellMu.Lock()
	defer remoteShellMu.Unlock()
	return remoteShellRunner
}

// remoteShellCapability is the node facts section of the remote shell. A
// node that has not built its runner yet reports the feature as off.
func remoteShellCapability() *pb.RemoteShellCapability {
	if r := currentRemoteShellRunner(); r != nil {
		return r.Capability()
	}
	return &pb.RemoteShellCapability{}
}

// runRemoteShell serves one terminal session requested from the node
// page, on a connection of its own.
func runRemoteShell(ctx context.Context, client *policyclient.Client, _ *config.Config, start *pb.RemoteShellStart) {
	runner := currentRemoteShellRunner()
	if runner == nil {
		return
	}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, closeConn, err := client.OpenRemoteShell(sctx)
	if err != nil {
		log.Printf("remote shell: %v", err)
		return
	}
	defer closeConn()
	runner.Run(sctx, start, stream)
}

// notifyRemoteShell tells every logged-in graphical user that an
// administrator has a terminal open on the node, and replaces the notice
// when the session ends. The operator's name and reason come from the
// server and are shown as text, never as markup.
func notifyRemoteShell(start *pb.RemoteShellStart) func() {
	mgr := logind.New()
	if !mgr.Available() {
		return nil
	}
	who := html.EscapeString(start.GetRequestedBy())
	body := fmt.Sprintf("Administrator %s has opened a remote terminal on this computer.", who)
	if reason := html.EscapeString(start.GetReason()); reason != "" {
		body += " Reason: " + reason
	}
	type shown struct {
		session updates.UserSession
		id      uint32
	}
	var notices []shown
	for _, s := range updates.Sessions(mgr) {
		if !s.Graphical {
			continue
		}
		id, err := notify.SendAlert(&notify.AlertTarget{
			UID: s.UID, GID: s.GID, User: s.User, AppName: remoteShellAppName,
			Summary: "Remote support session in progress", Body: body, Critical: true,
		})
		if err != nil {
			log.Printf("remote shell: notifying %s: %v", s.User, err)
			continue
		}
		notices = append(notices, shown{s, id})
	}
	return func() {
		for _, n := range notices {
			if _, err := notify.SendAlert(&notify.AlertTarget{
				UID: n.session.UID, GID: n.session.GID, User: n.session.User, AppName: remoteShellAppName,
				Summary: "Remote support session ended", Body: fmt.Sprintf("The remote terminal of administrator %s is closed.", who),
				ReplaceID: n.id, TimeoutMS: 10000,
			}); err != nil {
				log.Printf("remote shell: notifying %s: %v", n.session.User, err)
			}
		}
	}
}
