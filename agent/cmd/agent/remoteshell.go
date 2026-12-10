// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"context"
	"errors"
	"log"
	"sync"
	"sync/atomic"

	"github.com/VuteTech/Bor/agent/internal/config"
	"github.com/VuteTech/Bor/agent/internal/logind"
	"github.com/VuteTech/Bor/agent/internal/policyclient"
	"github.com/VuteTech/Bor/agent/internal/remoteshell"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

var (
	remoteShellMu      sync.Mutex
	remoteShellRunner  *remoteshell.Runner
	remoteShellConsent *remoteshell.Consent
	// remoteShellClient is the client the answers of the users are
	// reported through.
	remoteShellClient atomic.Pointer[policyclient.Client]
)

// initRemoteShell builds the session runner and the approval keeper from
// the node's configuration, once: they know whether a session is open and
// what the users allowed, and must outlive a reconnect of the policy
// stream.
// An unreadable min_consent is treated as the strictest value: a typing
// mistake must not open the node further than its administrator meant.
func initRemoteShell(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	remoteShellClient.Store(client)
	remoteShellMu.Lock()
	defer remoteShellMu.Unlock()
	if remoteShellRunner != nil {
		// Reconnected: a server that restarted has to hear again why the
		// open requests are waiting.
		if remoteShellConsent != nil {
			remoteShellConsent.Reset()
		}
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
	opts := remoteshell.Options{
		Enabled:     cfg.RemoteShell.Enabled,
		MinConsent:  minConsent,
		MaxDuration: maxDuration,
		Start:       remoteshell.StartRootShell,
	}
	var (
		desktop      *remoteshell.SystemDesktop
		screenAsking *remoteshell.Consent
	)
	if mgr := logind.New(); (cfg.RemoteShell.Enabled || cfg.RemoteDesktop.Enabled) && mgr.Available() {
		desktop = &remoteshell.SystemDesktop{Logind: mgr}
		consent := remoteshell.NewConsent(remoteshell.ConsentOptions{
			Desktop:    desktop,
			Report:     reportRemoteShellDecision,
			MinConsent: minConsent,
		})
		remoteShellConsent, screenAsking = consent, consent
		opts.Approved = consent.Approved
		opts.Session = consent.SessionStarted
		go consent.Run(ctx)
		// A request shows up the moment a user unlocks the screen.
		go logind.WatchLockChanges(ctx, consent.Kick)
	}
	remoteShellRunner = remoteshell.NewRunner(opts)
	initRemoteDesktop(cfg, desktop, screenAsking, minConsent, maxDuration)
}

func reportRemoteShellDecision(ctx context.Context, requestID string, decision pb.RemoteShellDecision, user string) (bool, error) {
	client := remoteShellClient.Load()
	if client == nil {
		return false, errors.New("not connected")
	}
	return client.ReportRemoteShellDecision(ctx, requestID, decision, user)
}

// handleRemoteShellAccess takes a request for the user's approval, or
// its withdrawal. A node without a desktop login service cannot ask
// anybody; the request then waits on the server until it expires.
func handleRemoteShellAccess(access *pb.RemoteShellAccess) {
	remoteShellMu.Lock()
	consent := remoteShellConsent
	remoteShellMu.Unlock()
	if consent == nil {
		if access.GetCancelled() {
			return
		}
		log.Printf("remote shell: %q asks for access (reason: %q), but this node has no desktop login service to ask a user through",
			access.GetRequestedBy(), access.GetReason())
		// Tell the server, so the operator sees what the request waits for.
		go func() {
			if _, err := reportRemoteShellDecision(context.Background(), access.GetRequestId(),
				pb.RemoteShellDecision_REMOTE_SHELL_DECISION_WAITING_FOR_USER, ""); err != nil {
				log.Printf("remote shell: %v", err)
			}
		}()
		return
	}
	consent.Handle(access)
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
