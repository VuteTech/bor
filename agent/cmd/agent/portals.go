// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/VuteTech/Bor/agent/internal/config"
	"github.com/VuteTech/Bor/agent/internal/notify"
	"github.com/VuteTech/Bor/agent/internal/policy"
	"github.com/VuteTech/Bor/agent/internal/policyclient"
	"github.com/VuteTech/Bor/agent/internal/portals"
	"github.com/VuteTech/Bor/agent/internal/systemd"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/userdb"
)

const (
	// portalsSyncWindow is how long the file watcher stays quiet for the
	// files of a sync, which talks to every user session on the way.
	portalsSyncWindow = 60 * time.Second
	// portalsChangeDelay collects a burst of permission store changes
	// (the agent's own writes included) into one sync.
	portalsChangeDelay = 500 * time.Millisecond
	// portalsNotifyCooldown limits the notifications one user gets.
	portalsNotifyCooldown = time.Minute
	// portalsSessionPoll is how often the set of logged-in users is
	// compared, so a login is acted on without waiting for the reconcile.
	portalsSessionPoll = 2 * time.Second
	// portalsFlatpakTimeout bounds one "flatpak override" run as a user.
	portalsFlatpakTimeout = 30 * time.Second
)

// portalsCacheEntry holds a desktop portals policy alongside its binding
// priority and name.
type portalsCacheEntry struct {
	id       string
	name     string
	priority int32
	policy   *pb.PortalsPolicy
}

var (
	portalsCacheMu sync.Mutex
	portalsCache   = make(map[string]portalsCacheEntry)
)

// portalsSnapshotStaging accumulates desktop portals policies during a
// SNAPSHOT.
var portalsSnapshotStaging map[string]portalsCacheEntry

// portalsSyncMu serialises syncs and guards portalsLastCount.
var portalsSyncMu sync.Mutex

// portalsLastCount is the number of policies of the last logged sync, so
// the periodic reconcile does not fill the log.
var portalsLastCount = -1

// Shared between the stream goroutine, the reconcile ticker and the
// permission store signal handlers.
var (
	portalsRunMu        sync.Mutex
	portalsSessions     *portals.BridgeSessions
	portalsCancel       context.CancelFunc
	portalsChangeTimer  *time.Timer
	portalsLastNotified = map[uint32]time.Time{}
)

func portalsCachePut(e portalsCacheEntry) {
	portalsCacheMu.Lock()
	defer portalsCacheMu.Unlock()
	portalsCache[e.id] = e
}

func portalsCacheRemove(id string) bool {
	portalsCacheMu.Lock()
	defer portalsCacheMu.Unlock()
	if _, ok := portalsCache[id]; !ok {
		return false
	}
	delete(portalsCache, id)
	return true
}

func portalsCacheReplace(m map[string]portalsCacheEntry) {
	portalsCacheMu.Lock()
	defer portalsCacheMu.Unlock()
	if m == nil {
		m = make(map[string]portalsCacheEntry)
	}
	portalsCache = m
}

func portalsCacheEntries() []policy.PortalsEntry {
	portalsCacheMu.Lock()
	defer portalsCacheMu.Unlock()
	entries := make([]policy.PortalsEntry, 0, len(portalsCache))
	for _, e := range portalsCache {
		entries = append(entries, policy.PortalsEntry{ID: e.id, Name: e.name, Priority: e.priority, Policy: e.policy})
	}
	return entries
}

// portalsHome returns a user's home directory from the user database.
func portalsHome(u systemd.UserSession) string {
	acct, err := userdb.LookupUserID(u.UID)
	if err != nil {
		return ""
	}
	return acct.HomeDir
}

// portalsFlatpakOverride runs "flatpak" as the user, with the user's own
// environment and none of the agent's.
func portalsFlatpakOverride(binary string) func(systemd.UserSession, string, []string) error {
	return func(u systemd.UserSession, home string, args []string) error {
		ctx, cancel := context.WithTimeout(context.Background(), portalsFlatpakTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...) //nolint:gosec // G204: binary from the agent configuration; arguments are built from validated policy values
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: u.UID, Gid: u.GID},
			Setpgid:    true,
		}
		runtimeDir := u.RuntimeDir
		if runtimeDir == "" {
			runtimeDir = fmt.Sprintf("/run/user/%d", u.UID)
		}
		cmd.Dir = "/"
		cmd.Env = []string{
			"HOME=" + home,
			"USER=" + u.User,
			"LC_ALL=C",
			"PATH=/usr/bin:/bin",
			"XDG_RUNTIME_DIR=" + runtimeDir,
			"DBUS_SESSION_BUS_ADDRESS=unix:path=" + runtimeDir + "/bus",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("flatpak %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}

// portalsOptions assembles the node facilities of a sync.
func portalsOptions(cfg *config.Config) *policy.PortalsOptions {
	opts := policy.DefaultPortalsOptions(cfg.Portals.StatePath)
	opts.HomeDir = portalsHome
	if policy.FlatpakAvailable(cfg.Flatpak.Binary) {
		opts.FlatpakOverride = portalsFlatpakOverride(cfg.Flatpak.Binary)
	}
	portalsRunMu.Lock()
	if portalsSessions != nil {
		opts.Sessions = portalsSessions
	}
	portalsRunMu.Unlock()
	return opts
}

// startPortals opens the access to user sessions and starts the reconcile
// ticker. It is called on every connect; only the first call does work.
func startPortals(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	portalsRunMu.Lock()
	defer portalsRunMu.Unlock()
	if portalsSessions != nil {
		return
	}
	if _, err := exec.LookPath(systemd.DefaultStdioBridge); err != nil {
		log.Printf("desktop portals: %s not found; per-application rules will report INAPPLICABLE on this node", systemd.DefaultStdioBridge)
		return
	}
	portalsSessions = &portals.BridgeSessions{
		OnChange: func(uint32, string, string) { portalsStoreChanged(ctx, client, cfg) },
	}
	interval := cfg.Portals.ReconcileInterval
	if interval <= 0 {
		return
	}
	tickCtx, cancel := context.WithCancel(ctx)
	portalsCancel = cancel
	sessions := portalsSessions
	go func() {
		// A login or logout is noticed within seconds by comparing the set
		// of session buses; everything else waits for the reconcile.
		poll := time.NewTicker(portalsSessionPoll)
		defer poll.Stop()
		t := time.NewTicker(interval)
		defer t.Stop()
		known := portalsSessionSet(sessions.List(tickCtx))
		for {
			select {
			case <-tickCtx.Done():
				return
			case <-poll.C:
				if now := portalsSessionSet(sessions.List(tickCtx)); now != known {
					known = now
					portalsReconcileTick(tickCtx, client, cfg)
				}
			case <-t.C:
				portalsReconcileTick(tickCtx, client, cfg)
			}
		}
	}()
}

// portalsSessionSet names the set of logged-in users.
func portalsSessionSet(users []systemd.UserSession) string {
	var b strings.Builder
	for _, u := range users {
		b.WriteString(strconv.FormatUint(uint64(u.UID), 10))
		b.WriteByte(',')
	}
	return b.String()
}

// stopPortals ends the ticker and the session connections.
func stopPortals() {
	portalsRunMu.Lock()
	defer portalsRunMu.Unlock()
	if portalsCancel != nil {
		portalsCancel()
		portalsCancel = nil
	}
	if portalsChangeTimer != nil {
		portalsChangeTimer.Stop()
		portalsChangeTimer = nil
	}
	if portalsSessions != nil {
		portalsSessions.Close()
		portalsSessions = nil
	}
}

// portalsHasWork reports whether a sync has anything to do: a policy is
// bound, or an earlier one left changes to put back (for example in the
// session of a user who was logged out when it was unbound).
func portalsHasWork(cfg *config.Config) bool {
	if len(portalsCacheEntries()) > 0 {
		return true
	}
	_, err := os.Stat(cfg.Portals.StatePath)
	return err == nil
}

// portalsReconcileTick re-runs the sync so a user who logged in, a newly
// installed application and a change made by hand are all picked up.
func portalsReconcileTick(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	if ctx.Err() != nil || !portalsHasWork(cfg) {
		return
	}
	triggerPortalsSync(ctx, client, cfg)
}

// portalsStoreChanged is called for every change in a user's permission
// store and schedules one sync for a burst of them.
func portalsStoreChanged(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	portalsRunMu.Lock()
	defer portalsRunMu.Unlock()
	if portalsChangeTimer != nil {
		portalsChangeTimer.Reset(portalsChangeDelay)
		return
	}
	portalsChangeTimer = time.AfterFunc(portalsChangeDelay, func() {
		portalsRunMu.Lock()
		portalsChangeTimer = nil
		portalsRunMu.Unlock()
		if ctx.Err() == nil && portalsHasWork(cfg) {
			triggerPortalsSync(ctx, client, cfg)
		}
	})
}

// triggerPortalsSync runs one sync at a time.
func triggerPortalsSync(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	portalsSyncMu.Lock()
	defer portalsSyncMu.Unlock()
	syncAllPortals(ctx, client, cfg)
}

// syncAllPortals applies the merged policies, reports per-policy
// compliance and reports the user changes it put back. Must be called
// with portalsSyncMu held.
func syncAllPortals(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	if policyTypeFrozen("Portals") {
		return // a policy came without content: nothing is changed
	}
	entries := portalsCacheEntries()
	opts := portalsOptions(cfg)

	writable := policy.PortalsCandidatePaths(entries, opts)
	suppressManagedWritesFor(cfg, portalsSyncWindow, writable...)
	defer updateWatcher(cfg)
	defer resetManagedWriteWindow(cfg, writable...)

	res, err := policy.SyncPortals(ctx, entries, opts)
	if err != nil {
		log.Printf("desktop portals: sync failed: %v", err)
		for _, e := range entries {
			_ = client.ReportComplianceWithStatus(ctx, e.ID, pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, err.Error(), nil)
		}
		return
	}
	for _, w := range res.Warnings {
		log.Printf("desktop portals: %s", w)
	}
	if n := len(entries); n != portalsLastCount || len(res.Events) > 0 {
		log.Printf("Desktop portals policies synced (%d policies, %d reverted changes)", n, len(res.Events))
		portalsLastCount = n
	}
	for _, e := range entries {
		items := res.Items[e.ID]
		status, msg := policy.RollupPortalsItems(items)
		if rerr := client.ReportComplianceWithStatus(ctx, e.ID, status, msg, items); rerr != nil {
			log.Printf("desktop portals: compliance report for %s failed: %v", e.Name, rerr)
		}
	}
	for _, ev := range res.Events {
		log.Printf("desktop portals: reverted: %s", ev.Description)
		if ev.Path != "" {
			// The file watcher reports the files it saw change itself.
			if !portalsWatcherSaw(ev.Path) {
				if rerr := client.ReportTamperEvent(ctx, ev.Path, nil); rerr != nil {
					log.Printf("desktop portals: tamper report failed: %v", rerr)
				}
			}
			continue
		}
		actors := []policyclient.TamperProcess{{User: ev.User.String()}}
		if rerr := client.ReportUnitTamperEvent(ctx, ev.Resource, ev.Description, actors); rerr != nil {
			log.Printf("desktop portals: tamper report failed: %v", rerr)
		}
		if res.Notify {
			portalsNotify(&ev)
		}
	}
}

// portalsWatcherReported remembers the files the file watcher reported as
// changed, so a sync that finds the same change does not report it twice.
var portalsWatcherReported = map[string]time.Time{}

// portalsNoteWatcherEvent records a change the file watcher reports.
func portalsNoteWatcherEvent(path string) {
	portalsRunMu.Lock()
	defer portalsRunMu.Unlock()
	portalsWatcherReported[path] = time.Now()
}

func portalsWatcherSaw(path string) bool {
	portalsRunMu.Lock()
	defer portalsRunMu.Unlock()
	t, ok := portalsWatcherReported[path]
	delete(portalsWatcherReported, path)
	return ok && time.Since(t) < portalsSyncWindow
}

// portalsNotify tells a user that a change of theirs was reverted, at
// most once per cooldown.
func portalsNotify(ev *policy.PortalsEvent) {
	portalsRunMu.Lock()
	last := portalsLastNotified[ev.User.UID]
	if time.Since(last) < portalsNotifyCooldown {
		portalsRunMu.Unlock()
		return
	}
	portalsLastNotified[ev.User.UID] = time.Now()
	portalsRunMu.Unlock()
	go func() {
		_, err := notify.SendAlert(&notify.AlertTarget{
			UID:       ev.User.UID,
			GID:       ev.User.GID,
			User:      ev.User.User,
			Summary:   "Setting managed by your organization",
			Body:      "An application permission you changed is set by your administrator and was put back.",
			TimeoutMS: 10000,
			AppName:   "Bor",
		})
		if err != nil {
			log.Printf("desktop portals: notification for %s failed: %v", ev.User, err)
		}
	}()
}

// portalsManagedPaths lists the files the type manages, for the watcher.
func portalsManagedPaths(cfg *config.Config) []string {
	return policy.PortalsManagedPaths(policy.DefaultPortalsOptions(cfg.Portals.StatePath))
}

// isPortalsManagedPath reports whether a changed file belongs to the type.
func isPortalsManagedPath(cfg *config.Config, path string) bool {
	return policy.PortalsOwnsPath(policy.DefaultPortalsOptions(cfg.Portals.StatePath), path)
}
