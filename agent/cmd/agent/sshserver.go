// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"context"
	"log"
	"os"
	"sync"
	"time"

	"github.com/VuteTech/Bor/agent/internal/config"
	"github.com/VuteTech/Bor/agent/internal/policy"
	"github.com/VuteTech/Bor/agent/internal/policyclient"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// sshServerCacheEntry holds an SSH server policy alongside its binding
// priority.
type sshServerCacheEntry struct {
	id       string
	name     string
	priority int32
	policy   *pb.SshServerPolicy
}

var (
	sshServerCacheMu sync.Mutex
	sshServerCache   = make(map[string]sshServerCacheEntry)
)

// sshServerSnapshotStaging accumulates SSH server policies during a
// SNAPSHOT.
var sshServerSnapshotStaging map[string]sshServerCacheEntry

// sshServerSyncMu serialises syncs: each one checks and reloads sshd.
var sshServerSyncMu sync.Mutex

// sshServerSyncTimeout bounds the commands of one sync.
const sshServerSyncTimeout = time.Minute

func sshServerCachePut(e sshServerCacheEntry) {
	sshServerCacheMu.Lock()
	defer sshServerCacheMu.Unlock()
	sshServerCache[e.id] = e
}

func sshServerCacheRemove(id string) bool {
	sshServerCacheMu.Lock()
	defer sshServerCacheMu.Unlock()
	if _, ok := sshServerCache[id]; !ok {
		return false
	}
	delete(sshServerCache, id)
	return true
}

func sshServerCacheReplace(m map[string]sshServerCacheEntry) {
	sshServerCacheMu.Lock()
	defer sshServerCacheMu.Unlock()
	if m == nil {
		m = make(map[string]sshServerCacheEntry)
	}
	sshServerCache = m
}

func sshServerCacheEntries() []policy.SSHServerEntry {
	sshServerCacheMu.Lock()
	defer sshServerCacheMu.Unlock()
	entries := make([]policy.SSHServerEntry, 0, len(sshServerCache))
	for _, e := range sshServerCache {
		entries = append(entries, policy.SSHServerEntry{ID: e.id, Name: e.name, Priority: e.priority, Policy: e.policy})
	}
	return entries
}

// triggerSSHServerSync applies the bound SSH server policies, reports
// their compliance and, after a change, sends the cryptography inventory
// again so the server sees the new algorithms at once.
func triggerSSHServerSync(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	sshServerSyncMu.Lock()
	defer sshServerSyncMu.Unlock()
	if policyTypeFrozen("SshServer") {
		return // a policy came without content: nothing is changed
	}

	entries := sshServerCacheEntries()
	suppressManagedWrites(cfg, policy.SSHServerManagedFiles...)
	defer updateWatcher(cfg)

	syncCtx, cancel := context.WithTimeout(ctx, sshServerSyncTimeout)
	defer cancel()
	result := policy.SyncSSHServer(syncCtx, policy.DefaultSSHServerDeps(), entries)
	if len(entries) == 0 && result.Changed {
		log.Println("SSH server policy synced (0 policies): the configuration files were removed")
	}
	for _, e := range entries {
		r := result.Policies[e.ID]
		log.Printf("SSH server policy %q synced: %s - %s", e.Name, r.Status.String(), r.Message)
		_ = client.ReportComplianceWithStatus(ctx, e.ID, r.Status, r.Message, nil)
	}
	if result.Changed {
		go reportFacts(ctx, client, false, factCollectors...)
	}
}

// sshServerManagedPaths returns the files the watcher guards for this
// type, while they exist: the drop-in and the files it points to.
func sshServerManagedPaths() []string {
	var paths []string
	for _, f := range policy.SSHServerManagedFiles {
		if _, err := os.Stat(f); err == nil {
			paths = append(paths, f)
		}
	}
	return paths
}

// isSSHServerManagedPath reports whether a tampered path belongs to this
// type.
func isSSHServerManagedPath(path string) bool {
	for _, f := range policy.SSHServerManagedFiles {
		if path == f {
			return true
		}
	}
	return false
}
