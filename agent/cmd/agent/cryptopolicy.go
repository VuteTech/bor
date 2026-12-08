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

// cryptoPolicyCacheEntry holds a system crypto policy alongside its
// binding priority.
type cryptoPolicyCacheEntry struct {
	id       string
	name     string
	priority int32
	policy   *pb.CryptoPolicy
}

var (
	cryptoPolicyCacheMu sync.Mutex
	cryptoPolicyCache   = make(map[string]cryptoPolicyCacheEntry)
)

// cryptoPolicySnapshotStaging accumulates crypto policies during a
// SNAPSHOT.
var cryptoPolicySnapshotStaging map[string]cryptoPolicyCacheEntry

// cryptoPolicySyncMu serialises syncs: update-crypto-policies takes
// seconds.
var cryptoPolicySyncMu sync.Mutex

// cryptoPolicyToolTimeout bounds one run of update-crypto-policies.
const cryptoPolicyToolTimeout = 2 * time.Minute

func cryptoPolicyCachePut(e cryptoPolicyCacheEntry) {
	cryptoPolicyCacheMu.Lock()
	defer cryptoPolicyCacheMu.Unlock()
	cryptoPolicyCache[e.id] = e
}

func cryptoPolicyCacheRemove(id string) bool {
	cryptoPolicyCacheMu.Lock()
	defer cryptoPolicyCacheMu.Unlock()
	if _, ok := cryptoPolicyCache[id]; !ok {
		return false
	}
	delete(cryptoPolicyCache, id)
	return true
}

func cryptoPolicyCacheReplace(m map[string]cryptoPolicyCacheEntry) {
	cryptoPolicyCacheMu.Lock()
	defer cryptoPolicyCacheMu.Unlock()
	if m == nil {
		m = make(map[string]cryptoPolicyCacheEntry)
	}
	cryptoPolicyCache = m
}

func cryptoPolicyCacheEntries() []policy.CryptoPolicyEntry {
	cryptoPolicyCacheMu.Lock()
	defer cryptoPolicyCacheMu.Unlock()
	entries := make([]policy.CryptoPolicyEntry, 0, len(cryptoPolicyCache))
	for _, e := range cryptoPolicyCache {
		entries = append(entries, policy.CryptoPolicyEntry{ID: e.id, Name: e.name, Priority: e.priority, Policy: e.policy})
	}
	return entries
}

// triggerCryptoPolicySync applies the bound crypto policies, reports
// their compliance and, after a change, sends the cryptography inventory
// again so the server sees the new policy at once.
func triggerCryptoPolicySync(ctx context.Context, client *policyclient.Client, cfg *config.Config) {
	cryptoPolicySyncMu.Lock()
	defer cryptoPolicySyncMu.Unlock()
	if policyTypeFrozen("CryptoPolicy") {
		return // a policy came without content: nothing is changed
	}

	entries := cryptoPolicyCacheEntries()
	paths := []string{policy.CryptoPolicyConfigPath, policy.CryptoPolicyStatePath}
	// The tool rewrites its files over seconds: keep the watcher quiet
	// for the whole run, then shorten the window to the usual two seconds.
	suppressManagedWritesFor(cfg, cryptoPolicyToolTimeout+2*time.Second, paths...)
	defer resetManagedWriteWindow(cfg, paths...)
	defer updateWatcher(cfg)

	toolCtx, cancel := context.WithTimeout(ctx, cryptoPolicyToolTimeout)
	defer cancel()
	result := policy.SyncCryptoPolicy(toolCtx, policy.DefaultCryptoPolicyDeps(), entries)
	if len(entries) == 0 {
		if result.Changed {
			log.Println("Crypto policy synced (0 policies): the previous policy was restored")
		}
	}
	for _, e := range entries {
		r := result.Policies[e.ID]
		log.Printf("Crypto policy %q synced: %s - %s", e.Name, r.Status.String(), r.Message)
		_ = client.ReportComplianceWithStatus(ctx, e.ID, r.Status, r.Message, nil)
	}
	if result.Changed {
		go reportFacts(ctx, client, false, factCollectors...)
	}
}

// cryptoPolicyManagedPaths returns the files the watcher guards for this
// type: the configured policy while a policy is bound, and Bor's record
// of the previous one while it exists.
func cryptoPolicyManagedPaths() []string {
	var paths []string
	if len(cryptoPolicyCacheEntries()) > 0 {
		if _, err := os.Stat(policy.CryptoPolicyConfigPath); err == nil {
			paths = append(paths, policy.CryptoPolicyConfigPath)
		}
	}
	if _, err := os.Stat(policy.CryptoPolicyStatePath); err == nil {
		paths = append(paths, policy.CryptoPolicyStatePath)
	}
	return paths
}

// isCryptoPolicyManagedPath reports whether a tampered path belongs to
// this type.
func isCryptoPolicyManagedPath(path string) bool {
	return path == policy.CryptoPolicyConfigPath || path == policy.CryptoPolicyStatePath
}
