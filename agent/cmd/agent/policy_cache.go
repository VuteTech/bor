// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"maps"
	"sync"
)

// policyCache holds the active policies of one type by policy ID. The
// policy stream changes it while the syncs, their timers and the file
// watcher read it from other goroutines, so every access takes the lock:
// a map that is read and written at the same time aborts the process.
//
// The zero value is an empty cache.
type policyCache[T any] struct {
	mu      sync.RWMutex
	entries map[string]T
}

// Put stores the policy with the given ID.
func (c *policyCache[T]) Put(id string, entry T) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]T)
	}
	c.entries[id] = entry
}

// Remove deletes the policy with the given ID and reports whether it was
// there.
func (c *policyCache[T]) Remove(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.entries[id]
	delete(c.entries, id)
	return ok
}

// Has reports whether the cache holds a policy with the given ID.
func (c *policyCache[T]) Has(id string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.entries[id]
	return ok
}

// Len returns the number of policies.
func (c *policyCache[T]) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// Replace makes the cache hold a copy of entries. Nil empties it.
func (c *policyCache[T]) Replace(entries map[string]T) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = maps.Clone(entries)
}

// Snapshot returns a copy of the cache that the caller owns: it can be
// read at leisure while the stream goes on changing the cache.
func (c *policyCache[T]) Snapshot() map[string]T {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.entries == nil {
		return map[string]T{}
	}
	return maps.Clone(c.entries)
}
