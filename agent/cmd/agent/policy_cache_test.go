// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"strconv"
	"sync"
	"testing"
)

func TestPolicyCache(t *testing.T) {
	var c policyCache[int]
	if c.Len() != 0 || c.Has("a") || c.Remove("a") || len(c.Snapshot()) != 0 {
		t.Fatal("the zero value is not an empty cache")
	}
	c.Put("a", 1)
	c.Put("b", 2)
	snapshot := c.Snapshot()
	c.Put("a", 3)
	if !c.Remove("b") || c.Remove("b") {
		t.Error("Remove reports wrongly whether the policy was there")
	}
	if snapshot["a"] != 1 || snapshot["b"] != 2 {
		t.Errorf("a snapshot followed the cache: %v", snapshot)
	}
	if c.Len() != 1 || !c.Has("a") || c.Snapshot()["a"] != 3 {
		t.Errorf("cache = %v", c.Snapshot())
	}

	staging := map[string]int{"x": 9}
	c.Replace(staging)
	staging["y"] = 10
	if c.Len() != 1 || !c.Has("x") {
		t.Errorf("after Replace the cache = %v, want a copy of the map as it was", c.Snapshot())
	}
	c.Replace(nil)
	if c.Len() != 0 {
		t.Error("Replace(nil) left policies")
	}
}

// The policy stream writes while syncs and the file watcher read. With a
// plain map this ends the process ("concurrent map iteration and map
// write"); run with -race.
func TestPolicyCache_ConcurrentUse(t *testing.T) {
	var c policyCache[int]
	c.Put("kept", 0)
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := range 500 {
				id := strconv.Itoa(w*1000 + i)
				c.Put(id, i)
				if i%3 == 0 {
					c.Remove(id)
				}
				if i%100 == 0 {
					c.Replace(map[string]int{"kept": i})
				}
			}
		})
		wg.Go(func() {
			for range 500 {
				total := 0
				for _, v := range c.Snapshot() {
					total += v
				}
				_ = total + c.Len()
				c.Has("kept")
			}
		})
	}
	wg.Wait()
	if !c.Has("kept") {
		t.Error("the policy that every writer put last is gone")
	}
}
