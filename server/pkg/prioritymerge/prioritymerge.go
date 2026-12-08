// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package prioritymerge resolves the values several bound policies give
// for the same key. The policy with the highest binding priority wins a
// key. When the policies with the highest priority disagree, nobody wins:
// the key is left out and the disagreement is returned as a conflict, so
// that the result never depends on the order in which policies arrive.
package prioritymerge

import (
	"fmt"
	"sort"
	"strings"
)

// Source identifies the policy a value came from.
type Source struct {
	ID       string
	Name     string
	Priority int32
}

// Label names the policy with its priority, for messages.
func (s Source) Label() string {
	return fmt.Sprintf("%q (priority %d)", s.Name, s.Priority)
}

// Less orders sources by priority (highest first), then by name and ID,
// so that a merge visits policies in the same order on every node.
func Less(a, b Source) bool {
	if a.Priority != b.Priority {
		return a.Priority > b.Priority
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.ID < b.ID
}

// Conflict is a key that policies of the same priority set to different
// values. Nothing is applied for the key.
type Conflict struct {
	// Schema and Key identify the compliance item of the key.
	Schema string
	Key    string
	// Priority is the binding priority the policies share.
	Priority int32
	// Policies are the policies in conflict, ordered by name and ID.
	Policies []Source
}

// Involves reports whether the policy takes part in the conflict.
func (c *Conflict) Involves(policyID string) bool {
	for _, p := range c.Policies {
		if p.ID == policyID {
			return true
		}
	}
	return false
}

// Message describes the conflict.
func (c *Conflict) Message() string {
	names := make([]string, 0, len(c.Policies))
	for _, p := range c.Policies {
		names = append(names, p.Name)
	}
	return Message(c.Priority, names...)
}

// Message describes a conflict between the named policies of one
// priority.
func Message(priority int32, names ...string) string {
	quoted := make([]string, 0, len(names))
	for _, n := range names {
		quoted = append(quoted, fmt.Sprintf("%q", n))
	}
	var list string
	switch len(quoted) {
	case 0:
		list = "several policies"
	case 1:
		list = "policy " + quoted[0]
	default:
		list = "policies " + strings.Join(quoted[:len(quoted)-1], ", ") + " and " + quoted[len(quoted)-1]
	}
	return fmt.Sprintf("conflicting values from %s at the same priority %d; raise one binding's priority", list, priority)
}

// Resolved is the value that won a key.
type Resolved[V any] struct {
	Key   string
	Value V
	By    Source
}

type contender[V any] struct {
	src   Source
	value V
}

// Resolver collects the values policies give for keys and resolves each
// key. The order of the Set calls does not change the outcome.
type Resolver[V any] struct {
	schema string
	equal  func(a, b V) bool
	slots  map[string][]contender[V]
	order  []string
}

// New returns a resolver. schema is the compliance item schema of the
// keys; equal reports whether two values are the same setting.
func New[V any](schema string, equal func(a, b V) bool) *Resolver[V] {
	return &Resolver[V]{schema: schema, equal: equal, slots: map[string][]contender[V]{}}
}

// Set records that the policy src gives value for key.
func (r *Resolver[V]) Set(key string, src Source, value V) {
	cur, seen := r.slots[key]
	if !seen {
		r.order = append(r.order, key)
	}
	switch {
	case len(cur) == 0 || src.Priority > cur[0].src.Priority:
		r.slots[key] = []contender[V]{{src: src, value: value}}
	case src.Priority == cur[0].src.Priority:
		r.slots[key] = append(cur, contender[V]{src: src, value: value})
	}
}

// resolve returns the winner of one key, or the conflict.
func (r *Resolver[V]) resolve(key string) (Resolved[V], *Conflict) {
	cur := append([]contender[V](nil), r.slots[key]...)
	sort.SliceStable(cur, func(i, j int) bool { return Less(cur[i].src, cur[j].src) })
	agree := true
	for _, c := range cur[1:] {
		if !r.equal(cur[0].value, c.value) {
			agree = false
			break
		}
	}
	if agree {
		return Resolved[V]{Key: key, Value: cur[0].value, By: cur[0].src}, nil
	}
	c := &Conflict{Schema: r.schema, Key: key, Priority: cur[0].src.Priority}
	seen := map[string]bool{}
	for _, ct := range cur {
		if !seen[ct.src.ID] {
			seen[ct.src.ID] = true
			c.Policies = append(c.Policies, ct.src)
		}
	}
	return Resolved[V]{}, c
}

// Resolve returns the winning value of every key without a conflict, in
// the order the keys were first set, and the conflicts.
func (r *Resolver[V]) Resolve() ([]Resolved[V], []Conflict) {
	var values []Resolved[V]
	var conflicts []Conflict
	for _, key := range r.order {
		v, c := r.resolve(key)
		if c != nil {
			conflicts = append(conflicts, *c)
			continue
		}
		values = append(values, v)
	}
	return values, conflicts
}

// Lookup returns the winning value of key. ok is false when no policy
// set the key or the key is in conflict.
func (r *Resolver[V]) Lookup(key string) (value V, by Source, ok bool) {
	if len(r.slots[key]) == 0 {
		return value, by, false
	}
	v, c := r.resolve(key)
	if c != nil {
		return value, by, false
	}
	return v.Value, v.By, true
}

// Conflicts returns the conflicts only.
func (r *Resolver[V]) Conflicts() []Conflict {
	_, conflicts := r.Resolve()
	return conflicts
}

// InvolvedIn returns the conflicts the policy takes part in.
func InvolvedIn(conflicts []Conflict, policyID string) []Conflict {
	var out []Conflict
	for i := range conflicts {
		if conflicts[i].Involves(policyID) {
			out = append(out, conflicts[i])
		}
	}
	return out
}
