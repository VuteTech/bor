// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"

	"github.com/VuteTech/Bor/server/pkg/prioritymerge"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// Compliance item schemas of the settings of the browser types.
const (
	FirefoxItemSetting     = "firefox:setting"
	ThunderbirdItemSetting = "thunderbird:setting"
	ChromeItemSetting      = "chrome:setting"
	EdgeItemSetting        = "edge:setting"
)

// BrowserEntry is one bound Firefox, Thunderbird, Chrome or Edge policy
// with the binding it came through.
type BrowserEntry struct {
	Source prioritymerge.Source
	Policy proto.Message
}

type browserNode struct {
	src   prioritymerge.Source
	value interface{}
}

// mergeBrowserPolicies renders every policy to the JSON the browser
// reads and merges the documents by binding priority. A setting comes
// from the policy with the highest priority; settings that policies of
// the same priority give different values are left out and returned as
// conflicts, with the dotted path of the setting as the key. Lists are a
// union across all policies whatever their priority.
func mergeBrowserPolicies(schema string, entries []BrowserEntry) (map[string]interface{}, []prioritymerge.Conflict, error) {
	sorted := make([]BrowserEntry, 0, len(entries))
	for _, e := range entries {
		if e.Policy != nil && e.Policy.ProtoReflect().IsValid() {
			sorted = append(sorted, e)
		}
	}
	sort.SliceStable(sorted, func(i, j int) bool { return prioritymerge.Less(sorted[i].Source, sorted[j].Source) })

	opts := protojson.MarshalOptions{EmitUnpopulated: false}
	nodes := make([]browserNode, 0, len(sorted))
	for _, e := range sorted {
		raw, err := opts.Marshal(e.Policy)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to marshal policy %q: %w", e.Source.Name, err)
		}
		var doc map[string]interface{}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, nil, fmt.Errorf("failed to parse marshalled policy %q: %w", e.Source.Name, err)
		}
		nodes = append(nodes, browserNode{src: e.Source, value: doc})
	}

	m := &browserMerger{schema: schema}
	merged, _ := m.merge("", nodes)
	out, _ := merged.(map[string]interface{})
	if out == nil {
		out = map[string]interface{}{}
	}
	return out, m.conflicts, nil
}

type browserMerger struct {
	schema    string
	conflicts []prioritymerge.Conflict
}

// merge combines the values the policies give at one path. nodes are in
// merge order (highest priority first). ok is false when nothing is left
// to write at the path.
func (m *browserMerger) merge(path string, nodes []browserNode) (value interface{}, ok bool) {
	if len(nodes) == 0 {
		return nil, false
	}
	allMaps, allLists := true, true
	for _, n := range nodes {
		if _, isMap := n.value.(map[string]interface{}); !isMap {
			allMaps = false
		}
		if _, isList := n.value.([]interface{}); !isList {
			allLists = false
		}
	}
	switch {
	case allMaps:
		return m.mergeMaps(path, nodes)
	case allLists:
		return mergeBrowserLists(nodes), true
	}
	r := prioritymerge.New(m.schema, reflect.DeepEqual)
	for _, n := range nodes {
		r.Set(path, n.src, n.value)
	}
	if v, _, found := r.Lookup(path); found {
		return v, true
	}
	m.conflicts = append(m.conflicts, r.Conflicts()...)
	return nil, false
}

func (m *browserMerger) mergeMaps(path string, nodes []browserNode) (interface{}, bool) {
	keys := map[string]bool{}
	for _, n := range nodes {
		for k := range n.value.(map[string]interface{}) {
			keys[k] = true
		}
	}
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)

	out := make(map[string]interface{}, len(names))
	for _, k := range names {
		var children []browserNode
		for _, n := range nodes {
			if v, has := n.value.(map[string]interface{})[k]; has {
				children = append(children, browserNode{src: n.src, value: v})
			}
		}
		childPath := k
		if path != "" {
			childPath = path + "." + k
		}
		if v, ok := m.merge(childPath, children); ok {
			out[k] = v
		}
	}
	// An object every member of which is in conflict is left out; an
	// object that was empty to begin with stays.
	if len(out) == 0 && len(names) > 0 {
		return nil, false
	}
	return out, true
}

// mergeBrowserLists returns the union of the lists, without duplicates,
// in merge order.
func mergeBrowserLists(nodes []browserNode) []interface{} {
	out := []interface{}{}
	seen := map[string]bool{}
	for _, n := range nodes {
		for _, item := range n.value.([]interface{}) {
			id, err := json.Marshal(item)
			if err == nil {
				if seen[string(id)] {
					continue
				}
				seen[string(id)] = true
			}
			out = append(out, item)
		}
	}
	return out
}
