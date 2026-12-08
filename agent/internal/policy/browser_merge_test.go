// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"fmt"
	"reflect"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/prioritymerge"
	"google.golang.org/protobuf/proto"
)

// browserTestEntries binds the policies with rising priorities, so a
// later policy wins over an earlier one.
func browserTestEntries[P proto.Message](policies []P) []BrowserEntry {
	if policies == nil {
		return nil
	}
	entries := make([]BrowserEntry, 0, len(policies))
	for i, p := range policies {
		name := fmt.Sprintf("policy-%d", i)
		entries = append(entries, BrowserEntry{
			Source: prioritymerge.Source{ID: name, Name: name, Priority: int32(i)}, //nolint:gosec // G115: small test index
			Policy: p,
		})
	}
	return entries
}

func browserTestEntry(name string, priority int32, p proto.Message) BrowserEntry {
	return BrowserEntry{Source: prioritymerge.Source{ID: name, Name: name, Priority: priority}, Policy: p}
}

func TestMergeBrowserPolicies(t *testing.T) {
	strPtr := func(s string) *string { return &s }
	tests := []struct {
		name          string
		entries       []BrowserEntry
		want          map[string]interface{}
		wantConflicts map[string][]string
	}{
		{
			name:    "no policies",
			entries: nil,
			want:    map[string]interface{}{},
		},
		{
			name: "nil policies are skipped",
			entries: []BrowserEntry{
				browserTestEntry("a", 0, (*pb.FirefoxPolicy)(nil)),
				browserTestEntry("b", 0, &pb.FirefoxPolicy{DisableTelemetry: boolPtr(true)}),
			},
			want: map[string]interface{}{"DisableTelemetry": true},
		},
		{
			name: "higher priority wins whatever the order",
			entries: []BrowserEntry{
				browserTestEntry("high", 20, &pb.FirefoxPolicy{DisableTelemetry: boolPtr(true)}),
				browserTestEntry("low", 10, &pb.FirefoxPolicy{DisableTelemetry: boolPtr(false), DisablePocket: boolPtr(true)}),
			},
			want: map[string]interface{}{"DisableTelemetry": true, "DisablePocket": true},
		},
		{
			name: "same priority and same value",
			entries: []BrowserEntry{
				browserTestEntry("a", 10, &pb.FirefoxPolicy{DisableTelemetry: boolPtr(true)}),
				browserTestEntry("b", 10, &pb.FirefoxPolicy{DisableTelemetry: boolPtr(true)}),
			},
			want: map[string]interface{}{"DisableTelemetry": true},
		},
		{
			name: "same priority and different values apply nothing",
			entries: []BrowserEntry{
				browserTestEntry("b", 10, &pb.FirefoxPolicy{DisableTelemetry: boolPtr(false), DisablePocket: boolPtr(true)}),
				browserTestEntry("a", 10, &pb.FirefoxPolicy{DisableTelemetry: boolPtr(true)}),
			},
			want:          map[string]interface{}{"DisablePocket": true},
			wantConflicts: map[string][]string{"DisableTelemetry": {"a", "b"}},
		},
		{
			name: "a tie below the winner is no conflict",
			entries: []BrowserEntry{
				browserTestEntry("a", 10, &pb.FirefoxPolicy{DisableTelemetry: boolPtr(false)}),
				browserTestEntry("b", 10, &pb.FirefoxPolicy{DisableTelemetry: boolPtr(true)}),
				browserTestEntry("top", 30, &pb.FirefoxPolicy{DisableTelemetry: boolPtr(true)}),
			},
			want: map[string]interface{}{"DisableTelemetry": true},
		},
		{
			name: "lists are a union across priorities without duplicates",
			entries: []BrowserEntry{
				browserTestEntry("low", 1, &pb.FirefoxPolicy{Extensions: &pb.FirefoxExtensions{Install: []string{"ext1@example.com", "ext2@example.com"}}}),
				browserTestEntry("high", 9, &pb.FirefoxPolicy{Extensions: &pb.FirefoxExtensions{Install: []string{"ext2@example.com", "ext3@example.com"}}}),
			},
			want: map[string]interface{}{"Extensions": map[string]interface{}{
				"Install": []interface{}{"ext2@example.com", "ext3@example.com", "ext1@example.com"},
			}},
		},
		{
			name: "a conflict inside a nested setting names its path",
			entries: []BrowserEntry{
				browserTestEntry("a", 5, &pb.ChromePolicy{HomepageLocation: strPtr("https://a.example")}),
				browserTestEntry("b", 5, &pb.ChromePolicy{HomepageLocation: strPtr("https://b.example"), HomepageIsNewTabPage: boolPtr(false)}),
			},
			want:          map[string]interface{}{"HomepageIsNewTabPage": false},
			wantConflicts: map[string][]string{"HomepageLocation": {"a", "b"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, conflicts, err := mergeBrowserPolicies("test:setting", tt.entries)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("merged = %v, want %v", got, tt.want)
			}
			gotConflicts := map[string][]string{}
			for _, c := range conflicts {
				if c.Schema != "test:setting" {
					t.Errorf("conflict schema = %q", c.Schema)
				}
				for _, p := range c.Policies {
					gotConflicts[c.Key] = append(gotConflicts[c.Key], p.ID)
				}
			}
			if len(tt.wantConflicts) == 0 {
				tt.wantConflicts = map[string][]string{}
			}
			if !reflect.DeepEqual(gotConflicts, tt.wantConflicts) {
				t.Errorf("conflicts = %v, want %v", gotConflicts, tt.wantConflicts)
			}
		})
	}
}

func TestMergeBrowserPoliciesNestedConflictPath(t *testing.T) {
	entries := []BrowserEntry{
		browserTestEntry("a", 5, &pb.FirefoxPolicy{Extensions: &pb.FirefoxExtensions{Install: []string{"x@example.com"}}, DisablePocket: boolPtr(true)}),
		browserTestEntry("b", 5, &pb.FirefoxPolicy{DisablePocket: boolPtr(false)}),
	}
	got, conflicts, err := mergeBrowserPolicies(FirefoxItemSetting, entries)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := got["DisablePocket"]; has {
		t.Error("a setting in conflict was written")
	}
	if len(conflicts) != 1 || conflicts[0].Key != "DisablePocket" || conflicts[0].Schema != FirefoxItemSetting {
		t.Errorf("conflicts = %+v", conflicts)
	}
	if _, has := got["Extensions"]; !has {
		t.Error("a setting outside the conflict was dropped")
	}
}
