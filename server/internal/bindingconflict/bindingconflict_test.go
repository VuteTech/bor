// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package bindingconflict

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/VuteTech/Bor/server/internal/export"
	"github.com/VuteTech/Bor/server/internal/models"
)

func TestDifferingKeys(t *testing.T) {
	tests := []struct {
		name   string
		typ    string
		a, b   string
		want   []string
		wantOK bool
	}{
		{
			name:   "dconf same key different value",
			typ:    "Dconf",
			a:      `{"entries":[{"schema_id":"org.gnome.desktop.screensaver","key":"lock-enabled","value":"true"}]}`,
			b:      `{"entries":[{"schema_id":"org.gnome.desktop.screensaver","key":"lock-enabled","value":"false"},{"schema_id":"org.gnome.desktop.session","key":"idle-delay","value":"uint32 300"}]}`,
			want:   []string{"entries[org.gnome.desktop.screensaver/lock-enabled].value"},
			wantOK: true,
		},
		{
			name:   "dconf same value",
			typ:    "Dconf",
			a:      `{"entries":[{"schema_id":"a.b","key":"k","value":"1"}]}`,
			b:      `{"entries":[{"schemaId":"a.b","key":"k","value":"1"}]}`,
			wantOK: true,
		},
		{
			name:   "package state",
			typ:    "Package",
			a:      `{"packages":[{"name":"vim","state":"PACKAGE_STATE_PRESENT"},{"name":"curl","state":"PACKAGE_STATE_PRESENT"}],"updateCache":true}`,
			b:      `{"packages":[{"name":"vim","state":"PACKAGE_STATE_ABSENT"},{"name":"curl","state":"PACKAGE_STATE_PRESENT"}]}`,
			want:   []string{"packages[vim].state"},
			wantOK: true,
		},
		{
			name:   "flatpak flags that any policy can raise do not conflict",
			typ:    "Flatpak",
			a:      `{"autoUpdate":true,"apps":[{"appId":"org.mozilla.firefox","remote":"flathub"}]}`,
			b:      `{"autoUpdate":false,"apps":[{"appId":"org.mozilla.firefox","remote":"fedora"}]}`,
			want:   []string{"apps[org.mozilla.firefox].remote"},
			wantOK: true,
		},
		{
			name:   "firewalld lists are unions",
			typ:    "Firewalld",
			a:      `{"zone":"public","services":["ssh"],"target":"DROP"}`,
			b:      `{"zone":"public","services":["http"],"target":"DROP"}`,
			wantOK: true,
		},
		{
			name:   "firewalld target of one zone",
			typ:    "Firewalld",
			a:      `{"zone":"public","target":"DROP"}`,
			b:      `{"zone":"public","target":"ACCEPT"}`,
			want:   []string{"zone public target"},
			wantOK: true,
		},
		{
			name:   "firewalld different zones",
			typ:    "Firewalld",
			a:      `{"zone":"public","target":"DROP"}`,
			b:      `{"zone":"work","target":"ACCEPT"}`,
			wantOK: true,
		},
		{
			name:   "ssh server list settings are values",
			typ:    "SshServer",
			a:      `{"ciphers":["aes256-gcm@openssh.com"],"permitRootLogin":"no"}`,
			b:      `{"ciphers":["aes128-gcm@openssh.com"],"permitRootLogin":"no"}`,
			want:   []string{"ciphers"},
			wantOK: true,
		},
		{
			name:   "systemd unit state is not a conflict, a directive is",
			typ:    "Systemd",
			a:      `{"units":[{"name":"sshd.service","enablement":"SYSTEMD_ENABLEMENT_ENABLED","dropIn":{"service":{"restart":"always"}}}]}`,
			b:      `{"units":[{"name":"sshd.service","enablement":"SYSTEMD_ENABLEMENT_MASKED","dropIn":{"service":{"restart":"no"}}}]}`,
			want:   []string{"units[sshd.service].drop_in.service.restart"},
			wantOK: true,
		},
		{
			name:   "polkit overlapping action",
			typ:    "Polkit",
			a:      `{"rules":[{"action_ids":["org.freedesktop.udisks2.filesystem-mount","org.x.other"],"result":"POLKIT_RESULT_YES"}]}`,
			b:      `{"rules":[{"action_ids":["org.freedesktop.udisks2.filesystem-mount"],"result":"POLKIT_RESULT_NO"}]}`,
			want:   []string{"action org.freedesktop.udisks2.filesystem-mount"},
			wantOK: true,
		},
		{
			name:   "polkit no common action",
			typ:    "Polkit",
			a:      `{"rules":[{"action_ids":["a.b"],"result":"POLKIT_RESULT_YES"}]}`,
			b:      `{"rules":[{"action_ids":["c.d"],"result":"POLKIT_RESULT_NO"}]}`,
			wantOK: true,
		},
		{
			name: "unknown type",
			typ:  "Nonesuch",
			a:    `{}`,
			b:    `{}`,
		},
		{
			name: "unreadable content",
			typ:  "Dconf",
			a:    `{`,
			b:    `{}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ka, okA := Keys(tt.typ, tt.a)
			kb, okB := Keys(tt.typ, tt.b)
			if ok := okA && okB; ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if got := Differing(ka, kb); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Differing() = %v, want %v", got, tt.want)
			}
		})
	}
}

func dconf(id, value string) *models.Policy {
	return &models.Policy{ID: id, Name: id, Type: "Dconf", State: models.PolicyStateReleased,
		Content: `{"entries":[{"schema_id":"a.b","key":"k","value":"` + value + `"}]}`}
}

func binding(id, policyID, groupID, state, policyState string, priority int) *models.PolicyBindingWithDetails {
	return &models.PolicyBindingWithDetails{
		PolicyBinding: models.PolicyBinding{ID: id, PolicyID: policyID, GroupID: groupID, State: state, Priority: priority},
		PolicyName:    policyID, PolicyState: policyState, GroupName: groupID,
	}
}

func TestDetect(t *testing.T) {
	const en, dis = models.BindingStateEnabled, models.BindingStateDisabled
	const rel = models.PolicyStateReleased
	policies := map[string]*models.Policy{
		"other":   dconf("other", "2"),
		"same":    dconf("same", "1"),
		"draft":   dconf("draft", "2"),
		"firefox": {ID: "firefox", Type: "Firefox", Content: `{}`},
		"portals": {ID: "portals", Type: "Nonesuch", Content: `{}`},
	}
	target := dconf("target", "1")
	// Group g1 has 3 nodes, shares 2 with g2 and none with g3.
	shared := map[string]int{"g1": 3, "g2": 2}

	tests := []struct {
		name     string
		query    Query
		bindings []*models.PolicyBindingWithDetails
		want     []models.BindingConflict
	}{
		{
			name:     "same group",
			query:    Query{Policy: target, GroupID: "g1", Priority: 10},
			bindings: []*models.PolicyBindingWithDetails{binding("b1", "other", "g1", en, rel, 10)},
			want: []models.BindingConflict{{PolicyID: "other", PolicyName: "other", GroupID: "g1", GroupName: "g1",
				Priority: 10, Keys: []string{"entries[a.b/k].value"}, AffectedNodes: 3}},
		},
		{
			name:     "overlapping groups",
			query:    Query{Policy: target, GroupID: "g1", Priority: 10},
			bindings: []*models.PolicyBindingWithDetails{binding("b1", "other", "g2", en, rel, 10)},
			want: []models.BindingConflict{{PolicyID: "other", PolicyName: "other", GroupID: "g2", GroupName: "g2",
				Priority: 10, Keys: []string{"entries[a.b/k].value"}, AffectedNodes: 2}},
		},
		{
			name:     "disjoint groups",
			query:    Query{Policy: target, GroupID: "g1", Priority: 10},
			bindings: []*models.PolicyBindingWithDetails{binding("b1", "other", "g3", en, rel, 10)},
		},
		{
			name:     "draft policy excluded",
			query:    Query{Policy: target, GroupID: "g1", Priority: 10},
			bindings: []*models.PolicyBindingWithDetails{binding("b1", "draft", "g1", en, "draft", 10)},
		},
		{
			name:     "disabled binding excluded",
			query:    Query{Policy: target, GroupID: "g1", Priority: 10},
			bindings: []*models.PolicyBindingWithDetails{binding("b1", "other", "g1", dis, rel, 10)},
		},
		{
			name:     "same values",
			query:    Query{Policy: target, GroupID: "g1", Priority: 10},
			bindings: []*models.PolicyBindingWithDetails{binding("b1", "same", "g1", en, rel, 10)},
		},
		{
			name:     "different priority",
			query:    Query{Policy: target, GroupID: "g1", Priority: 10},
			bindings: []*models.PolicyBindingWithDetails{binding("b1", "other", "g1", en, rel, 20)},
		},
		{
			name:     "different type",
			query:    Query{Policy: target, GroupID: "g1", Priority: 10},
			bindings: []*models.PolicyBindingWithDetails{binding("b1", "firefox", "g1", en, rel, 10)},
		},
		{
			name:     "the binding being edited and the policy's own bindings",
			query:    Query{Policy: target, GroupID: "g1", Priority: 10, ExcludeBindingID: "b1"},
			bindings: []*models.PolicyBindingWithDetails{binding("b1", "other", "g1", en, rel, 10), binding("b2", "target", "g2", en, rel, 10)},
		},
		{
			name:     "type without key extraction reports no keys",
			query:    Query{Policy: &models.Policy{ID: "t", Type: "Nonesuch", Content: `{}`}, GroupID: "g1", Priority: 10},
			bindings: []*models.PolicyBindingWithDetails{binding("b1", "portals", "g1", en, rel, 10)},
			want: []models.BindingConflict{{PolicyID: "portals", PolicyName: "portals", GroupID: "g1", GroupName: "g1",
				Priority: 10, Keys: []string{}, AffectedNodes: 3}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Detect(tt.query, tt.bindings, shared, func(id string) (*models.Policy, error) {
				return policies[id], nil
			})
			if err != nil {
				t.Fatalf("Detect() error: %v", err)
			}
			if len(got) == 0 && len(tt.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Detect() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestUpdatesKeys(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want []string
	}{
		{"modes are ranked", `{"mode":"UPDATES_MODE_ALL"}`, `{"mode":"UPDATES_MODE_SECURITY"}`, nil},
		{"different schedules", `{"schedule":{"onCalendar":"daily"}}`, `{"schedule":{"onCalendar":"weekly"}}`, []string{"schedule"}},
		{"the same time with another delay", `{"schedule":{"onCalendar":"daily","randomizedDelay":"1h"}}`, `{"schedule":{"onCalendar":"daily"}}`, []string{"schedule"}},
		{"reboot rules of different kinds", `{"reboot":{"policy":"UPDATES_REBOOT_NEVER"}}`, `{"reboot":{"policy":"UPDATES_REBOOT_ALWAYS"}}`, nil},
		{"reboot rules of one kind", `{"reboot":{"policy":"UPDATES_REBOOT_ALWAYS","window":"03:00-05:00"}}`, `{"reboot":{"policy":"UPDATES_REBOOT_ALWAYS"}}`, []string{"reboot (always)"}},
		{"firmware refresh", `{"firmware":{"refreshMetadata":true}}`, `{"firmware":{"refreshMetadata":false}}`, []string{"firmware.refresh_metadata"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, okA := Keys("Updates", tt.a)
			b, okB := Keys("Updates", tt.b)
			if !okA || !okB {
				t.Fatal("no keys")
			}
			got := Differing(a, b)
			if len(got) != len(tt.want) || (len(got) > 0 && got[0] != tt.want[0]) {
				t.Errorf("differing = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDetectPlanned(t *testing.T) {
	on := &models.Policy{Name: "Telemetry on", Type: "Firefox", Content: `{"DisableTelemetry":false}`}
	off := &models.Policy{Name: "Telemetry off", Type: "Firefox", Content: `{"DisableTelemetry":true}`}
	same := &models.Policy{Name: "Telemetry off too", Type: "Firefox", Content: `{"DisableTelemetry":true}`}
	chrome := &models.Policy{Name: "Chrome", Type: "Chrome", Content: `{}`}
	live := &models.Policy{ID: "live", Name: "Live", Type: "Firefox", State: models.PolicyStateReleased, Content: `{"DisableTelemetry":false}`}
	moved := &models.Policy{ID: "moved", Name: "Moved", Type: "Firefox", State: models.PolicyStateReleased, Content: `{"DisableTelemetry":false}`}

	binding := func(id string, p *models.Policy, group string, priority int) *models.PolicyBindingWithDetails {
		return &models.PolicyBindingWithDetails{
			PolicyBinding: models.PolicyBinding{ID: id, PolicyID: p.ID, GroupID: group, Priority: priority, State: models.BindingStateEnabled},
			PolicyName:    p.Name, PolicyState: p.State, GroupName: group,
		}
	}
	// g1 and g2 share three nodes, g3 stands alone.
	shared := func(group string) (map[string]int, error) {
		switch group {
		case "g1":
			return map[string]int{"g1": 5, "g2": 3}, nil
		case "g2":
			return map[string]int{"g2": 4, "g1": 3}, nil
		}
		return map[string]int{group: 1}, nil
	}
	lookup := func(id string) (*models.Policy, error) {
		for _, p := range []*models.Policy{live, moved} {
			if p.ID == id {
				return p, nil
			}
		}
		return nil, fmt.Errorf("unknown policy %s", id)
	}
	plan := func(doc int, p *models.Policy, group string, priority int) export.PlannedBinding {
		return export.PlannedBinding{Doc: doc, Name: p.Name + "-" + group, Policy: p, GroupID: group, GroupName: group, Priority: priority}
	}

	tests := []struct {
		name     string
		planned  []export.PlannedBinding
		bindings []*models.PolicyBindingWithDetails
		// want maps the document of a binding to the policies it conflicts
		// with; a trailing "*" marks a policy from the bundle.
		want map[int][]string
	}{
		{
			name:    "nothing to compare with",
			planned: []export.PlannedBinding{plan(1, off, "g1", 10)},
		},
		{
			name:     "a released policy on the server",
			planned:  []export.PlannedBinding{plan(1, off, "g1", 10)},
			bindings: []*models.PolicyBindingWithDetails{binding("b1", live, "g2", 10)},
			want:     map[int][]string{1: {"Live"}},
		},
		{
			name:     "another priority on the server",
			planned:  []export.PlannedBinding{plan(1, off, "g1", 10)},
			bindings: []*models.PolicyBindingWithDetails{binding("b1", live, "g1", 20)},
		},
		{
			name:    "two bindings of the bundle",
			planned: []export.PlannedBinding{plan(1, off, "g1", 10), plan(2, on, "g2", 10)},
			want:    map[int][]string{1: {"Telemetry on*"}, 2: {"Telemetry off*"}},
		},
		{
			name:    "the bundle agrees with itself",
			planned: []export.PlannedBinding{plan(1, off, "g1", 10), plan(2, same, "g1", 10), plan(3, chrome, "g1", 10)},
		},
		{
			name:    "groups without a common node",
			planned: []export.PlannedBinding{plan(1, off, "g1", 10), plan(2, on, "g3", 10)},
		},
		{
			name:    "one policy bound twice",
			planned: []export.PlannedBinding{plan(1, off, "g1", 10), plan(2, off, "g2", 10)},
		},
		{
			name: "a server binding the bundle moves to another priority",
			planned: []export.PlannedBinding{
				plan(1, off, "g1", 10),
				{Doc: 2, Name: "moved-g1", Policy: moved, GroupID: "g1", GroupName: "g1", Priority: 20, ExistingBindingID: "b2"},
			},
			bindings: []*models.PolicyBindingWithDetails{binding("b2", moved, "g1", 10)},
		},
		{
			name: "a server binding the bundle moves to the same priority",
			planned: []export.PlannedBinding{
				plan(1, off, "g1", 10),
				{Doc: 2, Name: "moved-g1", Policy: moved, GroupID: "g1", GroupName: "g1", Priority: 10, ExistingBindingID: "b2"},
			},
			bindings: []*models.PolicyBindingWithDetails{binding("b2", moved, "g1", 30)},
			want:     map[int][]string{1: {"Moved*"}, 2: {"Telemetry off*"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			warnings, err := DetectPlanned(tt.planned, tt.bindings, shared, lookup)
			if err != nil {
				t.Fatal(err)
			}
			got := map[int][]string{}
			for _, w := range warnings {
				for _, c := range w.Conflicts {
					name := c.PolicyName
					if c.InBundle {
						name += "*"
					}
					if len(c.Keys) != 1 || c.Keys[0] != "DisableTelemetry" {
						t.Errorf("keys = %v", c.Keys)
					}
					got[w.Doc] = append(got[w.Doc], name)
				}
			}
			if tt.want == nil {
				tt.want = map[int][]string{}
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("conflicts = %v, want %v", got, tt.want)
			}
		})
	}
}
