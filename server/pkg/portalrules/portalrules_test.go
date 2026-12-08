// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package portalrules

import (
	"strings"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

func rule(p pb.PortalPermission, d pb.PortalDecision, apps ...string) *pb.PortalAppRule {
	return &pb.PortalAppRule{AppIds: apps, Permission: p, Decision: d}
}

func TestValidate(t *testing.T) {
	cam := pb.PortalPermission_PORTAL_PERMISSION_CAMERA
	loc := pb.PortalPermission_PORTAL_PERMISSION_LOCATION
	deny := pb.PortalDecision_PORTAL_DECISION_DENY
	allow := pb.PortalDecision_PORTAL_DECISION_ALLOW
	ask := pb.PortalDecision_PORTAL_DECISION_ASK

	tests := []struct {
		name    string
		pol     *pb.PortalsPolicy
		wantErr string
	}{
		{"empty", &pb.PortalsPolicy{}, "at least one"},
		{"deny camera for all", &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{rule(cam, deny)}}, ""},
		{"named app", &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{rule(cam, allow, "org.mozilla.firefox")}}, ""},
		{"ask camera", &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{rule(cam, ask)}}, ""},
		{"ask location is unknown to the portal", &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{rule(loc, ask)}}, "cannot be set"},
		{"ask notifications", &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{rule(pb.PortalPermission_PORTAL_PERMISSION_NOTIFICATIONS, ask)}}, "cannot be set"},
		{"no decision", &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{rule(cam, pb.PortalDecision_PORTAL_DECISION_UNSPECIFIED)}}, "decision is required"},
		{"no permission", &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{rule(pb.PortalPermission_PORTAL_PERMISSION_UNSPECIFIED, deny)}}, "unknown permission"},
		{"path in app id", &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{rule(cam, deny, "../etc.passwd")}}, "invalid application ID"},
		{"app id without dot", &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{rule(cam, deny, "firefox")}}, "invalid application ID"},
		{"contradiction", &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{rule(cam, deny, "org.a.B"), rule(cam, allow, "org.a.B")}}, "decided twice"},
		{"same decision twice", &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{rule(cam, deny, "org.a.B"), rule(cam, deny, "org.a.B")}}, ""},
		{"app rule next to all rule", &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{rule(cam, deny), rule(cam, allow, "org.a.B")}}, ""},
		{"lockdown only", &pb.PortalsPolicy{Lockdown: &pb.PortalLockdown{DisablePrinting: true}}, ""},
		{"lockdown all false", &pb.PortalsPolicy{Lockdown: &pb.PortalLockdown{}}, "at least one"},
		{"pin only", &pb.PortalsPolicy{PinPortalConfig: true}, ""},
		{"disabled portal", &pb.PortalsPolicy{DisabledPortals: []string{"Screenshot", "ScreenCast"}}, ""},
		{"unknown portal", &pb.PortalsPolicy{DisabledPortals: []string{"Lockdown"}}, "unknown portal"},
		{"portal with full name", &pb.PortalsPolicy{DisabledPortals: []string{"org.freedesktop.impl.portal.Screenshot"}}, "unknown portal"},
		{"override", &pb.PortalsPolicy{Overrides: []*pb.PortalOverrideRule{{
			DenyFilesystems: []string{"home", "host", "xdg-documents", "/srv/data", "~/Private", "xdg-config/app"},
			DenyDevices:     []string{"all"}, DenySockets: []string{"x11"}, DenyShared: []string{"network"},
			DenyTalkNames: []string{"org.freedesktop.secrets", "org.kde.*"},
		}}}, ""},
		{"empty override", &pb.PortalsPolicy{Overrides: []*pb.PortalOverrideRule{{AppIds: []string{"org.a.B"}}}}, "takes nothing away"},
		{"override filesystem injection", &pb.PortalsPolicy{Overrides: []*pb.PortalOverrideRule{{DenyFilesystems: []string{"home;host"}}}}, "invalid filesystem"},
		{"override filesystem newline", &pb.PortalsPolicy{Overrides: []*pb.PortalOverrideRule{{DenyFilesystems: []string{"home\n[Context]"}}}}, "invalid filesystem"},
		{"override filesystem dotdot", &pb.PortalsPolicy{Overrides: []*pb.PortalOverrideRule{{DenyFilesystems: []string{"/srv/../etc"}}}}, "invalid filesystem"},
		{"override filesystem suffix", &pb.PortalsPolicy{Overrides: []*pb.PortalOverrideRule{{DenyFilesystems: []string{"home:ro"}}}}, "invalid filesystem"},
		{"override unknown device", &pb.PortalsPolicy{Overrides: []*pb.PortalOverrideRule{{DenyDevices: []string{"camera"}}}}, "invalid device"},
		{"override unknown socket", &pb.PortalsPolicy{Overrides: []*pb.PortalOverrideRule{{DenySockets: []string{"x12"}}}}, "invalid socket"},
		{"override bad bus name", &pb.PortalsPolicy{Overrides: []*pb.PortalOverrideRule{{DenyTalkNames: []string{"org.a=talk"}}}}, "invalid session bus name"},
		{"override bad app", &pb.PortalsPolicy{Overrides: []*pb.PortalOverrideRule{{AppIds: []string{"global/../x"}, DenyDevices: []string{"all"}}}}, "invalid application ID"},
		{"user overrides without rules", &pb.PortalsPolicy{EnforceUserOverrides: true, PinPortalConfig: true}, "needs at least one override"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(tt.pol)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tt.wantErr != "" && err == nil:
				t.Fatalf("expected an error containing %q", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Fatalf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestStoreValue(t *testing.T) {
	tests := []struct {
		p    pb.PortalPermission
		d    pb.PortalDecision
		want string
		ok   bool
	}{
		{pb.PortalPermission_PORTAL_PERMISSION_CAMERA, pb.PortalDecision_PORTAL_DECISION_DENY, "no", true},
		{pb.PortalPermission_PORTAL_PERMISSION_CAMERA, pb.PortalDecision_PORTAL_DECISION_ALLOW, "yes", true},
		{pb.PortalPermission_PORTAL_PERMISSION_SCREENSHOT, pb.PortalDecision_PORTAL_DECISION_ASK, "ask", true},
		{pb.PortalPermission_PORTAL_PERMISSION_LOCATION, pb.PortalDecision_PORTAL_DECISION_DENY, "NONE,0", true},
		{pb.PortalPermission_PORTAL_PERMISSION_LOCATION, pb.PortalDecision_PORTAL_DECISION_ALLOW, "EXACT,0", true},
		{pb.PortalPermission_PORTAL_PERMISSION_LOCATION, pb.PortalDecision_PORTAL_DECISION_ASK, "", false},
		{pb.PortalPermission_PORTAL_PERMISSION_USB, pb.PortalDecision_PORTAL_DECISION_ASK, "", false},
		{pb.PortalPermission_PORTAL_PERMISSION_UNSPECIFIED, pb.PortalDecision_PORTAL_DECISION_DENY, "", false},
	}
	for _, tt := range tests {
		got, ok := StoreValue(tt.p, tt.d)
		if ok != tt.ok || strings.Join(got, ",") != tt.want {
			t.Errorf("StoreValue(%v, %v) = %v, %v; want %q, %v", tt.p, tt.d, got, ok, tt.want, tt.ok)
		}
	}
}

func TestStoreValueMatches(t *testing.T) {
	loc := pb.PortalPermission_PORTAL_PERMISSION_LOCATION
	cam := pb.PortalPermission_PORTAL_PERMISSION_CAMERA
	if !StoreValueMatches(loc, []string{"EXACT", "1765200000"}, []string{"EXACT", "0"}) {
		t.Error("location must match on accuracy alone")
	}
	if StoreValueMatches(loc, []string{"NONE", "0"}, []string{"EXACT", "0"}) {
		t.Error("different accuracy must not match")
	}
	if StoreValueMatches(cam, nil, []string{"no"}) || StoreValueMatches(cam, []string{"yes"}, []string{"no"}) {
		t.Error("camera values must match exactly")
	}
}
