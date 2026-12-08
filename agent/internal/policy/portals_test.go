// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VuteTech/Bor/agent/internal/portals"
	"github.com/VuteTech/Bor/agent/internal/systemd"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const (
	pCamera   = pb.PortalPermission_PORTAL_PERMISSION_CAMERA
	pLocation = pb.PortalPermission_PORTAL_PERMISSION_LOCATION
	dDeny     = pb.PortalDecision_PORTAL_DECISION_DENY
	dAllow    = pb.PortalDecision_PORTAL_DECISION_ALLOW
)

func portalsRule(p pb.PortalPermission, d pb.PortalDecision, apps ...string) *pb.PortalAppRule {
	return &pb.PortalAppRule{AppIds: apps, Permission: p, Decision: d}
}

func TestMergePortals(t *testing.T) {
	base := PortalsEntry{ID: "base", Name: "Base", Priority: 10, Policy: &pb.PortalsPolicy{
		Rules:           []*pb.PortalAppRule{portalsRule(pCamera, dDeny), portalsRule(pLocation, dDeny, "org.a.Maps")},
		Lockdown:        &pb.PortalLockdown{DisablePrinting: true},
		DisabledPortals: []string{"Screenshot"},
		Overrides:       []*pb.PortalOverrideRule{{DenyFilesystems: []string{"home"}}},
	}}
	exception := PortalsEntry{ID: "exc", Name: "Exception", Priority: 20, Policy: &pb.PortalsPolicy{
		Rules:           []*pb.PortalAppRule{portalsRule(pCamera, dAllow, "org.a.Meet"), portalsRule(pLocation, dAllow, "org.a.Maps")},
		Lockdown:        &pb.PortalLockdown{DisableCamera: true},
		DisabledPortals: []string{"ScreenCast", "Screenshot"},
		Overrides:       []*pb.PortalOverrideRule{{DenyFilesystems: []string{"home", "host"}}, {AppIds: []string{"org.a.Meet"}, DenyDevices: []string{"all"}}},
	}}
	plan := MergePortals([]PortalsEntry{base, exception})

	if r, _, ok := plan.RuleFor("org.a.Meet", pCamera); !ok || r.Decision != dAllow || r.PolicyID != "exc" {
		t.Errorf("named rule of the higher priority must win: %+v", r)
	}
	if r, key, ok := plan.RuleFor("org.a.Other", pCamera); !ok || r.Decision != dDeny || key.App != PortalsAllApps {
		t.Errorf("other applications fall under the rule for all: %+v", r)
	}
	if r, _, _ := plan.RuleFor("org.a.Maps", pLocation); r.Decision != dAllow {
		t.Errorf("higher priority wins the same key: %+v", r)
	}
	if _, _, ok := plan.RuleFor(PortalsHostApps, pCamera); ok {
		t.Error("applications without an ID are not covered unless a rule says so")
	}
	if !plan.Lockdown.GetDisablePrinting() || !plan.Lockdown.GetDisableCamera() || plan.Lockdown.GetDisableLocation() {
		t.Errorf("lockdown is a union: %+v", plan.Lockdown)
	}
	if got := strings.Join(plan.DisabledPortals, ","); got != "ScreenCast,Screenshot" {
		t.Errorf("disabled portals = %s", got)
	}
	if n := len(plan.Overrides[PortalsGlobalOverride].Tokens); n != 2 {
		t.Errorf("global override tokens = %d, want home and host once each", n)
	}
	if n := len(plan.Overrides["org.a.Meet"].Tokens); n != 1 {
		t.Errorf("application override tokens = %d", n)
	}
}

func TestMergePortalsPriorityOverSpecificity(t *testing.T) {
	low := PortalsEntry{ID: "low", Name: "Low", Priority: 5, Policy: &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{portalsRule(pCamera, dAllow, "org.a.Meet")}}}
	high := PortalsEntry{ID: "high", Name: "High", Priority: 50, Policy: &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{portalsRule(pCamera, dDeny)}}}
	plan := MergePortals([]PortalsEntry{low, high})
	if r, _, _ := plan.RuleFor("org.a.Meet", pCamera); r.Decision != dDeny {
		t.Errorf("a rule for all applications of a higher priority beats a named rule: %+v", r)
	}
	same := PortalsEntry{ID: "same", Name: "Same", Priority: 50, Policy: low.Policy}
	plan = MergePortals([]PortalsEntry{same, high})
	if r, _, _ := plan.RuleFor("org.a.Meet", pCamera); r.Decision != dAllow {
		t.Errorf("at equal priority the named rule wins: %+v", r)
	}
}

func TestMergePortalsConflictAndInvalid(t *testing.T) {
	a := PortalsEntry{ID: "a", Name: "A", Priority: 10, Policy: &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{portalsRule(pCamera, dDeny)}}}
	b := PortalsEntry{ID: "b", Name: "B", Priority: 10, Policy: &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{portalsRule(pCamera, dAllow)}}}
	bad := PortalsEntry{ID: "bad", Name: "Bad", Priority: 99, Policy: &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{portalsRule(pCamera, dDeny, "../x")}}}
	plan := MergePortals([]PortalsEntry{a, b, bad})
	if r := plan.Rules[PortalsRuleKey{App: PortalsAllApps, Perm: pCamera}]; !r.Conflict {
		t.Errorf("equal priority with different decisions is a conflict: %+v", r)
	}
	if _, ok := plan.Invalid["bad"]; !ok {
		t.Error("a policy that fails validation is refused")
	}
}

type portalsFixture struct {
	opts    *PortalsOptions
	root    string
	session *portals.FakeSession
	user    systemd.UserSession
	home    string
	dconf   int
	cli     [][]string
}

func newPortalsFixture(t *testing.T) *portalsFixture {
	t.Helper()
	root := t.TempDir()
	f := &portalsFixture{root: root, session: portals.NewFakeSession(), user: systemd.UserSession{UID: 1000, User: "alice"}}
	f.home = filepath.Join(root, "home", "alice")
	vendor := filepath.Join(root, "usr", "share", "xdg-desktop-portal")
	mustWrite(t, filepath.Join(vendor, "portals", "gtk.portal"), "[portal]\nDBusName=org.freedesktop.impl.portal.desktop.gtk\nInterfaces=org.freedesktop.impl.portal.FileChooser;org.freedesktop.impl.portal.Lockdown;\n")
	mustWrite(t, filepath.Join(vendor, "portals", "kde.portal"), "[portal]\nDBusName=org.freedesktop.impl.portal.desktop.kde\nInterfaces=org.freedesktop.impl.portal.Screenshot;\n")
	mustWrite(t, filepath.Join(vendor, "kde-portals.conf"), "[preferred]\ndefault=kde\n")
	for _, app := range []string{"org.a.Meet", "org.a.Maps"} {
		if err := os.MkdirAll(filepath.Join(root, "var", "lib", "flatpak", "app", app), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(f.home, ".local", "share", "flatpak", "app", "org.b.UserApp"), 0o750); err != nil {
		t.Fatal(err)
	}
	f.opts = &PortalsOptions{
		StateFile:    filepath.Join(root, "state", "portals-state.json"),
		OverridesDir: filepath.Join(root, "var", "lib", "flatpak", "overrides"),
		SystemAppDir: filepath.Join(root, "var", "lib", "flatpak", "app"),
		ConfDir:      filepath.Join(root, "etc", "xdg-desktop-portal"),
		VendorDirs:   []string{vendor},
		PinnedDir:    filepath.Join(root, "etc", "bor", "portals"),
		PinDropIn:    filepath.Join(root, "etc", "systemd", "user", "xdg-desktop-portal.service.d", "90-bor-portals.conf"),
		DConfDir:     filepath.Join(root, "etc", "dconf", "db", "local.d"),
		DConfUpdate:  func() error { f.dconf++; return nil },
		Sessions:     &portals.FakeSessions{Users: []systemd.UserSession{f.user}, ByUID: map[uint32]*portals.FakeSession{1000: f.session}},
		HomeDir:      func(systemd.UserSession) string { return f.home },
		FlatpakOverride: func(_ systemd.UserSession, _ string, args []string) error {
			f.cli = append(f.cli, args)
			return nil
		},
	}
	return f
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // test path
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func (f *portalsFixture) sync(t *testing.T, entries ...PortalsEntry) *PortalsResult {
	t.Helper()
	res, err := SyncPortals(context.Background(), entries, f.opts)
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	return res
}

func portalsItemStatus(items []*pb.ComplianceItemResult, schema, keyPart string) (pb.ComplianceStatus, string, bool) {
	for _, it := range items {
		if it.GetSchemaId() == schema && strings.Contains(it.GetKey(), keyPart) {
			return it.GetStatus(), it.GetMessage(), true
		}
	}
	return 0, "", false
}

func TestSyncPortalsStore(t *testing.T) {
	f := newPortalsFixture(t)
	_ = f.session.SetPermission(context.Background(), "devices", "camera", "org.a.Meet", []string{"yes"})
	entry := PortalsEntry{ID: "p1", Name: "Cameras", Priority: 10, Policy: &pb.PortalsPolicy{
		Rules: []*pb.PortalAppRule{
			{Permission: pCamera, Decision: dDeny, IncludeHostApps: true},
			portalsRule(pLocation, dAllow, "org.c.NotInstalled"),
		},
	}}
	res := f.sync(t, entry)
	for _, app := range []string{"org.a.Meet", "org.a.Maps", "org.b.UserApp", ""} {
		if got, _ := f.session.Get("devices", "camera", app); strings.Join(got, ",") != "no" {
			t.Errorf("camera of %q = %v, want no", app, got)
		}
	}
	if got, _ := f.session.Get("location", "location", "org.c.NotInstalled"); strings.Join(got, ",") != "EXACT,0" {
		t.Errorf("a named application gets its entry before it is installed: %v", got)
	}
	if _, has := f.session.Get("location", "location", "org.a.Maps"); has {
		t.Error("an application no rule reaches must not get an entry")
	}
	if st, msg, ok := portalsItemStatus(res.Items["p1"], PortalsSchemaRule, "camera: all applications"); !ok || st != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
		t.Errorf("camera item: %v %q %v", st, msg, ok)
	}
	if len(res.Events) != 0 {
		t.Errorf("the first apply is not a reverted change: %+v", res.Events)
	}

	// The user grants the camera again: the next sync reverts and reports it.
	_ = f.session.SetPermission(context.Background(), "devices", "camera", "org.a.Meet", []string{"yes"})
	res = f.sync(t, entry)
	if got, _ := f.session.Get("devices", "camera", "org.a.Meet"); strings.Join(got, ",") != "no" {
		t.Errorf("the change was not reverted: %v", got)
	}
	if len(res.Events) != 1 || !strings.Contains(res.Events[0].Description, "org.a.Meet") || res.Events[0].User.User != "alice" {
		t.Errorf("events = %+v", res.Events)
	}

	// Unbinding puts every entry back the way it was.
	f.sync(t)
	if got, _ := f.session.Get("devices", "camera", "org.a.Meet"); strings.Join(got, ",") != "yes" {
		t.Errorf("the prior value was not put back: %v", got)
	}
	if _, has := f.session.Get("devices", "camera", "org.a.Maps"); has {
		t.Error("an entry that did not exist before must be deleted")
	}
	if _, err := os.Stat(f.opts.StateFile); !os.IsNotExist(err) {
		t.Error("nothing left to record: the state file must be gone")
	}
}

func TestSyncPortalsStoreUnreachable(t *testing.T) {
	f := newPortalsFixture(t)
	f.opts.Sessions = &portals.FakeSessions{Users: []systemd.UserSession{f.user}}
	res := f.sync(t, PortalsEntry{ID: "p1", Name: "P", Policy: &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{portalsRule(pCamera, dDeny)}}})
	if st, _, _ := portalsItemStatus(res.Items["p1"], PortalsSchemaRule, "camera"); st != pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR {
		t.Errorf("an unreachable session is an error, got %v", st)
	}
	f.opts.Sessions = &portals.FakeSessions{}
	res = f.sync(t, PortalsEntry{ID: "p1", Name: "P", Policy: &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{portalsRule(pCamera, dDeny)}}})
	if st, msg, _ := portalsItemStatus(res.Items["p1"], PortalsSchemaRule, "camera"); st != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT || !strings.Contains(msg, "login") {
		t.Errorf("with nobody logged in the rule waits for a login: %v %q", st, msg)
	}
}

func TestSyncPortalsConflictItems(t *testing.T) {
	f := newPortalsFixture(t)
	a := PortalsEntry{ID: "a", Name: "A", Priority: 10, Policy: &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{portalsRule(pCamera, dDeny)}}}
	b := PortalsEntry{ID: "b", Name: "B", Priority: 10, Policy: &pb.PortalsPolicy{Rules: []*pb.PortalAppRule{portalsRule(pCamera, dAllow)}}}
	res := f.sync(t, a, b)
	for _, id := range []string{"a", "b"} {
		if st, _, _ := portalsItemStatus(res.Items[id], PortalsSchemaRule, "camera"); st != pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR {
			t.Errorf("policy %s: a conflict is an error on both, got %v", id, st)
		}
	}
	if _, has := f.session.Get("devices", "camera", "org.a.Meet"); has {
		t.Error("nothing is applied for a key in conflict")
	}
}

func TestSyncPortalsOverridesAndUsers(t *testing.T) {
	f := newPortalsFixture(t)
	global := filepath.Join(f.opts.OverridesDir, "global")
	mustWrite(t, global, "[Context]\nfilesystems=/etc/bor/xdg:ro;\n")
	mustWrite(t, filepath.Join(f.home, ".local", "share", "flatpak", "overrides", "org.a.Meet"), "[Context]\nfilesystems=home;\n")
	pol := &pb.PortalsPolicy{Overrides: []*pb.PortalOverrideRule{
		{DenyFilesystems: []string{"home"}},
		{AppIds: []string{"org.a.Meet"}, DenyDevices: []string{"all"}, DenyTalkNames: []string{"org.freedesktop.secrets"}},
	}}
	entry := PortalsEntry{ID: "o", Name: "Overrides", Policy: pol}
	res := f.sync(t, entry)
	if got := mustRead(t, global); got != "[Context]\nfilesystems=/etc/bor/xdg:ro;!home;\n" {
		t.Errorf("global override = %q", got)
	}
	if got := mustRead(t, filepath.Join(f.opts.OverridesDir, "org.a.Meet")); !strings.Contains(got, "devices=!all;") || !strings.Contains(got, "org.freedesktop.secrets=none") {
		t.Errorf("application override = %q", got)
	}
	if st, _, ok := portalsItemStatus(res.Items["o"], PortalsSchemaOverride, "all applications: filesystems home"); !ok || st != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
		t.Errorf("override item missing or not compliant: %v %v", st, ok)
	}
	if st, _, ok := portalsItemStatus(res.Items["o"], PortalsSchemaUserOverride, "alice"); !ok || st != pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT {
		t.Errorf("a personal override that gives the access back is a finding: %v %v", st, ok)
	}
	if len(f.cli) != 0 {
		t.Error("nothing is written into a home directory unless the policy says so")
	}

	// A denial removed by hand is written again and reported with the path.
	mustWrite(t, global, "[Context]\nfilesystems=/etc/bor/xdg:ro;home;\n")
	res = f.sync(t, entry)
	if got := mustRead(t, global); got != "[Context]\nfilesystems=/etc/bor/xdg:ro;!home;\n" {
		t.Errorf("global override after tampering = %q", got)
	}
	if len(res.Events) != 1 || res.Events[0].Path != global {
		t.Errorf("a changed file is reported: %+v", res.Events)
	}

	pol.EnforceUserOverrides = true
	res = f.sync(t, entry)
	if len(f.cli) != 1 || strings.Join(f.cli[0], " ") != "override --user --nofilesystem=home org.a.Meet" {
		t.Errorf("flatpak calls = %v", f.cli)
	}
	if len(res.Events) != 1 {
		t.Errorf("countering a personal override is reported: %+v", res.Events)
	}

	f.sync(t)
	if got := mustRead(t, global); got != "[Context]\nfilesystems=/etc/bor/xdg:ro;\n" {
		t.Errorf("global override after unbinding = %q", got)
	}
	if _, err := os.Stat(filepath.Join(f.opts.OverridesDir, "org.a.Meet")); !os.IsNotExist(err) {
		t.Error("the application override Bor created must be removed")
	}
}

func TestSyncPortalsConfigPinAndLockdown(t *testing.T) {
	f := newPortalsFixture(t)
	entry := PortalsEntry{ID: "c", Name: "Config", Policy: &pb.PortalsPolicy{
		DisabledPortals: []string{"Screenshot"},
		Lockdown:        &pb.PortalLockdown{DisableCamera: true, DisableLocation: true, DisablePrinting: true},
		PinPortalConfig: true,
	}}
	res := f.sync(t, entry)

	conf := mustRead(t, filepath.Join(f.opts.ConfDir, "portals.conf"))
	if !strings.Contains(conf, "org.freedesktop.impl.portal.Screenshot=none") || !strings.Contains(conf, "org.freedesktop.impl.portal.Lockdown=gtk") {
		t.Errorf("portals.conf = %q", conf)
	}
	pinned := mustRead(t, filepath.Join(f.opts.PinnedDir, "kde-portals.conf"))
	if !strings.Contains(pinned, "default=kde") || !strings.Contains(pinned, "Screenshot=none") {
		t.Errorf("pinned desktop configuration = %q", pinned)
	}
	if _, err := os.Stat(filepath.Join(f.opts.PinnedDir, "gtk.portal")); err != nil {
		t.Errorf("backend definitions must be copied into the pinned directory: %v", err)
	}
	if got := mustRead(t, f.opts.PinDropIn); !strings.Contains(got, "Environment=XDG_DESKTOP_PORTAL_DIR="+f.opts.PinnedDir) {
		t.Errorf("drop-in = %q", got)
	}
	keyfile := mustRead(t, filepath.Join(f.opts.DConfDir, "90-bor-portals"))
	for _, want := range []string{"[org/gnome/desktop/privacy]\ndisable-camera=true", "[org/gnome/system/location]\nenabled=false", "[org/gnome/desktop/lockdown]\ndisable-printing=true"} {
		if !strings.Contains(keyfile, want) {
			t.Errorf("lockdown key file %q lacks %q", keyfile, want)
		}
	}
	locks := mustRead(t, filepath.Join(f.opts.DConfDir, "locks", "bor-portals"))
	if locks != "/org/gnome/desktop/privacy/disable-camera\n/org/gnome/system/location/enabled\n/org/gnome/desktop/lockdown/disable-printing\n" {
		t.Errorf("locks = %q", locks)
	}
	if f.dconf != 1 || f.session.Restarts != 1 {
		t.Errorf("dconf updates = %d, portal restarts = %d, want one each", f.dconf, f.session.Restarts)
	}
	for schema, key := range map[string]string{PortalsSchemaPortal: "Screenshot", PortalsSchemaPin: "configuration", PortalsSchemaLockdown: "camera"} {
		if st, msg, ok := portalsItemStatus(res.Items["c"], schema, key); !ok || st != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
			t.Errorf("%s/%s: %v %q %v", schema, key, st, msg, ok)
		}
	}
	if paths := PortalsManagedPaths(f.opts); len(paths) < 7 {
		t.Errorf("managed paths = %v", paths)
	}

	// A second sync changes nothing and restarts nothing.
	f.sync(t, entry)
	if f.dconf != 1 || f.session.Restarts != 1 {
		t.Errorf("an unchanged sync must be quiet: dconf=%d restarts=%d", f.dconf, f.session.Restarts)
	}

	// A portal that still runs with the old configuration, because a
	// restart was missed or the user's service manager has not loaded the
	// drop-in, is restarted by the next sync although no file changes.
	f.session.Portal.Since = time.Unix(1, 0)
	f.sync(t, entry)
	if f.session.Restarts != 2 {
		t.Errorf("a portal started before the change must be restarted: restarts=%d", f.session.Restarts)
	}
	f.session.Portal.NeedReload = true
	f.sync(t, entry)
	f.sync(t, entry)
	if f.session.Restarts != 3 {
		t.Errorf("a stale service manager must be reloaded once: restarts=%d", f.session.Restarts)
	}

	// Unbinding removes every file.
	f.sync(t)
	for _, p := range []string{
		filepath.Join(f.opts.ConfDir, "portals.conf"), f.opts.PinDropIn, filepath.Join(f.opts.PinnedDir, "gtk.portal"),
		filepath.Join(f.opts.DConfDir, "90-bor-portals"), filepath.Join(f.opts.DConfDir, "locks", "bor-portals"), f.opts.StateFile,
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s must be gone after unbinding", p)
		}
	}
	if f.dconf != 2 || f.session.Restarts != 4 {
		t.Errorf("cleanup must update dconf and restart the portal: dconf=%d restarts=%d", f.dconf, f.session.Restarts)
	}
}

func TestSyncPortalsInapplicable(t *testing.T) {
	f := newPortalsFixture(t)
	f.opts.VendorDirs = []string{filepath.Join(f.root, "nowhere")}
	f.opts.OverridesDir = filepath.Join(f.root, "noflatpak", "overrides")
	f.opts.DConfUpdate = nil
	res := f.sync(t, PortalsEntry{ID: "i", Name: "I", Policy: &pb.PortalsPolicy{
		DisabledPortals: []string{"Screenshot"}, PinPortalConfig: true,
		Lockdown:  &pb.PortalLockdown{DisableCamera: true},
		Overrides: []*pb.PortalOverrideRule{{DenyDevices: []string{"all"}}},
	}})
	for _, it := range res.Items["i"] {
		if it.GetStatus() != pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE {
			t.Errorf("%s/%s = %v, want inapplicable", it.GetSchemaId(), it.GetKey(), it.GetStatus())
		}
	}
	if st, _ := RollupPortalsItems(res.Items["i"]); st != pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE {
		t.Errorf("rollup = %v", st)
	}
	if _, err := os.Stat(filepath.Join(f.root, "noflatpak")); !os.IsNotExist(err) {
		t.Error("nothing is created for software that is not installed")
	}
}

// On a desktop whose portal backend has no lockdown interface the
// switches are enforced with what the portal offers everywhere.
func TestSyncPortalsLockdownFallback(t *testing.T) {
	f := newPortalsFixture(t)
	vendor := f.opts.VendorDirs[0]
	mustWrite(t, filepath.Join(vendor, "portals", "gtk.portal"), "[portal]\nDBusName=org.freedesktop.impl.portal.desktop.gtk\nInterfaces=org.freedesktop.impl.portal.FileChooser;\n")
	f.session.Perms["devices/camera"] = map[string][]string{"org.a.Meet": {"yes"}}

	lock := PortalsEntry{ID: "l", Name: "Lock", Priority: 1, Policy: &pb.PortalsPolicy{
		Lockdown: &pb.PortalLockdown{DisableCamera: true, DisablePrinting: true, DisableSaveToDisk: true, DisableApplicationHandlers: true},
	}}
	allow := PortalsEntry{ID: "a", Name: "Allow", Priority: 50, Policy: &pb.PortalsPolicy{
		Rules: []*pb.PortalAppRule{{AppIds: []string{"org.a.Meet"}, Permission: pb.PortalPermission_PORTAL_PERMISSION_CAMERA, Decision: pb.PortalDecision_PORTAL_DECISION_ALLOW}},
	}}
	res := f.sync(t, lock, allow)

	// The camera is denied for every application and for the ones without
	// an ID, whatever a rule of a higher priority allows.
	for _, app := range []string{"org.a.Meet", "org.a.Maps", "org.b.UserApp", ""} {
		if got, _ := f.session.Get("devices", "camera", app); strings.Join(got, ",") != "no" {
			t.Errorf("camera of %q = %v, want no", app, got)
		}
	}
	conf := mustRead(t, filepath.Join(f.opts.ConfDir, "portals.conf"))
	for _, want := range []string{"org.freedesktop.impl.portal.Print=none", "org.freedesktop.impl.portal.AppChooser=none"} {
		if !strings.Contains(conf, want) {
			t.Errorf("portals.conf %q lacks %q", conf, want)
		}
	}
	if strings.Contains(conf, "Lockdown=") || strings.Contains(conf, "FileChooser=none") {
		t.Errorf("portals.conf = %q", conf)
	}
	for key, want := range map[string]string{
		"camera":               "denied in 4 application entries in 1 user sessions",
		"printing":             "switching the Print portal off",
		"application handlers": "switching the AppChooser portal off",
		"save to disk":         "sandboxed applications are not covered",
	} {
		st, msg, ok := portalsItemStatus(res.Items["l"], PortalsSchemaLockdown, key)
		if !ok || st != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT || !strings.Contains(msg, want) {
			t.Errorf("lockdown %s: %v %q %v", key, st, msg, ok)
		}
	}
	if st, msg, _ := portalsItemStatus(res.Items["a"], PortalsSchemaRule, PortalsRuleItemKey(PortalsRuleKey{App: "org.a.Meet", Perm: pb.PortalPermission_PORTAL_PERMISSION_CAMERA})); st != pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE || !strings.Contains(msg, `lockdown switch of the policy "Lock"`) {
		t.Errorf("the allow rule must report the lockdown: %v %q", st, msg)
	}

	// A user who gives the camera back is reported under the lockdown
	// policy's name.
	if err := f.session.SetPermission(context.Background(), "devices", "camera", "org.a.Maps", []string{"yes"}); err != nil {
		t.Fatal(err)
	}
	res = f.sync(t, lock, allow)
	if len(res.Events) != 1 || !strings.Contains(res.Events[0].Description, `the policy "Lock"`) {
		t.Errorf("events = %+v", res.Events)
	}

	// Unbinding puts the earlier grant back and the portals on again.
	f.sync(t)
	if got, _ := f.session.Get("devices", "camera", "org.a.Meet"); strings.Join(got, ",") != "yes" {
		t.Errorf("camera of org.a.Meet after unbinding = %v", got)
	}
	if _, has := f.session.Get("devices", "camera", "org.a.Maps"); has {
		t.Error("entries Bor added must be gone after unbinding")
	}
	if _, err := os.Stat(filepath.Join(f.opts.ConfDir, "portals.conf")); !os.IsNotExist(err) {
		t.Error("portals.conf must be gone after unbinding")
	}
}

// A consent dialog that is open when a denial arrives must not be
// answerable: the portal is restarted, which drops the waiting request.
func TestSyncPortalsDropsPendingRequests(t *testing.T) {
	f := newPortalsFixture(t)
	deny := PortalsEntry{ID: "d", Name: "Deny", Policy: &pb.PortalsPolicy{
		Rules: []*pb.PortalAppRule{{Permission: pb.PortalPermission_PORTAL_PERMISSION_CAMERA, Decision: pb.PortalDecision_PORTAL_DECISION_DENY}},
	}}
	f.session.Pending = true
	f.sync(t, deny)
	if f.session.Restarts != 1 {
		t.Fatalf("a new denial with a request open must restart the portal: restarts=%d", f.session.Restarts)
	}

	// Nothing is written by the next sync, so a request opened since is
	// left alone.
	f.session.Pending = true
	f.sync(t, deny)
	if f.session.Restarts != 1 {
		t.Errorf("an unchanged sync must not restart the portal: restarts=%d", f.session.Restarts)
	}

	// Allowing or asking does not need it, and neither does a denial
	// while nothing is open.
	g := newPortalsFixture(t)
	g.session.Pending = true
	g.sync(t, PortalsEntry{ID: "a", Name: "Ask", Policy: &pb.PortalsPolicy{
		Rules: []*pb.PortalAppRule{{Permission: pb.PortalPermission_PORTAL_PERMISSION_CAMERA, Decision: pb.PortalDecision_PORTAL_DECISION_ASK}},
	}})
	h := newPortalsFixture(t)
	h.sync(t, deny)
	if g.session.Restarts != 0 || h.session.Restarts != 0 {
		t.Errorf("restarts: ask with a request open = %d, deny with none open = %d, want none", g.session.Restarts, h.session.Restarts)
	}
}
