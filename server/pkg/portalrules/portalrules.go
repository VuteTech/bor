// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package portalrules holds the rules of the desktop portals policy type
// that the server and the agent share: which values a policy may contain
// and how a permission decision is spelled in the portal permission store.
package portalrules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Limits of one policy.
const (
	MaxRules         = 500
	MaxAppsPerRule   = 200
	MaxOverrideRules = 200
	MaxListEntries   = 64
)

// ImplInterfacePrefix precedes the short portal name in portals.conf.
const ImplInterfacePrefix = "org.freedesktop.impl.portal."

var (
	appIDRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)+$`)
	// A bus name, optionally ending in ".*" for a whole subtree.
	busNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z_][A-Za-z0-9_-]*)+(\.\*)?$`)
	// A filesystem location as Flatpak names it, without the access suffix.
	filesystemRE = regexp.MustCompile(`^(home|host|host-os|host-etc|host-root|xdg-[a-z]+(-[a-z]+)?|~|)(/[A-Za-z0-9._+@%-]+)*$`)
)

var (
	knownPortals = map[string]struct{}{
		"Account": {}, "AppChooser": {}, "Background": {}, "Clipboard": {},
		"DynamicLauncher": {}, "Email": {}, "FileChooser": {}, "GlobalShortcuts": {},
		"Inhibit": {}, "InputCapture": {}, "Notification": {}, "Print": {},
		"RemoteDesktop": {}, "ScreenCast": {}, "Screenshot": {}, "Secret": {},
		"Usb": {}, "Wallpaper": {},
	}
	knownDevices = map[string]struct{}{"all": {}, "dri": {}, "input": {}, "kvm": {}, "shm": {}, "usb": {}}
	knownSockets = map[string]struct{}{
		"x11": {}, "wayland": {}, "fallback-x11": {}, "pulseaudio": {}, "session-bus": {},
		"system-bus": {}, "ssh-auth": {}, "pcsc": {}, "cups": {}, "gpg-agent": {}, "inherit-wayland-socket": {},
	}
	knownShared = map[string]struct{}{"network": {}, "ipc": {}}
)

// KnownPortals lists the portal short names that can be switched off,
// sorted.
func KnownPortals() []string {
	out := make([]string, 0, len(knownPortals))
	for k := range knownPortals {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ValidAppID reports whether id is usable as an application ID: a
// reverse-DNS name that is also safe as a file name.
func ValidAppID(id string) bool {
	return len(id) <= 255 && appIDRE.MatchString(id) && !strings.Contains(id, "..")
}

// ValidPortal reports whether name is a portal that can be switched off.
func ValidPortal(name string) bool {
	_, ok := knownPortals[name]
	return ok
}

// ValidFilesystem reports whether fs is a filesystem location an override
// can take away.
func ValidFilesystem(fs string) bool {
	if fs == "" || len(fs) > 255 || strings.Contains(fs, "..") {
		return false
	}
	return filesystemRE.MatchString(fs)
}

// ValidBusName reports whether name is a bus name or a ".*" subtree.
func ValidBusName(name string) bool {
	return len(name) <= 255 && busNameRE.MatchString(name)
}

// StoreEntry names where a permission lives in the permission store.
type StoreEntry struct {
	Table string
	ID    string
}

// StoreEntryFor returns the store table and resource of a permission.
func StoreEntryFor(p pb.PortalPermission) (StoreEntry, bool) {
	switch p {
	case pb.PortalPermission_PORTAL_PERMISSION_CAMERA:
		return StoreEntry{"devices", "camera"}, true
	case pb.PortalPermission_PORTAL_PERMISSION_LOCATION:
		return StoreEntry{"location", "location"}, true
	case pb.PortalPermission_PORTAL_PERMISSION_BACKGROUND:
		return StoreEntry{"background", "background"}, true
	case pb.PortalPermission_PORTAL_PERMISSION_NOTIFICATIONS:
		return StoreEntry{"notifications", "notification"}, true
	case pb.PortalPermission_PORTAL_PERMISSION_SCREENSHOT:
		return StoreEntry{"screenshot", "screenshot"}, true
	case pb.PortalPermission_PORTAL_PERMISSION_WALLPAPER:
		return StoreEntry{"wallpaper", "wallpaper"}, true
	case pb.PortalPermission_PORTAL_PERMISSION_USB:
		return StoreEntry{"usb", "usb"}, true
	}
	return StoreEntry{}, false
}

// StoreValue returns the permission strings that express decision d for
// permission p, or false when the portal has no such value.
func StoreValue(p pb.PortalPermission, d pb.PortalDecision) ([]string, bool) {
	if _, ok := StoreEntryFor(p); !ok {
		return nil, false
	}
	if p == pb.PortalPermission_PORTAL_PERMISSION_LOCATION {
		// The location portal stores an accuracy and the time of last use.
		switch d {
		case pb.PortalDecision_PORTAL_DECISION_DENY:
			return []string{"NONE", "0"}, true
		case pb.PortalDecision_PORTAL_DECISION_ALLOW:
			return []string{"EXACT", "0"}, true
		}
		return nil, false
	}
	switch d {
	case pb.PortalDecision_PORTAL_DECISION_DENY:
		return []string{"no"}, true
	case pb.PortalDecision_PORTAL_DECISION_ALLOW:
		return []string{"yes"}, true
	case pb.PortalDecision_PORTAL_DECISION_ASK:
		switch p {
		case pb.PortalPermission_PORTAL_PERMISSION_CAMERA,
			pb.PortalPermission_PORTAL_PERMISSION_BACKGROUND,
			pb.PortalPermission_PORTAL_PERMISSION_SCREENSHOT,
			pb.PortalPermission_PORTAL_PERMISSION_WALLPAPER:
			return []string{"ask"}, true
		}
	}
	return nil, false
}

// StoreValueMatches reports whether the stored strings express the same
// decision as want. For location only the accuracy counts, because the
// portal rewrites the time of last use.
func StoreValueMatches(p pb.PortalPermission, got, want []string) bool {
	if p == pb.PortalPermission_PORTAL_PERMISSION_LOCATION {
		return len(got) >= 1 && len(want) >= 1 && got[0] == want[0]
	}
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// PermissionLabel names a permission for messages.
func PermissionLabel(p pb.PortalPermission) string {
	return strings.ToLower(strings.TrimPrefix(p.String(), "PORTAL_PERMISSION_"))
}

// DecisionLabel names a decision for messages.
func DecisionLabel(d pb.PortalDecision) string {
	return strings.ToLower(strings.TrimPrefix(d.String(), "PORTAL_DECISION_"))
}

// LockdownAny reports whether any lockdown switch is on.
func LockdownAny(l *pb.PortalLockdown) bool {
	return l.GetDisableCamera() || l.GetDisableLocation() || l.GetDisablePrinting() ||
		l.GetDisableSaveToDisk() || l.GetDisableApplicationHandlers()
}

// OverrideEmpty reports whether an override rule takes nothing away.
func OverrideEmpty(o *pb.PortalOverrideRule) bool {
	return len(o.GetDenyFilesystems()) == 0 && len(o.GetDenyDevices()) == 0 && len(o.GetDenySockets()) == 0 &&
		len(o.GetDenyShared()) == 0 && len(o.GetDenyTalkNames()) == 0 && len(o.GetDenySystemTalkNames()) == 0
}

// Validate checks every value of a policy. The server calls it before a
// policy is released and the agent again before it acts on one.
func Validate(pol *pb.PortalsPolicy) error {
	if len(pol.GetRules()) == 0 && !LockdownAny(pol.GetLockdown()) && len(pol.GetDisabledPortals()) == 0 &&
		len(pol.GetOverrides()) == 0 && !pol.GetPinPortalConfig() {
		return fmt.Errorf("policy must contain at least one rule, lockdown switch, disabled portal or override")
	}
	if len(pol.GetRules()) > MaxRules {
		return fmt.Errorf("too many rules (%d, at most %d)", len(pol.GetRules()), MaxRules)
	}
	seen := map[string]pb.PortalDecision{}
	for i, r := range pol.GetRules() {
		where := fmt.Sprintf("rule %d", i+1)
		if _, ok := StoreEntryFor(r.GetPermission()); !ok {
			return fmt.Errorf("%s: unknown permission", where)
		}
		if _, ok := StoreValue(r.GetPermission(), r.GetDecision()); !ok {
			if r.GetDecision() == pb.PortalDecision_PORTAL_DECISION_UNSPECIFIED {
				return fmt.Errorf("%s: a decision is required", where)
			}
			return fmt.Errorf("%s: %s cannot be set to %q", where, PermissionLabel(r.GetPermission()), DecisionLabel(r.GetDecision()))
		}
		if len(r.GetAppIds()) > MaxAppsPerRule {
			return fmt.Errorf("%s: too many applications (%d, at most %d)", where, len(r.GetAppIds()), MaxAppsPerRule)
		}
		targets := r.GetAppIds()
		if len(targets) == 0 {
			targets = []string{"*"}
		}
		for _, app := range targets {
			if app != "*" && !ValidAppID(app) {
				return fmt.Errorf("%s: invalid application ID %q", where, app)
			}
			key := app + "|" + r.GetPermission().String()
			if prev, dup := seen[key]; dup && prev != r.GetDecision() {
				name := app
				if app == "*" {
					name = "all applications"
				}
				return fmt.Errorf("%s: %s for %s is decided twice with different results", where, PermissionLabel(r.GetPermission()), name)
			}
			seen[key] = r.GetDecision()
		}
	}
	if len(pol.GetDisabledPortals()) > MaxListEntries {
		return fmt.Errorf("too many disabled portals")
	}
	for _, p := range pol.GetDisabledPortals() {
		if !ValidPortal(p) {
			return fmt.Errorf("unknown portal %q; known portals: %s", p, strings.Join(KnownPortals(), ", "))
		}
	}
	if len(pol.GetOverrides()) > MaxOverrideRules {
		return fmt.Errorf("too many override rules (%d, at most %d)", len(pol.GetOverrides()), MaxOverrideRules)
	}
	for i, o := range pol.GetOverrides() {
		if err := validateOverride(o); err != nil {
			return fmt.Errorf("override %d: %w", i+1, err)
		}
	}
	if pol.GetEnforceUserOverrides() && len(pol.GetOverrides()) == 0 {
		return fmt.Errorf("enforcing user overrides needs at least one override rule")
	}
	return nil
}

func validateOverride(o *pb.PortalOverrideRule) error {
	if OverrideEmpty(o) {
		return fmt.Errorf("takes nothing away")
	}
	if len(o.GetAppIds()) > MaxAppsPerRule {
		return fmt.Errorf("too many applications")
	}
	for _, app := range o.GetAppIds() {
		if !ValidAppID(app) {
			return fmt.Errorf("invalid application ID %q", app)
		}
	}
	checks := []struct {
		what  string
		vals  []string
		valid func(string) bool
	}{
		{"filesystem", o.GetDenyFilesystems(), ValidFilesystem},
		{"device", o.GetDenyDevices(), inSet(knownDevices)},
		{"socket", o.GetDenySockets(), inSet(knownSockets)},
		{"shared subsystem", o.GetDenyShared(), inSet(knownShared)},
		{"session bus name", o.GetDenyTalkNames(), ValidBusName},
		{"system bus name", o.GetDenySystemTalkNames(), ValidBusName},
	}
	for _, c := range checks {
		if len(c.vals) > MaxListEntries {
			return fmt.Errorf("too many %s entries", c.what)
		}
		for _, v := range c.vals {
			if !c.valid(v) {
				return fmt.Errorf("invalid %s %q", c.what, v)
			}
		}
	}
	return nil
}

func inSet(set map[string]struct{}) func(string) bool {
	return func(v string) bool {
		_, ok := set[v]
		return ok
	}
}
