// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/VuteTech/Bor/agent/internal/portals"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/portalrules"
)

// Compliance item schema IDs of the desktop portals type.
const (
	PortalsSchemaRule         = "portals:rule"
	PortalsSchemaLockdown     = "portals:lockdown"
	PortalsSchemaPortal       = "portals:portal"
	PortalsSchemaPin          = "portals:pin"
	PortalsSchemaOverride     = "portals:override"
	PortalsSchemaUserOverride = "portals:user-override"
	PortalsSchemaPolicy       = "portals:policy"
)

// Targets of a rule that are not an application ID.
const (
	// PortalsAllApps stands for every installed sandboxed application.
	PortalsAllApps = "*"
	// PortalsHostApps is the entry shared by applications without an ID;
	// the permission store keys it with the empty string.
	PortalsHostApps = ""
	// PortalsGlobalOverride is the override target for all applications
	// and the name of Flatpak's global override file.
	PortalsGlobalOverride = "global"
)

// Key file groups and keys the type writes.
const (
	overrideContextGroup    = "Context"
	overrideSessionBusGroup = "Session Bus Policy"
	overrideSystemBusGroup  = "System Bus Policy"
	portalsPreferredGroup   = "preferred"
	portalsNone             = "none"
)

// PortalsEntry is one bound desktop portals policy.
type PortalsEntry struct {
	ID       string
	Name     string
	Priority int32
	Policy   *pb.PortalsPolicy
}

// PortalsRuleKey identifies what a rule decides: one permission for one
// target (an application ID, PortalsAllApps or PortalsHostApps).
type PortalsRuleKey struct {
	App  string
	Perm pb.PortalPermission
}

// PortalsRule is the winning decision for a key.
type PortalsRule struct {
	Decision pb.PortalDecision
	PolicyID string
	Name     string
	Priority int32
	// Conflict is set when policies of equal priority disagree; nothing is
	// applied for the key then.
	Conflict bool
	// With names the policies in conflict.
	With []string
}

// PortalsPlan is the result of merging all bound policies.
type PortalsPlan struct {
	Rules    map[PortalsRuleKey]PortalsRule
	Lockdown *pb.PortalLockdown
	// LockdownBy names, per lockdown switch, the first policy that turns
	// it on.
	LockdownBy map[string]string
	// Fallback is set by the sync on a node whose portal has no backend
	// for the lockdown interface: the switches are then enforced with
	// what the portal offers everywhere, see portalsLockdownFallbacks.
	Fallback bool
	// DisabledPortals are short portal names, sorted.
	DisabledPortals []string
	Pin             bool
	// Overrides maps a target (an application ID or PortalsGlobalOverride)
	// to what must hold in its override file.
	Overrides            map[string]portals.FileDesired
	EnforceUserOverrides bool
	Notify               bool
	// Invalid maps the ID of a policy the agent refuses to its reason.
	Invalid map[string]string
}

// Empty reports whether the plan asks for nothing.
func (p *PortalsPlan) Empty() bool {
	return len(p.Rules) == 0 && !portalrules.LockdownAny(p.Lockdown) && len(p.DisabledPortals) == 0 &&
		!p.Pin && len(p.Overrides) == 0
}

// portalsRuleTargets lists the targets of one rule.
func portalsRuleTargets(r *pb.PortalAppRule) []string {
	var targets []string
	if len(r.GetAppIds()) == 0 {
		targets = append(targets, PortalsAllApps)
	} else {
		targets = append(targets, r.GetAppIds()...)
	}
	if r.GetIncludeHostApps() {
		targets = append(targets, PortalsHostApps)
	}
	return targets
}

// portalsOverrideDesired turns one override rule into key file content.
func portalsOverrideDesired(o *pb.PortalOverrideRule) portals.FileDesired {
	var d portals.FileDesired
	add := func(key string, tokens []string) {
		for _, t := range tokens {
			d.Tokens = append(d.Tokens, portals.TokenDeny{Group: overrideContextGroup, Key: key, Token: t})
		}
	}
	add("filesystems", o.GetDenyFilesystems())
	add("devices", o.GetDenyDevices())
	add("sockets", o.GetDenySockets())
	add("shared", o.GetDenyShared())
	for _, n := range o.GetDenyTalkNames() {
		d.Keys = append(d.Keys, portals.KeySet{Group: overrideSessionBusGroup, Key: n, Value: portalsNone})
	}
	for _, n := range o.GetDenySystemTalkNames() {
		d.Keys = append(d.Keys, portals.KeySet{Group: overrideSystemBusGroup, Key: n, Value: portalsNone})
	}
	return d
}

func portalsOverrideTargets(o *pb.PortalOverrideRule) []string {
	if len(o.GetAppIds()) == 0 {
		return []string{PortalsGlobalOverride}
	}
	return o.GetAppIds()
}

// mergeFileDesired adds b to a without duplicates.
func mergeFileDesired(a, b portals.FileDesired) portals.FileDesired {
	for _, t := range b.Tokens {
		dup := false
		for _, e := range a.Tokens {
			if e == t {
				dup = true
				break
			}
		}
		if !dup {
			a.Tokens = append(a.Tokens, t)
		}
	}
	for _, k := range b.Keys {
		dup := false
		for _, e := range a.Keys {
			if e == k {
				dup = true
				break
			}
		}
		if !dup {
			a.Keys = append(a.Keys, k)
		}
	}
	return a
}

// MergePortals combines all bound policies into one plan.
//
// Rules merge by target and permission: the higher binding priority wins,
// and policies of equal priority that disagree are a conflict for which
// nothing is applied. Lockdown switches, disabled portals and override
// denials are unions. Policies that fail validation take no part.
func MergePortals(entries []PortalsEntry) *PortalsPlan {
	plan := &PortalsPlan{
		Rules:      map[PortalsRuleKey]PortalsRule{},
		Lockdown:   &pb.PortalLockdown{},
		LockdownBy: map[string]string{},
		Overrides:  map[string]portals.FileDesired{},
		Invalid:    map[string]string{},
	}
	sorted := append([]PortalsEntry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority > sorted[j].Priority
		}
		return sorted[i].ID < sorted[j].ID
	})
	disabled := map[string]struct{}{}
	for _, e := range sorted {
		if e.Policy == nil {
			plan.Invalid[e.ID] = "the policy arrived without content"
			continue
		}
		if err := portalrules.Validate(e.Policy); err != nil {
			plan.Invalid[e.ID] = err.Error()
			continue
		}
		for _, r := range e.Policy.GetRules() {
			for _, target := range portalsRuleTargets(r) {
				key := PortalsRuleKey{App: target, Perm: r.GetPermission()}
				cur, ok := plan.Rules[key]
				switch {
				case !ok:
					plan.Rules[key] = PortalsRule{Decision: r.GetDecision(), PolicyID: e.ID, Name: e.Name, Priority: e.Priority}
				case cur.Priority == e.Priority && cur.PolicyID != e.ID && cur.Decision != r.GetDecision():
					cur.Conflict = true
					cur.With = append(cur.With, e.Name)
					plan.Rules[key] = cur
				}
			}
		}
		l := e.Policy.GetLockdown()
		plan.Lockdown.DisableCamera = plan.Lockdown.DisableCamera || l.GetDisableCamera()
		plan.Lockdown.DisableLocation = plan.Lockdown.DisableLocation || l.GetDisableLocation()
		plan.Lockdown.DisablePrinting = plan.Lockdown.DisablePrinting || l.GetDisablePrinting()
		plan.Lockdown.DisableSaveToDisk = plan.Lockdown.DisableSaveToDisk || l.GetDisableSaveToDisk()
		plan.Lockdown.DisableApplicationHandlers = plan.Lockdown.DisableApplicationHandlers || l.GetDisableApplicationHandlers()
		for _, k := range portalsLockdownKeys(l) {
			if _, named := plan.LockdownBy[k.Name]; k.Wanted && !named {
				plan.LockdownBy[k.Name] = e.Name
			}
		}
		for _, p := range e.Policy.GetDisabledPortals() {
			disabled[p] = struct{}{}
		}
		plan.Pin = plan.Pin || e.Policy.GetPinPortalConfig()
		for _, o := range e.Policy.GetOverrides() {
			d := portalsOverrideDesired(o)
			for _, target := range portalsOverrideTargets(o) {
				plan.Overrides[target] = mergeFileDesired(plan.Overrides[target], d)
			}
		}
		plan.EnforceUserOverrides = plan.EnforceUserOverrides || e.Policy.GetEnforceUserOverrides()
		plan.Notify = plan.Notify || e.Policy.GetNotifyUsersOnRestore()
	}
	for p := range disabled {
		plan.DisabledPortals = append(plan.DisabledPortals, p)
	}
	sort.Strings(plan.DisabledPortals)
	return plan
}

// RuleFor returns the rule that decides a permission for one application:
// the rule naming the application or the rule for all applications,
// whichever has the higher priority; the named rule wins a tie.
func (p *PortalsPlan) RuleFor(app string, perm pb.PortalPermission) (PortalsRule, PortalsRuleKey, bool) {
	namedKey := PortalsRuleKey{App: app, Perm: perm}
	allKey := PortalsRuleKey{App: PortalsAllApps, Perm: perm}
	named, hasNamed := p.Rules[namedKey]
	all, hasAll := p.Rules[allKey]
	if app == PortalsHostApps {
		// Applications without an ID are only covered when a rule says so.
		return named, namedKey, hasNamed
	}
	switch {
	case hasNamed && hasAll:
		if all.Priority > named.Priority {
			return all, allKey, true
		}
		return named, namedKey, true
	case hasNamed:
		return named, namedKey, true
	case hasAll:
		return all, allKey, true
	}
	return PortalsRule{}, PortalsRuleKey{}, false
}

// NamedApps lists the application IDs that rules name, sorted.
func (p *PortalsPlan) NamedApps() []string {
	seen := map[string]struct{}{}
	for k := range p.Rules {
		if k.App != PortalsAllApps && k.App != PortalsHostApps {
			seen[k.App] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// Permissions lists the permissions any rule decides, in a stable order.
func (p *PortalsPlan) Permissions() []pb.PortalPermission {
	seen := map[pb.PortalPermission]struct{}{}
	for k := range p.Rules {
		seen[k.Perm] = struct{}{}
	}
	for _, fb := range portalsLockdownFallbacks {
		if _, _, ok := p.LockdownDeny(fb.Perm); ok {
			seen[fb.Perm] = struct{}{}
		}
	}
	out := make([]pb.PortalPermission, 0, len(seen))
	for perm := range seen {
		out = append(out, perm)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// PortalsTargetLabel names a rule target for messages and item keys.
func PortalsTargetLabel(app string) string {
	switch app {
	case PortalsAllApps:
		return "all applications"
	case PortalsHostApps:
		return "applications without an ID"
	}
	return app
}

// PortalsRuleItemKey is the compliance item key of a rule.
func PortalsRuleItemKey(k PortalsRuleKey) string {
	return portalrules.PermissionLabel(k.Perm) + ": " + PortalsTargetLabel(k.App)
}

// portalsLockdownKey is one GNOME setting behind a lockdown switch.
type portalsLockdownKey struct {
	Name   string // the switch, as shown in compliance
	Path   string // dconf directory without slashes at the ends
	Key    string
	Value  string // the value that switches the access off
	Wanted bool
}

// portalsLockdownFallback is how a lockdown switch is enforced for
// sandboxed applications where no portal backend reads the GNOME
// settings (KDE Plasma and others): a denial in the permission store for
// every application, or a portal that is switched off. A switch without
// either has no equivalent.
type portalsLockdownFallback struct {
	Perm   pb.PortalPermission
	Portal string
}

var portalsLockdownFallbacks = map[string]portalsLockdownFallback{
	"camera":   {Perm: pb.PortalPermission_PORTAL_PERMISSION_CAMERA},
	"location": {Perm: pb.PortalPermission_PORTAL_PERMISSION_LOCATION},
	"printing": {Portal: "Print"},
	// Without a backend to choose an application the portal does not
	// offer opening files and links at all.
	"application handlers": {Portal: "AppChooser"},
}

// portalsLockdownApp is the rule key target of a lockdown fallback.
const portalsLockdownApp = "\x00lockdown"

// LockdownDeny reports whether the lockdown fallback denies perm for
// every application, and the rule that stands for the switch.
func (p *PortalsPlan) LockdownDeny(perm pb.PortalPermission) (PortalsRule, PortalsRuleKey, bool) {
	if !p.Fallback {
		return PortalsRule{}, PortalsRuleKey{}, false
	}
	for _, k := range portalsLockdownKeys(p.Lockdown) {
		if fb := portalsLockdownFallbacks[k.Name]; k.Wanted && fb.Perm == perm && fb.Perm != pb.PortalPermission_PORTAL_PERMISSION_UNSPECIFIED {
			return PortalsRule{Decision: pb.PortalDecision_PORTAL_DECISION_DENY, Name: p.LockdownBy[k.Name]},
				PortalsRuleKey{App: portalsLockdownApp, Perm: perm}, true
		}
	}
	return PortalsRule{}, PortalsRuleKey{}, false
}

// EffectiveDisabledPortals are the portals to switch off: the ones the
// policies name and the ones the lockdown fallback adds, sorted.
func (p *PortalsPlan) EffectiveDisabledPortals() []string {
	seen := map[string]struct{}{}
	for _, d := range p.DisabledPortals {
		seen[d] = struct{}{}
	}
	if p.Fallback {
		for _, k := range portalsLockdownKeys(p.Lockdown) {
			if fb := portalsLockdownFallbacks[k.Name]; k.Wanted && fb.Portal != "" {
				seen[fb.Portal] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// portalsLockdownKeys maps the lockdown switches to GNOME settings. The
// location switch is the inverse of the "enabled" key.
func portalsLockdownKeys(l *pb.PortalLockdown) []portalsLockdownKey {
	return []portalsLockdownKey{
		{"camera", "org/gnome/desktop/privacy", "disable-camera", "true", l.GetDisableCamera()},
		{"location", "org/gnome/system/location", "enabled", "false", l.GetDisableLocation()},
		{"printing", "org/gnome/desktop/lockdown", "disable-printing", "true", l.GetDisablePrinting()},
		{"save to disk", "org/gnome/desktop/lockdown", "disable-save-to-disk", "true", l.GetDisableSaveToDisk()},
		{"application handlers", "org/gnome/desktop/lockdown", "disable-application-handlers", "true", l.GetDisableApplicationHandlers()},
	}
}

// portalsManagedHeader starts every file the type writes as a whole.
const portalsManagedHeader = "# This file is managed by Bor. Do not edit manually.\n# Changes will be overwritten by policy enforcement.\n"

// PortalsLockdownFiles renders the dconf key file and locks file of the
// lockdown switches; both are nil when no switch is on.
func PortalsLockdownFiles(l *pb.PortalLockdown) (keyfile, locks []byte) {
	if !portalrules.LockdownAny(l) {
		return nil, nil
	}
	var kf, lf strings.Builder
	kf.WriteString(portalsManagedHeader)
	last := ""
	for _, k := range portalsLockdownKeys(l) {
		if !k.Wanted {
			continue
		}
		if k.Path != last {
			fmt.Fprintf(&kf, "\n[%s]\n", k.Path)
			last = k.Path
		}
		fmt.Fprintf(&kf, "%s=%s\n", k.Key, k.Value)
		fmt.Fprintf(&lf, "/%s/%s\n", k.Path, k.Key)
	}
	return []byte(kf.String()), []byte(lf.String())
}

// portalsConfKeys are the portals.conf keys of a plan: "none" for every
// disabled portal and, when lockdown is on, the backends that provide it.
func portalsConfKeys(plan *PortalsPlan, lockdownBackends []string) []portals.KeySet {
	var keys []portals.KeySet
	for _, p := range plan.EffectiveDisabledPortals() {
		keys = append(keys, portals.KeySet{Group: portalsPreferredGroup, Key: portalrules.ImplInterfacePrefix + p, Value: portalsNone})
	}
	if portalrules.LockdownAny(plan.Lockdown) && len(lockdownBackends) > 0 {
		keys = append(keys, portals.KeySet{
			Group: portalsPreferredGroup,
			Key:   portalrules.ImplInterfacePrefix + "Lockdown",
			Value: strings.Join(lockdownBackends, ";"),
		})
	}
	return keys
}

// RollupPortalsItems derives a policy's status and message from its items.
func RollupPortalsItems(items []*pb.ComplianceItemResult) (status pb.ComplianceStatus, message string) {
	if len(items) == 0 {
		return pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, "nothing to apply"
	}
	var errs, bad, inapplicable int
	var first string
	for _, it := range items {
		switch it.GetStatus() {
		case pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR:
			errs++
		case pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT:
			bad++
		case pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE:
			inapplicable++
			continue
		default:
			continue
		}
		if first == "" {
			first = it.GetKey() + ": " + it.GetMessage()
		}
	}
	switch {
	case errs > 0:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, fmt.Sprintf("%d of %d items failed; %s", errs+bad, len(items), first)
	case bad > 0:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT, fmt.Sprintf("%d of %d items not compliant; %s", bad, len(items), first)
	case inapplicable == len(items):
		return pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE, "nothing of this policy applies on this node"
	}
	return pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, fmt.Sprintf("%d items applied", len(items)-inapplicable)
}
