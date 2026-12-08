// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/VuteTech/Bor/agent/internal/portals"
	"github.com/VuteTech/Bor/agent/internal/systemd"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/portalrules"
)

// Default locations of the desktop portals type.
const (
	PortalsOverridesDir = "/var/lib/flatpak/overrides"
	PortalsSystemAppDir = "/var/lib/flatpak/app"
	PortalsConfDir      = "/etc/xdg-desktop-portal"
	PortalsPinnedDir    = "/etc/bor/portals"
	PortalsPinDropIn    = "/etc/systemd/user/xdg-desktop-portal.service.d/90-bor-portals.conf"
	PortalsDConfDir     = DConfDBDir + "/local.d"

	portalsDConfKeyfile = "90-bor-portals"
	portalsDConfLocks   = "bor-portals"
	portalsConfSuffix   = "portals.conf"
)

// PortalsVendorDirs are where desktop environments install portal
// backends and their default configuration.
var PortalsVendorDirs = []string{"/usr/share/xdg-desktop-portal", "/usr/local/share/xdg-desktop-portal"}

// PortalsOptions are the node facilities of a sync. Every path can be
// redirected for tests.
type PortalsOptions struct {
	StateFile    string
	OverridesDir string
	SystemAppDir string
	ConfDir      string
	VendorDirs   []string
	PinnedDir    string
	PinDropIn    string
	DConfDir     string
	// DConfUpdate compiles the dconf databases after the lockdown files
	// changed. Nil means dconf is not installed on the node.
	DConfUpdate func() error
	// Sessions gives access to the sessions of logged-in users. Nil means
	// the node has none to reach.
	Sessions portals.Sessions
	// HomeDir returns a user's home directory ("" when unknown).
	HomeDir func(systemd.UserSession) string
	// FlatpakOverride runs "flatpak override --user" with args as the user.
	FlatpakOverride func(user systemd.UserSession, home string, args []string) error
}

// PortalsEvent is a change somebody else made to a managed setting and
// that the sync put back.
type PortalsEvent struct {
	// User is whose session the change was made in; zero for a file.
	User systemd.UserSession
	// Resource names a permission store entry or a personal override.
	Resource string
	// Path is set instead of Resource when a managed file was changed.
	Path        string
	Description string
}

// PortalsResult is the outcome of a sync.
type PortalsResult struct {
	// Items maps a policy ID to its compliance items.
	Items map[string][]*pb.ComplianceItemResult
	// Events are user changes that were reverted.
	Events []PortalsEvent
	// Notify tells whether the policies ask to tell users about them.
	Notify bool
	// Warnings are problems that did not stop the sync.
	Warnings []string
}

type portalsOutcome struct {
	entries int
	users   map[uint32]struct{}
	errs    []string
}

func (o *portalsOutcome) fail(format string, args ...any) {
	if len(o.errs) < 3 {
		o.errs = append(o.errs, fmt.Sprintf(format, args...))
	}
}

type portalsSync struct {
	ctx   context.Context
	opts  *PortalsOptions
	plan  *PortalsPlan
	state *portals.State
	res   *PortalsResult

	sessions []systemd.UserSession

	ruleOutcome  map[PortalsRuleKey]*portalsOutcome
	fileMissing  map[string]map[string]struct{} // override path -> "key token" not in place
	fileErr      map[string]string
	flatpak      bool
	portal       bool
	confMissing  map[string]string // portal conf key -> problem
	confChanged  bool
	pinProblem   string
	lockdownErr  string
	lockdownBack []string
	userFindings []string // user overrides giving back a denial, not countered
	userFixed    []string
}

// SyncPortals makes the node match the bound policies and reports, per
// policy, how each of its settings stands. With no policies it puts back
// everything the type changed before.
func SyncPortals(ctx context.Context, entries []PortalsEntry, opts *PortalsOptions) (*PortalsResult, error) {
	state, err := portals.LoadState(opts.StateFile)
	if err != nil {
		return nil, err
	}
	s := &portalsSync{
		ctx:         ctx,
		opts:        opts,
		plan:        MergePortals(entries),
		state:       state,
		res:         &PortalsResult{Items: map[string][]*pb.ComplianceItemResult{}},
		ruleOutcome: map[PortalsRuleKey]*portalsOutcome{},
		fileMissing: map[string]map[string]struct{}{},
		fileErr:     map[string]string{},
		confMissing: map[string]string{},
	}
	s.res.Notify = s.plan.Notify
	if s.state.Files == nil {
		s.state.Files = map[string]*portals.FileState{}
	}
	if s.state.Store == nil {
		s.state.Store = map[string]map[string]portals.StorePrior{}
	}
	if opts.Sessions != nil {
		s.sessions = opts.Sessions.List(ctx)
	}
	_, statErr := os.Stat(filepath.Dir(opts.OverridesDir))
	s.flatpak = statErr == nil
	for _, d := range opts.VendorDirs {
		if _, err := os.Stat(d); err == nil {
			s.portal = true
		}
	}
	s.lockdownBack = portalsLockdownBackends(opts.VendorDirs)
	s.plan.Fallback = s.portal && len(s.lockdownBack) == 0

	s.syncOverrides()
	s.syncConf()
	s.syncPinned()
	s.syncLockdown()
	if s.confChanged {
		// Recorded before the restart, so a restart that did not happen
		// (the agent stopped, a session was unreachable) is made up for
		// by a later sync.
		s.state.ConfigChangedAt = time.Now().UnixMicro()
		s.persist()
	}
	s.restartPortals()
	s.syncStore()
	s.syncUserOverrides()

	if err := portals.SaveState(opts.StateFile, s.state); err != nil {
		return nil, err
	}
	for _, e := range entries {
		s.res.Items[e.ID] = s.items(e)
	}
	return s.res, nil
}

func (s *portalsSync) warn(format string, args ...any) {
	s.res.Warnings = append(s.res.Warnings, fmt.Sprintf(format, args...))
}

// persist saves the state in the middle of a sync, ahead of a change it
// describes.
func (s *portalsSync) persist() {
	if err := portals.SaveState(s.opts.StateFile, s.state); err != nil {
		s.warn("state not saved: %v", err)
	}
}

// applyKeyFile edits one key file and keeps the state record in step.
func (s *portalsSync) applyKeyFile(path string, desired portals.FileDesired) (bool, error) {
	st := s.state.Files[path]
	if st == nil {
		if desired.Empty() {
			return false, nil
		}
		st = &portals.FileState{}
	}
	// What Bor wrote before and still wants, but the file no longer holds,
	// was changed by somebody else.
	var written portals.FileDesired
	for _, t := range desired.Tokens {
		if _, ok := st.Tokens[t.Group+portals.Sep+t.Key+portals.Sep+t.Token]; ok {
			written.Tokens = append(written.Tokens, t)
		}
	}
	for _, k := range desired.Keys {
		if _, ok := st.Keys[k.Group+portals.Sep+k.Key]; ok {
			written.Keys = append(written.Keys, k)
		}
	}
	drift, _ := portals.MissingInFile(path, written)
	before := st.Clone()
	changed, err := portals.ApplyFile(path, desired, st, func(path string, data []byte) error {
		// Recorded before the file is written: a line Bor wrote without a
		// record would look like somebody else's and stay behind when the
		// policy stops applying. What is being taken out stays recorded
		// until the sync ends.
		s.state.Files[path] = before.Union(st)
		s.persist()
		return WriteFileAtomically(path, data)
	})
	if err != nil {
		return false, err
	}
	if changed && len(drift) > 0 {
		s.res.Events = append(s.res.Events, PortalsEvent{
			Path:        path,
			Description: fmt.Sprintf("%s was changed by hand (%s); the managed settings were written again", path, strings.Join(drift, ", ")),
		})
	}
	if st.Empty() {
		delete(s.state.Files, path)
	} else {
		s.state.Files[path] = st
	}
	return changed, nil
}

// statePathsUnder lists the recorded key files in dir.
func (s *portalsSync) statePathsUnder(dir string) []string {
	var out []string
	for p := range s.state.Files {
		if filepath.Dir(p) == dir {
			out = append(out, p)
		}
	}
	return out
}

func (s *portalsSync) syncOverrides() {
	paths := map[string]portals.FileDesired{}
	for _, p := range s.statePathsUnder(s.opts.OverridesDir) {
		paths[p] = portals.FileDesired{}
	}
	if s.flatpak {
		for target, d := range s.plan.Overrides {
			paths[filepath.Join(s.opts.OverridesDir, target)] = d
		}
	}
	for path, d := range paths {
		if _, err := s.applyKeyFile(path, d); err != nil {
			s.fileErr[path] = err.Error()
			continue
		}
		if d.Empty() {
			continue
		}
		missing, err := portals.MissingInFile(path, d)
		if err != nil {
			s.fileErr[path] = err.Error()
			continue
		}
		set := map[string]struct{}{}
		for _, m := range missing {
			set[m] = struct{}{}
		}
		s.fileMissing[path] = set
	}
}

// portalsConfFiles lists the configuration files in dir.
func portalsConfFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), portalsConfSuffix) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}

// portalsLockdownBackends names the installed backends that provide the
// lockdown interface, GNOME's own first.
func portalsLockdownBackends(vendorDirs []string) []string {
	seen := map[string]struct{}{}
	for _, dir := range vendorDirs {
		entries, err := os.ReadDir(filepath.Join(dir, "portals"))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".portal") {
				continue
			}
			kf, exists, err := portals.ReadKeyFile(filepath.Join(dir, "portals", e.Name()))
			if err != nil || !exists {
				continue
			}
			for _, iface := range kf.List("portal", "Interfaces") {
				if iface == portalrules.ImplInterfacePrefix+"Lockdown" {
					seen[strings.TrimSuffix(e.Name(), ".portal")] = struct{}{}
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	rank := func(n string) int {
		switch n {
		case "gnome":
			return 0
		case "gtk":
			return 1
		}
		return 2
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i]) != rank(out[j]) {
			return rank(out[i]) < rank(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func (s *portalsSync) syncConf() {
	var keys []portals.KeySet
	if s.portal {
		keys = portalsConfKeys(s.plan, s.lockdownBack)
	}
	paths := map[string]struct{}{}
	for _, p := range s.statePathsUnder(s.opts.ConfDir) {
		paths[p] = struct{}{}
	}
	if len(keys) > 0 {
		existing := portalsConfFiles(s.opts.ConfDir)
		if len(existing) == 0 {
			existing = []string{filepath.Join(s.opts.ConfDir, portalsConfSuffix)}
		}
		for _, p := range existing {
			paths[p] = struct{}{}
		}
	}
	desired := portals.FileDesired{Keys: keys}
	for path := range paths {
		changed, err := s.applyKeyFile(path, desired)
		if err != nil {
			for _, k := range keys {
				s.confMissing[k.Key] = err.Error()
			}
			continue
		}
		s.confChanged = s.confChanged || changed
		if len(keys) == 0 {
			continue
		}
		missing, err := portals.MissingInFile(path, desired)
		if err != nil {
			missing = nil
			for _, k := range keys {
				s.confMissing[k.Key] = err.Error()
			}
		}
		for _, m := range missing {
			s.confMissing[m] = "not set in " + path
		}
	}
}

// pinnedFiles renders the directory the portal is pinned to: every
// installed backend definition and every configuration file, with the
// plan's keys applied.
func (s *portalsSync) pinnedFiles() map[string][]byte {
	out := map[string][]byte{}
	confs := map[string][]byte{}
	for _, dir := range s.opts.VendorDirs {
		entries, err := os.ReadDir(filepath.Join(dir, "portals"))
		if err == nil {
			for _, e := range entries {
				dst := filepath.Join(s.opts.PinnedDir, e.Name())
				if _, dup := out[dst]; dup || !strings.HasSuffix(e.Name(), ".portal") {
					continue
				}
				if data, err := os.ReadFile(filepath.Join(dir, "portals", e.Name())); err == nil { //nolint:gosec // G304: vendor directory listing
					out[dst] = data
				}
			}
		}
		for _, p := range portalsConfFiles(dir) {
			if _, dup := confs[filepath.Base(p)]; dup {
				continue
			}
			if data, err := os.ReadFile(p); err == nil { //nolint:gosec // G304: vendor directory listing
				confs[filepath.Base(p)] = data
			}
		}
	}
	// The administrator's files replace the vendor's of the same name.
	for _, p := range portalsConfFiles(s.opts.ConfDir) {
		if data, err := os.ReadFile(p); err == nil { //nolint:gosec // G304: system configuration directory listing
			confs[filepath.Base(p)] = data
		}
	}
	if len(confs) == 0 {
		confs[portalsConfSuffix] = []byte("[preferred]\ndefault=*\n")
	}
	keys := portalsConfKeys(s.plan, s.lockdownBack)
	for name, data := range confs {
		kf := portals.ParseKeyFile(data)
		for _, k := range keys {
			kf.Set(k.Group, k.Key, k.Value)
		}
		out[filepath.Join(s.opts.PinnedDir, name)] = append([]byte(portalsManagedHeader), kf.Bytes()...)
	}
	out[s.opts.PinDropIn] = []byte(portalsManagedHeader + "[Service]\nEnvironment=XDG_DESKTOP_PORTAL_DIR=" + s.opts.PinnedDir + "\n")
	return out
}

func (s *portalsSync) syncPinned() {
	desired := map[string][]byte{}
	if s.plan.Pin && s.portal {
		desired = s.pinnedFiles()
	}
	for _, p := range s.state.Rendered {
		if _, ok := desired[p]; ok {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.pinProblem = err.Error()
			continue
		}
		s.confChanged = true
		// Leave no empty directory behind; a directory in use stays.
		_ = os.Remove(filepath.Dir(p))
	}
	// Recorded before the files are written, see applyKeyFile.
	known := map[string]struct{}{}
	for _, p := range s.state.Rendered {
		known[p] = struct{}{}
	}
	ahead := false
	for p := range desired {
		if _, ok := known[p]; !ok {
			s.state.Rendered = append(s.state.Rendered, p)
			ahead = true
		}
	}
	if ahead {
		sort.Strings(s.state.Rendered)
		s.persist()
	}
	rendered := make([]string, 0, len(desired))
	for p, data := range desired {
		rendered = append(rendered, p)
		if cur, err := os.ReadFile(p); err == nil && bytes.Equal(cur, data) { //nolint:gosec // G304: paths built from the configured directories
			continue
		}
		if err := WriteFileAtomically(p, data); err != nil {
			s.pinProblem = err.Error()
			continue
		}
		s.confChanged = true
	}
	sort.Strings(rendered)
	s.state.Rendered = rendered
}

func (s *portalsSync) lockdownPaths() (keyfile, locks string) {
	return filepath.Join(s.opts.DConfDir, portalsDConfKeyfile), filepath.Join(s.opts.DConfDir, "locks", portalsDConfLocks)
}

func (s *portalsSync) syncLockdown() {
	keyPath, locksPath := s.lockdownPaths()
	keyfile, locks := PortalsLockdownFiles(s.plan.Lockdown)
	if s.opts.DConfUpdate == nil {
		keyfile, locks = nil, nil
	}
	changed := false
	for path, data := range map[string][]byte{keyPath: keyfile, locksPath: locks} {
		cur, err := os.ReadFile(path) //nolint:gosec // G304: paths built from the configured dconf directory
		exists := err == nil
		switch {
		case data == nil && exists:
			if err := os.Remove(path); err != nil {
				s.lockdownErr = err.Error()
				continue
			}
			changed = true
		case data != nil && (!exists || !bytes.Equal(cur, data)):
			if err := WriteFileAtomically(path, data); err != nil {
				s.lockdownErr = err.Error()
				continue
			}
			changed = true
		}
	}
	if changed && s.opts.DConfUpdate != nil {
		if err := s.opts.DConfUpdate(); err != nil {
			s.lockdownErr = err.Error()
		}
	}
}

// restartPortals restarts the portal service in every session where it
// still runs with an older configuration: it was started before the last
// change, or the user's service manager has not loaded the drop-in yet.
func (s *portalsSync) restartPortals() {
	changedAt := s.state.ConfigChangedAt
	// The drop-in is the only unit file of the type: a service manager
	// that has to reload is only this type's business while it exists.
	dropIn := false
	for _, p := range s.state.Rendered {
		dropIn = dropIn || p == s.opts.PinDropIn
	}
	if s.opts.Sessions == nil || (changedAt == 0 && !dropIn) {
		return
	}
	for _, u := range s.sessions {
		sess, err := s.opts.Sessions.Open(s.ctx, u)
		if err != nil {
			s.warn("portal of %s not restarted: %v", u, err)
			continue
		}
		st, err := sess.PortalStatus(s.ctx)
		if err != nil {
			s.warn("portal of %s not checked: %v", u, err)
			continue
		}
		stale := st.Active && changedAt != 0 && st.Since.UnixMicro() < changedAt
		if !stale && (!st.NeedReload || !dropIn) {
			continue
		}
		if err := sess.RestartPortal(s.ctx); err != nil {
			s.warn("portal of %s not restarted: %v", u, err)
		}
	}
}

// portalsAppsIn lists the application IDs installed in a Flatpak
// installation's app directory.
func portalsAppsIn(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if portalrules.ValidAppID(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}

func (s *portalsSync) home(u systemd.UserSession) string {
	if s.opts.HomeDir == nil {
		return ""
	}
	return s.opts.HomeDir(u)
}

// appsFor lists the applications the rules reach for one user: installed
// system-wide, installed by the user, or named by a rule.
func (s *portalsSync) appsFor(u systemd.UserSession) []string {
	seen := map[string]struct{}{}
	for _, a := range portalsAppsIn(s.opts.SystemAppDir) {
		seen[a] = struct{}{}
	}
	if home := s.home(u); home != "" {
		for _, a := range portalsAppsIn(filepath.Join(home, ".local", "share", "flatpak", "app")) {
			seen[a] = struct{}{}
		}
	}
	for _, a := range s.plan.NamedApps() {
		seen[a] = struct{}{}
	}
	out := make([]string, 0, len(seen)+1)
	for a := range seen {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

type portalsStoreWant struct {
	entry portalrules.StoreEntry
	app   string
	perm  pb.PortalPermission
	value []string
	key   PortalsRuleKey
	rule  PortalsRule
}

func storeStateKey(e portalrules.StoreEntry, app string) string {
	return e.Table + portals.Sep + e.ID + portals.Sep + app
}

// portalsStoreResource names a permission store entry in a tamper
// report, as "<kind>:<name>" without spaces or slashes.
func portalsStoreResource(e portalrules.StoreEntry, app string) string {
	if app == PortalsHostApps {
		app = "host"
	}
	return "portal-permission:" + e.Table + ":" + app
}

func (s *portalsSync) outcome(k PortalsRuleKey) *portalsOutcome {
	o := s.ruleOutcome[k]
	if o == nil {
		o = &portalsOutcome{users: map[uint32]struct{}{}}
		s.ruleOutcome[k] = o
	}
	return o
}

// storeWants lists the store entries one user must hold.
func (s *portalsSync) storeWants(u systemd.UserSession) []portalsStoreWant {
	var wants []portalsStoreWant
	apps := s.appsFor(u)
	for _, perm := range s.plan.Permissions() {
		entry, _ := portalrules.StoreEntryFor(perm)
		targets := apps
		// A lockdown switch covers every application, also the ones
		// without an ID, and goes before any rule.
		lockRule, lockKey, locked := s.plan.LockdownDeny(perm)
		if _, ok := s.plan.Rules[PortalsRuleKey{App: PortalsHostApps, Perm: perm}]; ok || locked {
			targets = append(append([]string(nil), apps...), PortalsHostApps)
		}
		for _, app := range targets {
			rule, key, ok := s.plan.RuleFor(app, perm)
			if locked {
				rule, key, ok = lockRule, lockKey, true
			}
			if !ok || rule.Conflict {
				continue
			}
			value, ok := portalrules.StoreValue(perm, rule.Decision)
			if !ok {
				continue
			}
			wants = append(wants, portalsStoreWant{entry: entry, app: app, perm: perm, value: value, key: key, rule: rule})
		}
	}
	return wants
}

func (s *portalsSync) syncStore() {
	if s.opts.Sessions == nil {
		return
	}
	for _, u := range s.sessions {
		uid := strconv.FormatUint(uint64(u.UID), 10)
		wants := s.storeWants(u)
		recorded := s.state.Store[uid]
		if len(wants) == 0 && len(recorded) == 0 {
			continue
		}
		sess, err := s.opts.Sessions.Open(s.ctx, u)
		if err != nil {
			for i := range wants {
				s.outcome(wants[i].key).fail("%s: %v", u, err)
			}
			continue
		}
		if recorded == nil {
			recorded = map[string]portals.StorePrior{}
		}
		wanted := map[string]struct{}{}
		current := map[portalrules.StoreEntry]map[string][]string{}
		newDenial := false
		for i := range wants {
			w := &wants[i]
			o := s.outcome(w.key)
			sk := storeStateKey(w.entry, w.app)
			wanted[sk] = struct{}{}
			cur, ok := current[w.entry]
			if !ok {
				cur, err = sess.Lookup(s.ctx, w.entry.Table, w.entry.ID)
				if err != nil {
					o.fail("%s: %v", u, err)
					continue
				}
				current[w.entry] = cur
			}
			o.users[u.UID] = struct{}{}
			got, has := cur[w.app]
			if has && portalrules.StoreValueMatches(w.perm, got, w.value) {
				o.entries++
				if _, ok := recorded[sk]; !ok {
					// Already as wanted before Bor came: nothing to put back.
					recorded[sk] = portals.StorePrior{Had: true, Prior: got}
				}
				continue
			}
			if _, mine := recorded[sk]; mine {
				s.res.Events = append(s.res.Events, PortalsEvent{
					User:     u,
					Resource: portalsStoreResource(w.entry, w.app),
					Description: fmt.Sprintf("%s changed the %s permission of %s to %q; the policy %q sets it to %q",
						u, portalrules.PermissionLabel(w.perm), PortalsTargetLabel(w.app), strings.Join(got, ","),
						w.rule.Name, portalrules.DecisionLabel(w.rule.Decision)),
				})
			} else {
				// Recorded before the entry is set, see applyKeyFile.
				recorded[sk] = portals.StorePrior{Had: has, Prior: got}
				s.state.Store[uid] = recorded
				s.persist()
			}
			if err = sess.SetPermission(s.ctx, w.entry.Table, w.entry.ID, w.app, w.value); err != nil {
				o.fail("%s: %v", u, err)
				continue
			}
			o.entries++
			newDenial = newDenial || w.rule.Decision == pb.PortalDecision_PORTAL_DECISION_DENY
		}
		if newDenial {
			s.dropPendingRequests(u, sess)
		}
		// Put back the entries no rule asks for any more.
		for sk, prior := range recorded {
			if _, ok := wanted[sk]; ok {
				continue
			}
			parts := strings.SplitN(sk, portals.Sep, 3)
			if len(parts) == 3 {
				if prior.Had {
					err = sess.SetPermission(s.ctx, parts[0], parts[1], parts[2], prior.Prior)
				} else {
					err = sess.DeletePermission(s.ctx, parts[0], parts[1], parts[2])
				}
				if err != nil {
					s.warn("permission of %s not put back for %s: %v", PortalsTargetLabel(parts[2]), u, err)
					continue
				}
			}
			delete(recorded, sk)
		}
		if len(recorded) == 0 {
			delete(s.state.Store, uid)
		} else {
			s.state.Store[uid] = recorded
		}
	}
}

// dropPendingRequests restarts the portal service of a user when an
// application waits for an answer from it while a denial was written. A
// consent dialog that was opened before the denial could otherwise still
// be answered with "allow": the portal would store the grant and hand the
// access out before the agent puts the denial back. The restart drops the
// waiting requests, so the answer of such a dialog goes nowhere.
func (s *portalsSync) dropPendingRequests(u systemd.UserSession, sess portals.Session) {
	pending, err := sess.PortalPending(s.ctx)
	if err != nil {
		s.warn("open portal requests of %s not checked: %v", u, err)
		return
	}
	if !pending {
		return
	}
	if err := sess.RestartPortal(s.ctx); err != nil {
		s.warn("portal of %s not restarted to drop open requests: %v", u, err)
	}
}

// portalsOverrideArgs builds the "flatpak override" arguments that deny
// what d lists, for one application or for all ("").
func portalsOverrideArgs(d portals.FileDesired, app string) []string {
	args := []string{"override", "--user"}
	for _, t := range d.Tokens {
		switch t.Key {
		case "filesystems":
			args = append(args, "--nofilesystem="+t.Token)
		case "devices":
			args = append(args, "--nodevice="+t.Token)
		case "sockets":
			args = append(args, "--nosocket="+t.Token)
		case "shared":
			args = append(args, "--unshare="+t.Token)
		}
	}
	for _, k := range d.Keys {
		switch k.Group {
		case overrideSessionBusGroup:
			args = append(args, "--no-talk-name="+k.Key)
		case overrideSystemBusGroup:
			args = append(args, "--system-no-talk-name="+k.Key)
		}
	}
	if app != "" {
		args = append(args, app)
	}
	return args
}

func describeFileDesired(d portals.FileDesired) string {
	var parts []string
	for _, t := range d.Tokens {
		parts = append(parts, t.Key+" "+t.Token)
	}
	for _, k := range d.Keys {
		parts = append(parts, "bus name "+k.Key)
	}
	return strings.Join(parts, ", ")
}

// syncUserOverrides looks for overrides in the users' own Flatpak
// configuration that give back what the plan takes away, and counters
// them when the plan says so.
func (s *portalsSync) syncUserOverrides() {
	if len(s.plan.Overrides) == 0 || !s.flatpak {
		return
	}
	for _, u := range s.sessions {
		home := s.home(u)
		if home == "" {
			continue
		}
		dir := filepath.Join(home, ".local", "share", "flatpak", "overrides")
		// What to deny again, by the user's override file that gets the fix.
		fixes := map[string]portals.FileDesired{}
		check := func(file, fixTarget string, d portals.FileDesired) {
			back, err := portals.Regrants(filepath.Join(dir, file), d)
			if err != nil || back.Empty() {
				return
			}
			fixes[fixTarget] = mergeFileDesired(fixes[fixTarget], back)
		}
		for target, d := range s.plan.Overrides {
			if target == PortalsGlobalOverride {
				check(PortalsGlobalOverride, PortalsGlobalOverride, d)
				entries, _ := os.ReadDir(dir)
				for _, e := range entries {
					if portalrules.ValidAppID(e.Name()) {
						check(e.Name(), e.Name(), d)
					}
				}
				continue
			}
			// A user's global override outranks a system override of one
			// application; the fix goes to the user's file for that application.
			check(PortalsGlobalOverride, target, d)
			check(target, target, d)
		}
		targets := make([]string, 0, len(fixes))
		for t := range fixes {
			targets = append(targets, t)
		}
		sort.Strings(targets)
		for _, target := range targets {
			d := fixes[target]
			what := fmt.Sprintf("%s gives %s back to %s", u, describeFileDesired(d), PortalsTargetLabel(strings.Replace(target, PortalsGlobalOverride, PortalsAllApps, 1)))
			if !s.plan.EnforceUserOverrides || s.opts.FlatpakOverride == nil {
				s.userFindings = append(s.userFindings, what)
				continue
			}
			app := target
			if target == PortalsGlobalOverride {
				app = ""
			}
			if err := s.opts.FlatpakOverride(u, home, portalsOverrideArgs(d, app)); err != nil {
				s.userFindings = append(s.userFindings, what+" (not countered: "+err.Error()+")")
				continue
			}
			s.userFixed = append(s.userFixed, what)
			s.res.Events = append(s.res.Events, PortalsEvent{
				User:        u,
				Resource:    "flatpak-override:" + target,
				Description: what + " in a personal Flatpak override; the denial was written again",
			})
		}
	}
}

func portalsItem(schema, key string, status pb.ComplianceStatus, msg string) *pb.ComplianceItemResult {
	return &pb.ComplianceItemResult{SchemaId: schema, Key: key, Status: status, Message: msg}
}

// items builds the compliance items of one policy from the outcomes.
func (s *portalsSync) items(e PortalsEntry) []*pb.ComplianceItemResult {
	const (
		ok    = pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT
		bad   = pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT
		fail  = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
		inapp = pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE
	)
	if reason, invalid := s.plan.Invalid[e.ID]; invalid {
		return []*pb.ComplianceItemResult{portalsItem(PortalsSchemaPolicy, "policy", fail, "the agent refused the policy: "+reason)}
	}
	var items []*pb.ComplianceItemResult
	pol := e.Policy

	seenRule := map[PortalsRuleKey]struct{}{}
	for _, r := range pol.GetRules() {
		for _, target := range portalsRuleTargets(r) {
			key := PortalsRuleKey{App: target, Perm: r.GetPermission()}
			if _, dup := seenRule[key]; dup {
				continue
			}
			seenRule[key] = struct{}{}
			items = append(items, s.ruleItem(e, key, r.GetDecision()))
		}
	}

	if portalrules.LockdownAny(pol.GetLockdown()) {
		keyPath, locksPath := s.lockdownPaths()
		keyData, _ := os.ReadFile(keyPath)    //nolint:gosec // G304: path built from the configured dconf directory
		lockData, _ := os.ReadFile(locksPath) //nolint:gosec // G304: path built from the configured dconf directory
		for _, k := range portalsLockdownKeys(pol.GetLockdown()) {
			if !k.Wanted {
				continue
			}
			if item := s.fallbackItem(k.Name); item != nil {
				items = append(items, item)
				continue
			}
			switch {
			case s.opts.DConfUpdate == nil:
				items = append(items, portalsItem(PortalsSchemaLockdown, k.Name, inapp, "dconf is not installed on this node"))
			case s.lockdownErr != "":
				items = append(items, portalsItem(PortalsSchemaLockdown, k.Name, fail, s.lockdownErr))
			case !strings.Contains(string(keyData), k.Key+"="+k.Value) || !strings.Contains(string(lockData), "/"+k.Path+"/"+k.Key+"\n"):
				items = append(items, portalsItem(PortalsSchemaLockdown, k.Name, bad, "the locked setting is not in place"))
			case len(s.lockdownBack) == 0:
				items = append(items, portalsItem(PortalsSchemaLockdown, k.Name, ok,
					"locked for GNOME applications; no portal backend on this node reads the setting, so sandboxed applications are not covered"))
			default:
				items = append(items, portalsItem(PortalsSchemaLockdown, k.Name, ok, "locked; read by the portal through the "+s.lockdownBack[0]+" backend"))
			}
		}
	}

	for _, p := range pol.GetDisabledPortals() {
		key := portalrules.ImplInterfacePrefix + p
		switch problem, missing := s.confMissing[key]; {
		case !s.portal:
			items = append(items, portalsItem(PortalsSchemaPortal, p, inapp, "xdg-desktop-portal is not installed on this node"))
		case missing:
			items = append(items, portalsItem(PortalsSchemaPortal, p, bad, problem))
		default:
			items = append(items, portalsItem(PortalsSchemaPortal, p, ok, "switched off"))
		}
	}

	if pol.GetPinPortalConfig() {
		switch {
		case !s.portal:
			items = append(items, portalsItem(PortalsSchemaPin, "configuration", inapp, "xdg-desktop-portal is not installed on this node"))
		case s.pinProblem != "":
			items = append(items, portalsItem(PortalsSchemaPin, "configuration", fail, s.pinProblem))
		default:
			items = append(items, portalsItem(PortalsSchemaPin, "configuration", ok, "the portal reads its configuration only from "+s.opts.PinnedDir))
		}
	}

	seenOverride := map[string]struct{}{}
	for _, o := range pol.GetOverrides() {
		d := portalsOverrideDesired(o)
		for _, target := range portalsOverrideTargets(o) {
			path := filepath.Join(s.opts.OverridesDir, target)
			label := PortalsTargetLabel(strings.Replace(target, PortalsGlobalOverride, PortalsAllApps, 1))
			add := func(what string) {
				key := label + ": " + what
				if _, dup := seenOverride[key]; dup {
					return
				}
				seenOverride[key] = struct{}{}
				switch {
				case !s.flatpak:
					items = append(items, portalsItem(PortalsSchemaOverride, key, inapp, "Flatpak is not installed on this node"))
				case s.fileErr[path] != "":
					items = append(items, portalsItem(PortalsSchemaOverride, key, fail, s.fileErr[path]))
				default:
					if _, missing := s.fileMissing[path][what]; missing {
						items = append(items, portalsItem(PortalsSchemaOverride, key, bad, "the denial is not in "+path))
					} else {
						items = append(items, portalsItem(PortalsSchemaOverride, key, ok, "denied"))
					}
				}
			}
			for _, t := range d.Tokens {
				add(t.Key + " " + t.Token)
			}
			for _, k := range d.Keys {
				add(k.Key)
			}
		}
	}
	if len(pol.GetOverrides()) > 0 && s.flatpak {
		for _, f := range s.userFindings {
			items = append(items, portalsItem(PortalsSchemaUserOverride, f, bad, "a personal Flatpak override outranks the system override"))
		}
		for _, f := range s.userFixed {
			items = append(items, portalsItem(PortalsSchemaUserOverride, f, ok, "countered in the user's own overrides"))
		}
	}
	return items
}

func (s *portalsSync) ruleItem(e PortalsEntry, key PortalsRuleKey, decision pb.PortalDecision) *pb.ComplianceItemResult {
	const (
		ok    = pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT
		fail  = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
		inapp = pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE
	)
	itemKey := PortalsRuleItemKey(key)
	winner := s.plan.Rules[key]
	label := portalrules.DecisionLabel(decision)
	switch {
	case winner.Conflict:
		other := winner.Name
		if winner.PolicyID == e.ID {
			other = strings.Join(winner.With, ", ")
		}
		return portalsItem(PortalsSchemaRule, itemKey, fail,
			fmt.Sprintf("conflicts with the policy %q of the same priority; nothing is applied until one of them changes", other))
	case winner.PolicyID != e.ID && winner.Decision != decision:
		return portalsItem(PortalsSchemaRule, itemKey, inapp,
			fmt.Sprintf("overridden by the policy %q (%s)", winner.Name, portalrules.DecisionLabel(winner.Decision)))
	case s.opts.Sessions == nil:
		return portalsItem(PortalsSchemaRule, itemKey, inapp, "user sessions cannot be reached on this node")
	}
	if lock, _, locked := s.plan.LockdownDeny(key.Perm); locked && decision != pb.PortalDecision_PORTAL_DECISION_DENY {
		return portalsItem(PortalsSchemaRule, itemKey, inapp,
			fmt.Sprintf("overridden by the lockdown switch of the policy %q", lock.Name))
	}
	if key.App != PortalsAllApps && key.App != PortalsHostApps {
		if all, has := s.plan.Rules[PortalsRuleKey{App: PortalsAllApps, Perm: key.Perm}]; has && all.Priority > winner.Priority {
			return portalsItem(PortalsSchemaRule, itemKey, inapp,
				fmt.Sprintf("the rule for all applications of the policy %q has a higher priority", all.Name))
		}
	}
	o := s.ruleOutcome[key]
	switch {
	case o != nil && len(o.errs) > 0:
		return portalsItem(PortalsSchemaRule, itemKey, fail, strings.Join(o.errs, "; "))
	case len(s.sessions) == 0:
		return portalsItem(PortalsSchemaRule, itemKey, ok, label+"; no user is logged in, the rule is applied at login")
	case o == nil || o.entries == 0:
		return portalsItem(PortalsSchemaRule, itemKey, ok, label+"; no sandboxed application is installed yet")
	}
	return portalsItem(PortalsSchemaRule, itemKey, ok,
		fmt.Sprintf("%s for %d application entries in %d user sessions", label, o.entries, len(o.users)))
}

// fallbackItem reports a lockdown switch that is enforced without a
// lockdown backend, or nil when the switch is not enforced that way.
func (s *portalsSync) fallbackItem(name string) *pb.ComplianceItemResult {
	const (
		ok   = pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT
		bad  = pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT
		fail = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
	)
	fb, has := portalsLockdownFallbacks[name]
	if !s.plan.Fallback || !has {
		return nil
	}
	const why = "the portal backend of this desktop has no lockdown support"
	if fb.Portal != "" {
		if problem, missing := s.confMissing[portalrules.ImplInterfacePrefix+fb.Portal]; missing {
			return portalsItem(PortalsSchemaLockdown, name, bad, "the "+fb.Portal+" portal is not switched off: "+problem)
		}
		return portalsItem(PortalsSchemaLockdown, name, ok, "enforced by switching the "+fb.Portal+" portal off; "+why)
	}
	const weak = "; " + why + ", so a user can change an entry and the agent puts it back"
	o := s.ruleOutcome[PortalsRuleKey{App: portalsLockdownApp, Perm: fb.Perm}]
	switch {
	case s.opts.Sessions == nil:
		return nil
	case o != nil && len(o.errs) > 0:
		return portalsItem(PortalsSchemaLockdown, name, fail, strings.Join(o.errs, "; "))
	case len(s.sessions) == 0:
		return portalsItem(PortalsSchemaLockdown, name, ok, "denied for every application at login"+weak)
	}
	entries, users := 0, 0
	if o != nil {
		entries, users = o.entries, len(o.users)
	}
	return portalsItem(PortalsSchemaLockdown, name, ok,
		fmt.Sprintf("denied in %d application entries in %d user sessions", entries, users)+weak)
}

// PortalsManagedPaths lists the files the type currently manages, for the
// file watcher: the key files it edited, the files it rendered, the
// lockdown files and the state file.
func PortalsManagedPaths(opts *PortalsOptions) []string {
	state, err := portals.LoadState(opts.StateFile)
	if err != nil {
		return nil
	}
	var paths []string
	for p := range state.Files {
		paths = append(paths, p)
	}
	paths = append(paths, state.Rendered...)
	for _, p := range []string{
		filepath.Join(opts.DConfDir, portalsDConfKeyfile),
		filepath.Join(opts.DConfDir, "locks", portalsDConfLocks),
		opts.StateFile,
	} {
		if _, err := os.Stat(p); err == nil {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	return paths
}

// PortalsOwnsPath reports whether path is a file of the type, whether or
// not it still exists: a managed file that was deleted is a change too.
func PortalsOwnsPath(opts *PortalsOptions, path string) bool {
	if path == opts.StateFile || path == opts.PinDropIn ||
		path == filepath.Join(opts.DConfDir, portalsDConfKeyfile) ||
		path == filepath.Join(opts.DConfDir, "locks", portalsDConfLocks) {
		return true
	}
	state, err := portals.LoadState(opts.StateFile)
	if err != nil {
		return false
	}
	if _, ok := state.Files[path]; ok {
		return true
	}
	for _, p := range state.Rendered {
		if p == path {
			return true
		}
	}
	return false
}

// PortalsCandidatePaths lists every path a sync of entries may write, so
// the caller can silence the file watcher for them.
func PortalsCandidatePaths(entries []PortalsEntry, opts *PortalsOptions) []string {
	plan := MergePortals(entries)
	paths := PortalsManagedPaths(opts)
	for target := range plan.Overrides {
		paths = append(paths, filepath.Join(opts.OverridesDir, target))
	}
	paths = append(paths, portalsConfFiles(opts.ConfDir)...)
	paths = append(paths,
		filepath.Join(opts.ConfDir, portalsConfSuffix),
		filepath.Join(opts.DConfDir, portalsDConfKeyfile),
		filepath.Join(opts.DConfDir, "locks", portalsDConfLocks),
		opts.PinDropIn,
		opts.StateFile,
	)
	if plan.Pin {
		s := &portalsSync{opts: opts, plan: plan}
		for p := range s.pinnedFiles() {
			paths = append(paths, p)
		}
	}
	return paths
}

// PortalsDConfUpdate returns the function that activates changed lockdown
// files, or nil when dconf is not installed.
func PortalsDConfUpdate() func() error {
	if _, err := exec.LookPath("dconf"); err != nil {
		return nil
	}
	return func() error {
		if err := ensureDConfProfile("local"); err != nil {
			return fmt.Errorf("dconf profile: %w", err)
		}
		if out, err := exec.Command("dconf", "update").CombinedOutput(); err != nil {
			return fmt.Errorf("dconf update: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}

// DefaultPortalsOptions returns the options for the real node; the caller
// adds the session provider and the per-user helpers.
func DefaultPortalsOptions(stateFile string) *PortalsOptions {
	if stateFile == "" {
		stateFile = portals.DefaultStateFile
	}
	return &PortalsOptions{
		StateFile:    stateFile,
		OverridesDir: PortalsOverridesDir,
		SystemAppDir: PortalsSystemAppDir,
		ConfDir:      PortalsConfDir,
		VendorDirs:   PortalsVendorDirs,
		PinnedDir:    PortalsPinnedDir,
		PinDropIn:    PortalsPinDropIn,
		DConfDir:     PortalsDConfDir,
		DConfUpdate:  PortalsDConfUpdate(),
	}
}
