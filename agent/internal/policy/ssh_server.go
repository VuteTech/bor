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
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const (
	// SSHServerDropInPath is the sshd configuration file Bor writes. sshd
	// uses the first value it reads for a setting, and the name sorts
	// before the distribution's own drop-ins.
	SSHServerDropInPath = "/etc/ssh/sshd_config.d/00-bor.conf"

	sshdMainConfigPath = "/etc/ssh/sshd_config"
	sshServerHeader    = "# Managed by Bor. Manual changes are overwritten.\n"
)

// sshdIncludeRE matches the line of sshd_config that reads the drop-in
// directory.
var sshdIncludeRE = regexp.MustCompile(`(?im)^[ \t]*include[ \t]+.*sshd_config\.d/\*\.conf`)

// sshAlgorithmNameRE matches OpenSSH algorithm names; the server applies
// the same rule.
var sshAlgorithmNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9@._+-]{0,79}$`)

// sshGroupNameRE matches the group names AllowGroups takes; the server
// applies the same rule.
var sshGroupNameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@$-]{0,63}$`)

// sshAuthMethodsRE matches one entry of AuthenticationMethods.
var sshAuthMethodsRE = regexp.MustCompile(`^[a-z-]{1,32}(,[a-z-]{1,32}){0,7}$`)

// sshVersionRE finds the version in the output of ssh -V.
var sshVersionRE = regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`)

// SSHServerEntry is a bound SSH server policy with its binding priority.
type SSHServerEntry struct {
	ID       string
	Name     string
	Priority int32
	Policy   *pb.SshServerPolicy
}

// SSHServerDeps is how the sync reaches the system. Root prefixes every
// path and Run executes a command, so tests can replace both.
type SSHServerDeps struct {
	Root string
	// Run executes a command and returns its combined output.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// HasServer reports whether sshd is installed.
	HasServer func() bool
	// GroupExists reports whether the node knows a group.
	GroupExists func(name string) bool
}

// sbinPath finds a system binary even when the sbin directories are not
// in PATH.
func sbinPath(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin"} {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

// DefaultSSHServerDeps returns the dependencies of the running system.
func DefaultSSHServerDeps() *SSHServerDeps {
	return &SSHServerDeps{
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			path, err := sbinPath(name)
			if err != nil {
				return nil, err
			}
			return exec.CommandContext(ctx, path, args...).CombinedOutput() //nolint:gosec // G204: fixed tools and arguments
		},
		HasServer: func() bool {
			_, err := sbinPath("sshd")
			return err == nil
		},
		GroupExists: func(name string) bool {
			_, err := user.LookupGroup(name)
			return err == nil
		},
	}
}

func (d *SSHServerDeps) path(p string) string {
	if d.Root == "" {
		return p
	}
	return filepath.Join(d.Root, p)
}

// SSHServerResult is the compliance of one policy after a sync.
type SSHServerResult struct {
	Status  pb.ComplianceStatus
	Message string
}

// SSHServerSyncResult is the outcome of a sync.
type SSHServerSyncResult struct {
	Policies map[string]SSHServerResult
	// Changed reports that the SSH server configuration was changed.
	Changed bool
}

// sshSettingOrder is every setting Bor manages, by the lowercase name
// sshd -T prints for it, in the order they are written.
var sshSettingOrder = []string{
	"kexalgorithms", "ciphers", "macs", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "requiredrsasize",
	"permitrootlogin", "pubkeyauthentication", "passwordauthentication", "kbdinteractiveauthentication",
	"gssapiauthentication", "permitemptypasswords", "authenticationmethods", "maxauthtries", "logingracetime",
	"allowgroups",
}

// sshOldNames are the names older servers print for a setting.
var sshOldNames = map[string]string{
	"pubkeyacceptedalgorithms":     "pubkeyacceptedkeytypes",
	"kbdinteractiveauthentication": "challengeresponseauthentication",
}

// sshValue is one setting a policy asks for.
type sshValue struct {
	keyword string // as written to the file
	value   string
}

// sshPolicyPlan is what one policy asks of this node.
type sshPolicyPlan struct {
	// settings holds the usable settings, by their sshSettingOrder name.
	settings map[string]sshValue
	// notes say what was left out on this node without harm.
	notes []string
	// problems say which settings could not be used here; the rest of
	// the policy still applies.
	problems []string
	// err rejects the whole policy.
	err string
}

// sshEnv is what the node's OpenSSH supports, looked up once per sync.
type sshEnv struct {
	major, minor int
	supported    map[string]map[string]bool
}

func (e *sshEnv) older(wantMajor, wantMinor int) bool {
	return e.major > 0 && (e.major < wantMajor || (e.major == wantMajor && e.minor < wantMinor))
}

func newSSHEnv(ctx context.Context, d *SSHServerDeps) *sshEnv {
	e := &sshEnv{supported: map[string]map[string]bool{}}
	e.major, e.minor = opensshVersion(ctx, d)
	for _, q := range []string{"kex", "cipher", "mac", "key-sig"} {
		e.supported[q] = sshSupported(ctx, d, q)
	}
	return e
}

// opensshVersion returns the node's OpenSSH version, or 0, 0 when it is
// unknown.
func opensshVersion(ctx context.Context, d *SSHServerDeps) (major, minor int) {
	out, _ := d.Run(ctx, "ssh", "-V")
	m := sshVersionRE.FindSubmatch(out)
	if m == nil {
		return 0, 0
	}
	major, _ = strconv.Atoi(string(m[1]))
	minor, _ = strconv.Atoi(string(m[2]))
	return major, minor
}

// sshSupported lists the algorithms of one kind the node's OpenSSH knows,
// or nil when that cannot be told.
func sshSupported(ctx context.Context, d *SSHServerDeps, query string) map[string]bool {
	out, err := d.Run(ctx, "ssh", "-Q", query)
	if err != nil {
		return nil
	}
	set := map[string]bool{}
	for _, f := range strings.Fields(string(out)) {
		set[f] = true
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// planSSHServer resolves a policy against this node's OpenSSH.
func planSSHServer(d *SSHServerDeps, env *sshEnv, pol *pb.SshServerPolicy) sshPolicyPlan {
	plan := sshPolicyPlan{settings: map[string]sshValue{}}
	set := func(id, keyword, value string) { plan.settings[id] = sshValue{keyword, value} }

	pubkeyKeyword := "PubkeyAcceptedAlgorithms"
	if env.older(8, 5) {
		pubkeyKeyword = "PubkeyAcceptedKeyTypes"
	}
	for _, s := range []struct {
		id, keyword, query string
		names              []string
	}{
		{"kexalgorithms", "KexAlgorithms", "kex", pol.GetKexAlgorithms()},
		{"ciphers", "Ciphers", "cipher", pol.GetCiphers()},
		{"macs", "MACs", "mac", pol.GetMacs()},
		{"hostkeyalgorithms", "HostKeyAlgorithms", "key-sig", pol.GetHostKeyAlgorithms()},
		{"pubkeyacceptedalgorithms", pubkeyKeyword, "key-sig", pol.GetPubkeyAcceptedAlgorithms()},
	} {
		if len(s.names) == 0 {
			continue
		}
		supported := env.supported[s.query]
		var keep, skipped []string
		for _, n := range s.names {
			switch {
			case !sshAlgorithmNameRE.MatchString(n):
				return sshPolicyPlan{err: fmt.Sprintf("%q is not an algorithm name", n)}
			case supported == nil || supported[n]:
				keep = append(keep, n)
			default:
				skipped = append(skipped, n)
			}
		}
		if len(keep) == 0 {
			plan.problems = append(plan.problems, fmt.Sprintf("this node's OpenSSH supports none of the %s in the policy", s.keyword))
			continue
		}
		if len(skipped) > 0 {
			plan.notes = append(plan.notes, fmt.Sprintf("%s not supported here: %s", s.keyword, strings.Join(skipped, ", ")))
		}
		set(s.id, s.keyword, strings.Join(keep, ","))
	}
	if size := pol.GetRequiredRsaSize(); size != 0 {
		switch {
		case size < 2048 || size > 16384:
			return sshPolicyPlan{err: "the smallest RSA key size must be between 2048 and 16384 bits"}
		case env.older(9, 1):
			plan.notes = append(plan.notes, "RequiredRSASize needs OpenSSH 9.1 or later")
		default:
			set("requiredrsasize", "RequiredRSASize", strconv.FormatUint(uint64(size), 10))
		}
	}

	switch v := pol.GetPermitRootLogin(); v {
	case "":
	case "yes", "prohibit-password", "forced-commands-only", "no":
		set("permitrootlogin", "PermitRootLogin", v)
	default:
		return sshPolicyPlan{err: fmt.Sprintf("%q is not a value of PermitRootLogin", v)}
	}
	kbdKeyword := "KbdInteractiveAuthentication"
	if env.older(8, 7) {
		kbdKeyword = "ChallengeResponseAuthentication"
	}
	for _, b := range []struct {
		id, keyword string
		value       *bool
	}{
		{"pubkeyauthentication", "PubkeyAuthentication", pol.PubkeyAuthentication},
		{"passwordauthentication", "PasswordAuthentication", pol.PasswordAuthentication},
		{"kbdinteractiveauthentication", kbdKeyword, pol.KbdInteractiveAuthentication},
		{"gssapiauthentication", "GSSAPIAuthentication", pol.GssapiAuthentication},
		{"permitemptypasswords", "PermitEmptyPasswords", pol.PermitEmptyPasswords},
	} {
		if b.value != nil {
			set(b.id, b.keyword, yesNo(*b.value))
		}
	}
	if pol.GetPermitEmptyPasswords() {
		return sshPolicyPlan{err: "empty passwords cannot be allowed by policy"}
	}
	if methods := pol.GetAuthenticationMethods(); len(methods) > 0 {
		for _, m := range methods {
			if !sshAuthMethodsRE.MatchString(m) {
				return sshPolicyPlan{err: fmt.Sprintf("%q is not a combination of authentication methods", m)}
			}
		}
		set("authenticationmethods", "AuthenticationMethods", strings.Join(methods, " "))
	}
	if n := pol.GetMaxAuthTries(); n != 0 {
		if n > 100 {
			return sshPolicyPlan{err: "authentication attempts must be between 1 and 100"}
		}
		set("maxauthtries", "MaxAuthTries", strconv.FormatUint(uint64(n), 10))
	}
	if n := pol.GetLoginGraceTimeSeconds(); n != 0 {
		if n < 10 || n > 3600 {
			return sshPolicyPlan{err: "the login time limit must be between 10 and 3600 seconds"}
		}
		set("logingracetime", "LoginGraceTime", strconv.FormatUint(uint64(n), 10))
	}
	if groups := pol.GetAllowGroups(); len(groups) > 0 {
		known := false
		for _, g := range groups {
			if !sshGroupNameRE.MatchString(g) {
				return sshPolicyPlan{err: fmt.Sprintf("%q is not a group name", g)}
			}
			known = known || d.GroupExists(g)
		}
		if known {
			set("allowgroups", "AllowGroups", strings.Join(groups, " "))
		} else {
			// Nobody could log in: keep the node's own setting.
			plan.problems = append(plan.problems, "none of the allowed groups exists on this node: "+strings.Join(groups, ", "))
		}
	}
	return plan
}

// sshMerged is the result of merging the policies of a node.
type sshMerged struct {
	// content is the file to write, empty when no setting remains.
	content string
	// owners names, for each setting written, the policies it comes from.
	owners map[string][]string
	// winner names the policy a setting comes from, for messages.
	winner map[string]string
	// conflicts holds the settings that policies of equal priority set
	// differently; they are not written.
	conflicts map[string]bool
	// keyword is the name of each setting as written.
	keyword map[string]string
	want    map[string]string
}

// mergeSSHServer takes each setting from the policy with the highest
// priority that sets it. Policies of the same priority must agree on a
// setting: nothing says which of them should win.
func mergeSSHServer(sorted []SSHServerEntry, plans map[string]sshPolicyPlan) sshMerged {
	m := sshMerged{owners: map[string][]string{}, winner: map[string]string{}, conflicts: map[string]bool{},
		keyword: map[string]string{}, want: map[string]string{}}
	var b strings.Builder
	for _, id := range sshSettingOrder {
		var top []SSHServerEntry
		for _, e := range sorted { // highest priority first
			if _, ok := plans[e.ID].settings[id]; !ok {
				continue
			}
			if len(top) > 0 && e.Priority != top[0].Priority {
				break
			}
			top = append(top, e)
		}
		if len(top) == 0 {
			continue
		}
		v := plans[top[0].ID].settings[id]
		m.keyword[id] = v.keyword
		for _, e := range top[1:] {
			if plans[e.ID].settings[id].value != v.value {
				m.conflicts[id] = true
			}
		}
		for _, e := range top {
			m.owners[id] = append(m.owners[id], e.ID)
		}
		if m.conflicts[id] {
			continue
		}
		m.winner[id] = top[0].Name
		m.want[id] = v.value
		fmt.Fprintf(&b, "%s %s\n", v.keyword, v.value)
	}
	if b.Len() > 0 {
		m.content = sshServerHeader + b.String()
	}
	return m
}

// SyncSSHServer merges the bound policies setting by setting, makes the
// SSH server use the result and reports every entry's compliance. Without
// entries, or when no setting remains, it removes Bor's configuration
// file.
func SyncSSHServer(ctx context.Context, d *SSHServerDeps, entries []SSHServerEntry) SSHServerSyncResult {
	res := SSHServerSyncResult{Policies: map[string]SSHServerResult{}}
	if len(entries) > 0 && !d.HasServer() {
		for _, e := range entries {
			res.Policies[e.ID] = SSHServerResult{pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
				"this node has no SSH server (sshd is not installed)"}
		}
		return res
	}
	sorted := append([]SSHServerEntry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority > sorted[j].Priority
		}
		return sorted[i].ID < sorted[j].ID
	})
	plans := make(map[string]sshPolicyPlan, len(sorted))
	if len(sorted) > 0 {
		env := newSSHEnv(ctx, d)
		for _, e := range sorted {
			plans[e.ID] = planSSHServer(d, env, e.Policy)
		}
	}
	merged := mergeSSHServer(sorted, plans)

	var effective map[string]string
	applyErr := ""
	if merged.content == "" {
		if err := os.Remove(d.path(SSHServerDropInPath)); err == nil {
			res.Changed = true
			if d.HasServer() {
				_ = reloadSSHServer(ctx, d)
			}
		}
	} else {
		effective, applyErr, res.Changed = applySSHServer(ctx, d, merged.content)
	}

	for _, e := range sorted {
		res.Policies[e.ID] = sshPolicyResult(e, plans[e.ID], &merged, effective, applyErr)
	}
	return res
}

// sshPolicyResult reports one policy: which of its settings are in
// force, which a policy of higher priority sets, and what went wrong.
func sshPolicyResult(e SSHServerEntry, plan sshPolicyPlan, merged *sshMerged, effective map[string]string, applyErr string) SSHServerResult {
	const errStatus = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
	if plan.err != "" {
		return SSHServerResult{errStatus, plan.err}
	}
	owns := func(id string) bool {
		for _, o := range merged.owners[id] {
			if o == e.ID {
				return true
			}
		}
		return false
	}
	var won, conflicting, differ []string
	overridden := map[string][]string{}
	for _, id := range sshSettingOrder {
		if _, ok := plan.settings[id]; !ok {
			continue
		}
		keyword := merged.keyword[id]
		switch {
		case !owns(id):
			overridden[merged.winner[id]] = append(overridden[merged.winner[id]], keyword)
		case merged.conflicts[id]:
			conflicting = append(conflicting, keyword)
		default:
			won = append(won, keyword)
			if effective != nil && sshEffective(effective, id) != merged.want[id] {
				differ = append(differ, keyword)
			}
		}
	}
	var parts []string
	status := pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT
	switch {
	case len(conflicting) > 0:
		status = errStatus
		parts = append(parts, "policies with the same priority give different values, so nothing was applied for: "+strings.Join(conflicting, ", "))
	case len(plan.problems) > 0:
		status = errStatus
	}
	parts = append(parts, plan.problems...)
	switch {
	case len(won) == 0:
	case applyErr != "":
		status = errStatus
		parts = append(parts, applyErr)
	case len(differ) > 0:
		if status != errStatus {
			status = pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT
		}
		parts = append(parts, "another configuration file overrides: "+strings.Join(differ, ", "))
	default:
		parts = append(parts, "in force: "+strings.Join(won, ", "))
	}
	names := make([]string, 0, len(overridden))
	for name := range overridden {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == "" { // the higher priority policies disagree among themselves
			parts = append(parts, "left to policies with a higher priority: "+strings.Join(overridden[name], ", "))
			continue
		}
		parts = append(parts, fmt.Sprintf("set by the policy %q with a higher priority: %s", name, strings.Join(overridden[name], ", ")))
	}
	if status == pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT && len(won) == 0 {
		status = pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE
		if len(names) == 0 {
			parts = append(parts, "nothing in the policy applies to this node's OpenSSH")
		}
	}
	parts = append(parts, plan.notes...)
	return SSHServerResult{status, strings.Join(parts, "; ")}
}

// sshEffective reads a setting from sshd -T output, under its current or
// its older name.
func sshEffective(effective map[string]string, id string) string {
	v, ok := effective[id]
	if !ok {
		v = effective[sshOldNames[id]]
	}
	if id == "permitrootlogin" && v == "without-password" {
		return "prohibit-password"
	}
	return v
}

// applySSHServer writes the file unless it is already in place, checks
// the configuration and reloads the server. It returns the effective
// configuration, or what went wrong. A file that sshd refuses is taken
// back.
func applySSHServer(ctx context.Context, d *SSHServerDeps, content string) (effective map[string]string, problem string, changed bool) {
	mainConfig, mainErr := os.ReadFile(d.path(sshdMainConfigPath))
	if mainErr != nil {
		return nil, fmt.Sprintf("cannot read %s: %v", sshdMainConfigPath, mainErr), false
	}
	if !sshdIncludeRE.Match(mainConfig) {
		return nil, sshdMainConfigPath + " does not include /etc/ssh/sshd_config.d/*.conf, so a drop-in file would have no effect", false
	}
	file := d.path(SSHServerDropInPath)
	previous, readErr := os.ReadFile(file) //nolint:gosec // G304: fixed path under the test root
	if readErr != nil || !bytes.Equal(previous, []byte(content)) {
		// Do not touch a configuration that is broken already: the check
		// below could not tell whose fault a failure is.
		if out, err := d.Run(ctx, "sshd", "-t"); err != nil {
			return nil, "the SSH server configuration is not valid, nothing was changed: " + lastLine(out, err), false
		}
		if err := WriteFileAtomically(file, []byte(content)); err != nil {
			return nil, fmt.Sprintf("cannot write %s: %v", SSHServerDropInPath, err), false
		}
		if out, err := d.Run(ctx, "sshd", "-t"); err != nil {
			reason := lastLine(out, err)
			var undoErr error
			if readErr == nil {
				undoErr = WriteFileAtomically(file, previous)
			} else {
				undoErr = os.Remove(file)
			}
			if undoErr != nil {
				return nil, fmt.Sprintf("sshd refused the settings (%s) and the previous file could not be put back: %v", reason, undoErr), true
			}
			return nil, "sshd refused the settings, nothing was changed: " + reason, false
		}
		changed = true
		if err := reloadSSHServer(ctx, d); err != nil {
			return nil, fmt.Sprintf("the settings were written but the SSH server could not be reloaded: %v", err), true
		}
	}

	out, err := d.Run(ctx, "sshd", "-T")
	if err != nil {
		return nil, "cannot read the effective SSH server configuration: " + lastLine(out, err), changed
	}
	effective = map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		key = strings.ToLower(key)
		// Settings that take several values are printed one per line.
		if old, seen := effective[key]; seen {
			value = old + " " + value
		}
		effective[key] = value
	}
	return effective, "", changed
}

// reloadSSHServer reloads the running SSH server. A server that is not
// running, or is started per connection, reads the configuration when it
// starts, so there is nothing to do for it.
func reloadSSHServer(ctx context.Context, d *SSHServerDeps) error {
	var failed []string
	for _, unit := range []string{"sshd.service", "ssh.service"} {
		if _, err := d.Run(ctx, "systemctl", "is-active", "--quiet", unit); err != nil {
			continue
		}
		if out, err := d.Run(ctx, "systemctl", "reload", unit); err != nil {
			failed = append(failed, unit+": "+lastLine(out, err))
		}
	}
	if len(failed) > 0 {
		return errors.New(strings.Join(failed, "; "))
	}
	return nil
}
