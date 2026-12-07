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

// sshSetting is one algorithm list of a policy.
type sshSetting struct {
	keyword string // as written to the file
	query   string // ssh -Q argument that lists what the node supports
	names   []string
}

// sshServerPlan is what a policy asks of this node.
type sshServerPlan struct {
	content string
	// want holds the effective values to find in sshd -T, by lowercase
	// keyword.
	want map[string]string
	// notes say what was left out on this node.
	notes []string
	err   string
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

// planSSHServer renders a policy for this node's OpenSSH.
func planSSHServer(ctx context.Context, d *SSHServerDeps, pol *pb.SshServerPolicy) sshServerPlan {
	major, minor := opensshVersion(ctx, d)
	known := major > 0
	older := func(wantMajor, wantMinor int) bool {
		return known && (major < wantMajor || (major == wantMajor && minor < wantMinor))
	}

	pubkeyKeyword := "PubkeyAcceptedAlgorithms"
	if older(8, 5) {
		pubkeyKeyword = "PubkeyAcceptedKeyTypes"
	}
	settings := []sshSetting{
		{"KexAlgorithms", "kex", pol.GetKexAlgorithms()},
		{"Ciphers", "cipher", pol.GetCiphers()},
		{"MACs", "mac", pol.GetMacs()},
		{"HostKeyAlgorithms", "key-sig", pol.GetHostKeyAlgorithms()},
		{pubkeyKeyword, "key-sig", pol.GetPubkeyAcceptedAlgorithms()},
	}
	plan := sshServerPlan{want: map[string]string{}}
	var b strings.Builder
	b.WriteString(sshServerHeader)
	for _, s := range settings {
		if len(s.names) == 0 {
			continue
		}
		for _, n := range s.names {
			if !sshAlgorithmNameRE.MatchString(n) {
				return sshServerPlan{err: fmt.Sprintf("%q is not an algorithm name", n)}
			}
		}
		supported := sshSupported(ctx, d, s.query)
		var keep, skipped []string
		for _, n := range s.names {
			if supported == nil || supported[n] {
				keep = append(keep, n)
			} else {
				skipped = append(skipped, n)
			}
		}
		if len(keep) == 0 {
			return sshServerPlan{err: fmt.Sprintf("this node's OpenSSH supports none of the %s in the policy", s.keyword)}
		}
		if len(skipped) > 0 {
			plan.notes = append(plan.notes, fmt.Sprintf("%s not supported here: %s", s.keyword, strings.Join(skipped, ", ")))
		}
		value := strings.Join(keep, ",")
		fmt.Fprintf(&b, "%s %s\n", s.keyword, value)
		plan.want[strings.ToLower(s.keyword)] = value
	}
	if size := pol.GetRequiredRsaSize(); size != 0 {
		switch {
		case size < 2048 || size > 16384:
			return sshServerPlan{err: "the smallest RSA key size must be between 2048 and 16384 bits"}
		case older(9, 1):
			plan.notes = append(plan.notes, "RequiredRSASize needs OpenSSH 9.1 or later")
		default:
			fmt.Fprintf(&b, "RequiredRSASize %d\n", size)
			plan.want["requiredrsasize"] = strconv.FormatUint(uint64(size), 10)
		}
	}
	if len(plan.want) == 0 {
		return sshServerPlan{err: "nothing in the policy applies to this node's OpenSSH"}
	}
	plan.content = b.String()
	return plan
}

// SyncSSHServer makes the SSH server offer the algorithms the
// highest-priority entry asks for and reports every entry's compliance.
// Without entries it removes Bor's configuration file.
func SyncSSHServer(ctx context.Context, d *SSHServerDeps, entries []SSHServerEntry) SSHServerSyncResult {
	res := SSHServerSyncResult{Policies: map[string]SSHServerResult{}}
	all := func(status pb.ComplianceStatus, msg string) SSHServerSyncResult {
		for _, e := range entries {
			res.Policies[e.ID] = SSHServerResult{status, msg}
		}
		return res
	}
	file := d.path(SSHServerDropInPath)
	if len(entries) == 0 {
		if err := os.Remove(file); err == nil {
			res.Changed = true
			if d.HasServer() {
				_ = reloadSSHServer(ctx, d)
			}
		}
		return res
	}
	if !d.HasServer() {
		return all(pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE, "this node has no SSH server (sshd is not installed)")
	}

	sorted := append([]SSHServerEntry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority > sorted[j].Priority
		}
		return sorted[i].ID < sorted[j].ID
	})
	winner := sorted[0]
	plan := planSSHServer(ctx, d, winner.Policy)
	// Policies of the same, highest priority must agree: a setting has
	// one value and nothing says which of them should win.
	for _, e := range sorted[1:] {
		if e.Priority != winner.Priority {
			break
		}
		if other := planSSHServer(ctx, d, e.Policy); other.content != plan.content || other.err != plan.err {
			for _, o := range sorted {
				if o.Priority == winner.Priority {
					res.Policies[o.ID] = SSHServerResult{pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
						"several SSH server policies with the same priority ask for different settings; nothing was applied"}
					continue
				}
				res.Policies[o.ID] = SSHServerResult{pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
					"an SSH server policy with a higher priority takes precedence"}
			}
			return res
		}
	}

	status, msg := pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, plan.err
	if plan.err == "" {
		status, msg, res.Changed = applySSHServer(ctx, d, &plan)
	}
	for _, e := range sorted {
		if e.Priority == winner.Priority {
			res.Policies[e.ID] = SSHServerResult{status, msg}
			continue
		}
		res.Policies[e.ID] = SSHServerResult{pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
			fmt.Sprintf("the policy %q has a higher priority and takes precedence", winner.Name)}
	}
	return res
}

// applySSHServer writes the planned file unless it is already in place,
// checks the configuration, reloads the server and reports the outcome.
// A file that sshd refuses is taken back.
func applySSHServer(ctx context.Context, d *SSHServerDeps, plan *sshServerPlan) (status pb.ComplianceStatus, msg string, changed bool) {
	const errStatus = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
	mainConfig, mainErr := os.ReadFile(d.path(sshdMainConfigPath))
	if mainErr != nil {
		return errStatus, fmt.Sprintf("cannot read %s: %v", sshdMainConfigPath, mainErr), false
	}
	if !sshdIncludeRE.Match(mainConfig) {
		return errStatus, sshdMainConfigPath + " does not include /etc/ssh/sshd_config.d/*.conf, so a drop-in file would have no effect", false
	}
	file := d.path(SSHServerDropInPath)
	previous, readErr := os.ReadFile(file) //nolint:gosec // G304: fixed path under the test root
	if readErr != nil || !bytes.Equal(previous, []byte(plan.content)) {
		// Do not touch a configuration that is broken already: the check
		// below could not tell whose fault a failure is.
		if out, err := d.Run(ctx, "sshd", "-t"); err != nil {
			return errStatus, "the SSH server configuration is not valid, nothing was changed: " + lastLine(out, err), false
		}
		if err := WriteFileAtomically(file, []byte(plan.content)); err != nil {
			return errStatus, fmt.Sprintf("cannot write %s: %v", SSHServerDropInPath, err), false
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
				return errStatus, fmt.Sprintf("sshd refused the settings (%s) and the previous file could not be put back: %v", reason, undoErr), true
			}
			return errStatus, "sshd refused the settings, nothing was changed: " + reason, false
		}
		changed = true
		if err := reloadSSHServer(ctx, d); err != nil {
			return pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
				fmt.Sprintf("the settings were written but the SSH server could not be reloaded: %v", err), true
		}
	}

	out, err := d.Run(ctx, "sshd", "-T")
	if err != nil {
		return errStatus, "cannot read the effective SSH server configuration: " + lastLine(out, err), changed
	}
	effective := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
			effective[strings.ToLower(key)] = value
		}
	}
	// Newer servers print the old PubkeyAcceptedKeyTypes under its new name.
	if v, ok := plan.want["pubkeyacceptedkeytypes"]; ok && effective["pubkeyacceptedkeytypes"] == "" {
		delete(plan.want, "pubkeyacceptedkeytypes")
		plan.want["pubkeyacceptedalgorithms"] = v
	}
	keys := make([]string, 0, len(plan.want))
	for k := range plan.want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var differ []string
	for _, k := range keys {
		if effective[k] != plan.want[k] {
			differ = append(differ, k)
		}
	}
	if len(differ) > 0 {
		return pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
			"another configuration file overrides: " + strings.Join(differ, ", "), changed
	}
	msg = fmt.Sprintf("the SSH server uses the policy's algorithms (%d settings)", len(plan.want))
	if len(plan.notes) > 0 {
		msg += "; " + strings.Join(plan.notes, "; ")
	}
	return pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, msg, changed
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
