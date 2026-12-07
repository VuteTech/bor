// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Files of the system-wide crypto policy.
const (
	// CryptoPolicyConfigPath names the configured policy;
	// update-crypto-policies rewrites it.
	CryptoPolicyConfigPath = "/etc/crypto-policies/config"
	// CryptoPolicyStatePath is where Bor keeps the policy the node had
	// before, so it can be put back.
	CryptoPolicyStatePath = "/var/lib/bor/agent/crypto-policy-state.json"

	cryptoPolicyCurrentPath = "/etc/crypto-policies/state/current"
	cryptoPolicyTool        = "update-crypto-policies"
	fipsEnabledPath         = "/proc/sys/crypto/fips_enabled"
)

// cryptoPolicyDirs hold the profiles (NAME.pol) and, under modules/, the
// subpolicies (NAME.pmod): the distribution's and the administrator's.
var cryptoPolicyDirs = []string{"/usr/share/crypto-policies/policies", "/etc/crypto-policies/policies"}

// cryptoPolicyNameRE matches profile and subpolicy names; the server
// applies the same rule.
var cryptoPolicyNameRE = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_-]{0,63}$`)

// CryptoPolicyEntry is a bound crypto policy with its binding priority.
type CryptoPolicyEntry struct {
	ID       string
	Name     string
	Priority int32
	Policy   *pb.CryptoPolicy
}

// CryptoPolicyDeps is how the sync reaches the system. Root prefixes
// every path and Run executes a command, so tests can replace both.
type CryptoPolicyDeps struct {
	Root      string
	StatePath string
	// Run executes the tool and returns its combined output.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// HasTool reports whether update-crypto-policies is installed.
	HasTool func() bool
	// BootTime is when the node started; zero when unknown.
	BootTime func() time.Time
}

// DefaultCryptoPolicyDeps returns the dependencies of the running system.
func DefaultCryptoPolicyDeps() *CryptoPolicyDeps {
	return &CryptoPolicyDeps{
		StatePath: CryptoPolicyStatePath,
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			path, err := exec.LookPath(name)
			if err != nil {
				return nil, err
			}
			return exec.CommandContext(ctx, path, args...).CombinedOutput() //nolint:gosec // G204: fixed tool, arguments validated by name pattern
		},
		HasTool: func() bool {
			_, err := exec.LookPath(cryptoPolicyTool)
			return err == nil
		},
		BootTime: bootTime,
	}
}

// bootTime derives the boot time from /proc/uptime.
func bootTime() time.Time {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return time.Time{}
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return time.Time{}
	}
	up, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return time.Time{}
	}
	return time.Now().Add(-time.Duration(up * float64(time.Second)))
}

func (d *CryptoPolicyDeps) path(p string) string {
	if d.Root == "" {
		return p
	}
	return filepath.Join(d.Root, p)
}

func (d *CryptoPolicyDeps) readTrimmed(p string) string {
	data, err := os.ReadFile(d.path(p))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// hasDefinition reports whether a profile (module false) or subpolicy
// (module true) of that name is installed.
func (d *CryptoPolicyDeps) hasDefinition(name string, module bool) bool {
	for _, dir := range cryptoPolicyDirs {
		file := filepath.Join(dir, name+".pol")
		if module {
			file = filepath.Join(dir, "modules", name+".pmod")
		}
		if _, err := os.Stat(d.path(file)); err == nil {
			return true
		}
	}
	return false
}

// cryptoPolicyState is what Bor remembers between syncs.
type cryptoPolicyState struct {
	// Original is the policy the node had before Bor set one.
	Original string `json:"original"`
	// Applied is the policy Bor set last.
	Applied string `json:"applied"`
}

func (d *CryptoPolicyDeps) loadState() (*cryptoPolicyState, error) {
	data, err := os.ReadFile(d.StatePath)
	if err != nil {
		return nil, err
	}
	var st cryptoPolicyState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (d *CryptoPolicyDeps) saveState(st *cryptoPolicyState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return WriteFileAtomically(d.StatePath, append(data, '\n'))
}

// CryptoPolicyResult is the compliance of one policy after a sync.
type CryptoPolicyResult struct {
	Status  pb.ComplianceStatus
	Message string
}

// CryptoPolicySyncResult is the outcome of a sync.
type CryptoPolicySyncResult struct {
	Policies map[string]CryptoPolicyResult
	// Changed reports that the node's crypto policy was set.
	Changed bool
}

// cryptoPolicyPlan is what a policy asks of this node.
type cryptoPolicyPlan struct {
	// desired is the argument of update-crypto-policies --set.
	desired string
	// skipped are optional subpolicies the node does not have.
	skipped []string
	// err says why the policy cannot apply here.
	err string
}

// planCryptoPolicy resolves a policy against what the node has installed.
func planCryptoPolicy(d *CryptoPolicyDeps, pol *pb.CryptoPolicy) cryptoPolicyPlan {
	profile := pol.GetProfile()
	names := append(append([]string{profile}, pol.GetSubpolicies()...), pol.GetOptionalSubpolicies()...)
	for _, n := range names {
		if !cryptoPolicyNameRE.MatchString(n) {
			return cryptoPolicyPlan{err: fmt.Sprintf("%q is not a valid crypto policy name", n)}
		}
	}
	if profile == "FIPS" {
		return cryptoPolicyPlan{err: "the FIPS profile is not managed by Bor"}
	}
	if !d.hasDefinition(profile, false) {
		return cryptoPolicyPlan{err: fmt.Sprintf("the profile %s is not installed on this node", profile)}
	}
	parts := []string{profile}
	var missing []string
	for _, sub := range pol.GetSubpolicies() {
		if !d.hasDefinition(sub, true) {
			missing = append(missing, sub)
		}
		parts = append(parts, sub)
	}
	if len(missing) > 0 {
		return cryptoPolicyPlan{err: "not installed on this node: subpolicy " + strings.Join(missing, ", ")}
	}
	var plan cryptoPolicyPlan
	for _, sub := range pol.GetOptionalSubpolicies() {
		if d.hasDefinition(sub, true) {
			parts = append(parts, sub)
		} else {
			plan.skipped = append(plan.skipped, sub)
		}
	}
	plan.desired = strings.Join(parts, ":")
	return plan
}

// SyncCryptoPolicy makes the node's crypto policy the one the
// highest-priority entry asks for and reports every entry's compliance.
// Without entries it puts back the policy the node had before Bor set
// one.
func SyncCryptoPolicy(ctx context.Context, d *CryptoPolicyDeps, entries []CryptoPolicyEntry) CryptoPolicySyncResult {
	res := CryptoPolicySyncResult{Policies: map[string]CryptoPolicyResult{}}
	all := func(status pb.ComplianceStatus, msg string) CryptoPolicySyncResult {
		for _, e := range entries {
			res.Policies[e.ID] = CryptoPolicyResult{status, msg}
		}
		return res
	}
	if !d.HasTool() {
		return all(pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
			"this node has no system-wide crypto policies (update-crypto-policies is not installed)")
	}
	if len(entries) == 0 {
		res.Changed = restoreCryptoPolicy(ctx, d)
		return res
	}
	if d.readTrimmed(fipsEnabledPath) == "1" {
		return all(pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
			"this node runs in FIPS mode; Bor leaves its crypto policy alone")
	}

	sorted := append([]CryptoPolicyEntry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority > sorted[j].Priority
		}
		return sorted[i].ID < sorted[j].ID
	})
	winner := sorted[0]
	plans := make(map[string]cryptoPolicyPlan, len(sorted))
	for _, e := range sorted {
		plans[e.ID] = planCryptoPolicy(d, e.Policy)
	}
	// Policies of the same, highest priority must agree: a node has one
	// crypto policy and nothing says which of them should win.
	for _, e := range sorted[1:] {
		if e.Priority != winner.Priority {
			break
		}
		if plans[e.ID].desired != plans[winner.ID].desired || plans[e.ID].err != plans[winner.ID].err {
			for _, o := range sorted {
				if o.Priority == winner.Priority {
					res.Policies[o.ID] = CryptoPolicyResult{pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
						"several crypto policies with the same priority ask for different settings; nothing was applied"}
					continue
				}
				res.Policies[o.ID] = CryptoPolicyResult{pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
					"a crypto policy with a higher priority takes precedence"}
			}
			return res
		}
	}

	plan := plans[winner.ID]
	status, msg := pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, plan.err
	if plan.err == "" {
		status, msg, res.Changed = applyCryptoPolicy(ctx, d, &plan)
	}
	for _, e := range sorted {
		if e.Priority == winner.Priority {
			res.Policies[e.ID] = CryptoPolicyResult{status, msg}
			continue
		}
		res.Policies[e.ID] = CryptoPolicyResult{pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
			fmt.Sprintf("the policy %q has a higher priority and takes precedence", winner.Name)}
	}
	return res
}

// applyCryptoPolicy sets the planned policy unless it is already in
// force, and reports the outcome.
func applyCryptoPolicy(ctx context.Context, d *CryptoPolicyDeps, plan *cryptoPolicyPlan) (status pb.ComplianceStatus, msg string, changed bool) {
	current := d.readTrimmed(cryptoPolicyCurrentPath)
	configured := d.readTrimmed(CryptoPolicyConfigPath)
	if current != plan.desired || configured != plan.desired {
		// Remember what the node had before the first change.
		st, err := d.loadState()
		if err != nil {
			original := current
			if original == "" {
				original = configured
			}
			st = &cryptoPolicyState{Original: original}
		}
		st.Applied = plan.desired
		if err := d.saveState(st); err != nil {
			return pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, fmt.Sprintf("cannot record the previous crypto policy: %v", err), false
		}
		if out, err := d.Run(ctx, cryptoPolicyTool, "--set", plan.desired); err != nil {
			return pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				fmt.Sprintf("update-crypto-policies --set %s failed: %s", plan.desired, lastLine(out, err)), false
		}
		changed = true
		current = d.readTrimmed(cryptoPolicyCurrentPath)
	}
	if current != plan.desired {
		return pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
			fmt.Sprintf("the active crypto policy is %s, not %s", orNone(current), plan.desired), changed
	}
	msg = "the crypto policy " + plan.desired + " is active"
	if len(plan.skipped) > 0 {
		msg += "; not available on this node: " + strings.Join(plan.skipped, ", ")
	}
	if boot := d.BootTime(); !boot.IsZero() {
		if info, err := os.Stat(d.path(cryptoPolicyCurrentPath)); err == nil && info.ModTime().After(boot) {
			msg += "; applications that were already running use it after they restart"
		}
	}
	return pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, msg, changed
}

// restoreCryptoPolicy puts back the policy recorded before Bor's first
// change and forgets it. It reports whether the node's policy was set.
func restoreCryptoPolicy(ctx context.Context, d *CryptoPolicyDeps) bool {
	st, err := d.loadState()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(d.StatePath) // unreadable: nothing to restore from
		}
		return false
	}
	changed := false
	if st.Original != "" && validCryptoPolicyArg(st.Original) && d.readTrimmed(cryptoPolicyCurrentPath) != st.Original {
		if _, err := d.Run(ctx, cryptoPolicyTool, "--set", st.Original); err != nil {
			// Keep the record so the next sync tries again.
			return false
		}
		changed = true
	}
	_ = os.Remove(d.StatePath)
	return changed
}

// validCryptoPolicyArg checks a whole policy string,
// PROFILE[:SUBPOLICY...], as read back from the node's files.
func validCryptoPolicyArg(arg string) bool {
	parts := strings.Split(arg, ":")
	if len(parts) > 33 {
		return false
	}
	for _, p := range parts {
		if !cryptoPolicyNameRE.MatchString(p) {
			return false
		}
	}
	return true
}

func orNone(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// lastLine is the last non-empty line of a command's output, or the
// error when it printed nothing.
func lastLine(out []byte, err error) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if last := strings.TrimSpace(lines[len(lines)-1]); last != "" {
		if len(last) > 300 {
			last = last[:300]
		}
		return last
	}
	return err.Error()
}
