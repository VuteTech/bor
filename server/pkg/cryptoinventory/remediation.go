// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinventory

// What a policy type can do about a finding.
const (
	// ActionSet: the policy type sets the algorithm or setting itself.
	ActionSet = "set"
	// ActionUpdate: a newer version of the software fixes the finding;
	// the policy type keeps the software up to date.
	ActionUpdate = "update"
	// ActionRequire: the policy type cannot change what is there, but
	// states the requirement, so the node is reported as not compliant
	// until someone changes it by hand.
	ActionRequire = "require"
)

// Remediation names the policy type that deals with a finding.
type Remediation struct {
	// PolicyType is the type as policies name it, for example
	// "SshServer".
	PolicyType string `json:"policy_type"`
	// Action is one of the Action constants.
	Action string `json:"action"`
}

// RemediationFor returns the policy type that deals with a finding, or
// nil when Bor has none or the finding needs no change.
func RemediationFor(f *Finding) *Remediation {
	if f.Status == StatusPQ || f.Status == StatusInfo {
		return nil
	}
	switch f.Category {
	case "system_policy":
		if f.Component == "crypto-policies" {
			return &Remediation{"CryptoPolicy", ActionSet}
		}
	case "ssh":
		// The server's own algorithms and host keys; the keys of users
		// are not set by policy.
		if f.Component == "sshd" {
			return &Remediation{"SshServer", ActionSet}
		}
	case "browser":
		switch {
		case f.Usage == "key_establishment" && f.Component == "firefox":
			// Key agreement turned off by an enterprise policy.
			return &Remediation{"Firefox", ActionSet}
		case f.Usage == "library" && f.Status == StatusVulnerable:
			// A browser too old to offer the hybrid. Chromium-based
			// browsers have no policy for it: only an update helps.
			return &Remediation{"Updates", ActionUpdate}
		}
	case "disk_encryption":
		switch {
		case f.Component == "clevis-tang":
			// The policy chooses how volumes unlock: a TPM instead of,
			// or together with, Tang.
			return &Remediation{"DiskEncryption", ActionSet}
		case f.Usage == "symmetric":
			// Bor does not encrypt or re-encrypt a disk; the policy
			// requires encryption and a minimum key size.
			return &Remediation{"DiskEncryption", ActionRequire}
		}
	}
	return nil
}
