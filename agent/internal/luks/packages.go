// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"os"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// PackageNeed is a tool the policy's protectors need and the node lacks,
// with the package names that provide it on the supported distributions.
// The first name the node's repositories know is the one to install.
type PackageNeed struct {
	// What is the missing piece, for log and compliance messages.
	What string
	// Candidates are package names, most common first.
	Candidates []string
}

// toolProbe describes one required tool: it is present when the binary is
// on the PATH or any of the files exists.
type toolProbe struct {
	what       string
	binary     string
	files      []string
	candidates []string
}

func (t *toolProbe) present() bool {
	if t.binary != "" && lookPath(t.binary) == nil {
		return true
	}
	for _, f := range t.files {
		if _, err := os.Stat(rooted(f)); err == nil {
			return true
		}
	}
	return false
}

// MissingPackages lists the tools the policy needs on this platform that
// are not installed. It only looks; nothing is installed here.
func MissingPackages(pol *pb.DiskEncryptionPolicy, p *Platform, cfg *Config) []PackageNeed {
	wantTang := pol.GetTang().GetEnabled()
	wantTPM2 := pol.GetTpm2().GetEnabled()
	wantClevisTPM2 := false
	wantSystemdTPM2 := false
	switch {
	case CombinedWanted(pol):
		wantClevisTPM2 = true
	case wantTPM2:
		backend, _ := EffectiveTPMBackend(pol.GetTpm2(), p)
		wantClevisTPM2 = backend == pb.TpmBackend_TPM_BACKEND_CLEVIS
		wantSystemdTPM2 = backend == pb.TpmBackend_TPM_BACKEND_SYSTEMD
	}
	wantClevis := wantTang || wantClevisTPM2

	probes := []toolProbe{{
		what: "cryptsetup", binary: cfg.CryptsetupBinary(), candidates: []string{"cryptsetup"},
	}}
	if wantClevis {
		probes = append(probes,
			toolProbe{what: "Clevis", binary: cfg.ClevisBinary(), candidates: []string{"clevis"}},
			toolProbe{what: "Clevis LUKS binding", binary: "clevis-luks-bind", candidates: []string{"clevis-luks"}},
		)
		switch p.InitramfsGenerator {
		case "dracut":
			probes = append(probes, toolProbe{
				what: "Clevis boot-time unlock (dracut)",
				files: []string{
					"/usr/lib/dracut/modules.d/60clevis",
					"/usr/lib/dracut/modules.d/60clevis-pin-tang",
				},
				candidates: []string{"clevis-dracut"},
			})
		case "initramfs-tools":
			probes = append(probes, toolProbe{
				what:       "Clevis boot-time unlock (initramfs-tools)",
				files:      []string{"/usr/share/initramfs-tools/hooks/clevis"},
				candidates: []string{"clevis-initramfs"},
			})
		}
		// Volumes other than the root file system are unlocked after the
		// initramfs, by the Clevis systemd units.
		probes = append(probes, toolProbe{
			what: "Clevis unlock of data volumes",
			files: []string{
				"/usr/lib/systemd/system/clevis-luks-askpass.path",
				"/lib/systemd/system/clevis-luks-askpass.path",
			},
			candidates: []string{"clevis-systemd"},
		})
	}
	if wantClevisTPM2 {
		probes = append(probes,
			// Fedora ships the pin in clevis itself; Debian splits it out.
			toolProbe{what: "Clevis TPM2 pin", binary: "clevis-encrypt-tpm2", candidates: []string{"clevis-tpm2", "clevis-pin-tpm2"}},
			toolProbe{what: "TPM2 tools", binary: "tpm2_createprimary", candidates: []string{"tpm2-tools"}},
		)
	}
	if wantSystemdTPM2 {
		probes = append(probes, toolProbe{
			what: "systemd-cryptenroll", binary: "systemd-cryptenroll",
			candidates: []string{"systemd-cryptsetup", "systemd-udev"},
		})
	}

	var out []PackageNeed
	for i := range probes {
		if !probes[i].present() {
			out = append(out, PackageNeed{What: probes[i].what, Candidates: probes[i].candidates})
		}
	}
	return out
}
