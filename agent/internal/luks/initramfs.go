// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The initramfs is the dangerous part: Bor never touches the
// bootloader, never removes crypttab lines, and never rebuilds the
// initramfs unless the policy says MANAGE. VERIFY_ONLY (the default) only
// checks and reports, with the exact remedy in the message.

// InitramfsCheck is the verification result of one volume's boot support.
type InitramfsCheck struct {
	// Status: "ok" | "missing:tpm2-tss" | "missing:clevis" | "unknown".
	Status string
	// Missing lists the human-readable remedies.
	Missing []string
}

// rebuild rate limit: a tamper loop must not become a rebuild storm.
var (
	rebuildMu       sync.Mutex
	lastRebuild     time.Time
	rebuildMinDelay = 10 * time.Minute
	// rebuildPending remembers a configuration change whose rebuild has not
	// run yet, so a rate-limited rebuild is made up for on a later sync.
	rebuildPending bool
)

// errRebuildRateLimited is returned when a rebuild ran too recently.
var errRebuildRateLimited = errors.New("luks: initramfs rebuild rate-limited")

// VerifyInitramfs checks whether the current initramfs can unlock with the
// desired protectors at boot (dracut systems: lsinitrd contents, crypttab
// options, kernel cmdline). wantTPM2 is the systemd TPM2 enrollment,
// wantClevisTPM2 the Clevis tpm2 pin.
func VerifyInitramfs(ctx context.Context, wantTPM2, wantClevisTPM2, wantTang, tangOnRoot bool, mappingNames []string) *InitramfsCheck {
	check := &InitramfsCheck{Status: "ok"}
	if !wantTPM2 && !wantClevisTPM2 && !wantTang {
		return check
	}
	if lookPath("lsinitrd") != nil {
		check.Status = "unknown"
		check.Missing = append(check.Missing, "lsinitrd not available; cannot verify the initramfs contents")
		return check
	}
	res, err := runCommand(ctx, &runRequest{
		Name:    "lsinitrd",
		Timeout: 2 * time.Minute,
	})
	if err != nil {
		check.Status = "unknown"
		check.Missing = append(check.Missing, "lsinitrd failed: "+LastLine(res.Stderr))
		return check
	}

	if wantTPM2 && !strings.Contains(res.Stdout, "libcryptsetup-token-systemd-tpm2.so") {
		check.Status = "missing:tpm2-tss"
		check.Missing = append(check.Missing,
			`the initramfs lacks the systemd TPM2 token module; add add_dracutmodules+=" tpm2-tss " (requires tpm2-tools) and rebuild, or set initramfs_mode MANAGE`)
	}
	if wantTang && !strings.Contains(res.Stdout, "clevis") {
		if check.Status == "ok" {
			check.Status = "missing:clevis"
		}
		check.Missing = append(check.Missing,
			"the initramfs lacks the Clevis module; install clevis-dracut and rebuild")
	}
	if wantClevisTPM2 && !strings.Contains(res.Stdout, clevisTPM2Decrypt) {
		if check.Status == "ok" {
			check.Status = "missing:clevis"
		}
		check.Missing = append(check.Missing,
			"the initramfs lacks the Clevis TPM2 pin; install clevis-dracut and clevis-pin-tpm2 (clevis-tpm2 on Debian and Ubuntu) and rebuild")
	}

	// crypttab option tokens for the managed volumes.
	if wantTPM2 {
		for _, name := range mappingNames {
			if !crypttabHasOption(rooted(strings.TrimPrefix(CrypttabPath, "/")), name, "tpm2-device=auto") {
				check.Missing = append(check.Missing,
					fmt.Sprintf("crypttab entry %q lacks tpm2-device=auto", name))
				if check.Status == "ok" {
					check.Status = "missing:tpm2-tss"
				}
			}
		}
	}
	// The network comes up in the initramfs either through the kernel
	// command line or through the command line dracut embeds in the image:
	// with hostonly_cmdline the Clevis Tang module writes rd.neednet=1 to
	// its own file under etc/cmdline.d.
	if wantTang && tangOnRoot && !cmdlineHasNeednet() && !strings.Contains(res.Stdout, clevisTangCmdline) {
		check.Missing = append(check.Missing,
			"Tang protects the root volume but neither the kernel cmdline nor the initramfs sets rd.neednet=1 (dracut adds it on rebuild with hostonly_cmdline=\"yes\")")
		if check.Status == "ok" {
			check.Status = "missing:clevis"
		}
	}
	return check
}

// Programs the Clevis initramfs integration copies in. Their presence in
// the image is what makes a binding usable at boot.
const (
	// clevisTangCmdline is the file the dracut clevis-pin-tang module
	// embeds when the image is built for a volume with a Tang binding; its
	// only content is rd.neednet=1.
	clevisTangCmdline = "etc/cmdline.d/99clevis-pin-tang.conf"
	clevisTPM2Decrypt = "clevis-decrypt-tpm2"
	clevisTangDecrypt = "clevis-decrypt-tang"
)

// VerifyInitramfsTools checks the initramfs of an initramfs-tools system
// (Debian, Ubuntu): the image of the running kernel must carry the Clevis
// unlock script and the programs of the pins in use. Bor never rebuilds
// the image on these systems; the remedy is in the message.
func VerifyInitramfsTools(ctx context.Context, wantClevisTPM2, wantTang bool) *InitramfsCheck {
	check := &InitramfsCheck{Status: "ok"}
	if !wantClevisTPM2 && !wantTang {
		return check
	}
	unknown := func(msg string) *InitramfsCheck {
		return &InitramfsCheck{Status: "unknown", Missing: []string{msg}}
	}
	if lookPath("lsinitramfs") != nil {
		return unknown("lsinitramfs not available; cannot verify the initramfs contents")
	}
	release, err := os.ReadFile(rooted("proc/sys/kernel/osrelease"))
	if err != nil || strings.TrimSpace(string(release)) == "" {
		return unknown("the running kernel release could not be read; cannot find the initramfs image")
	}
	image := rooted("boot/initrd.img-" + strings.TrimSpace(string(release)))
	if _, statErr := os.Stat(image); statErr != nil {
		return unknown("no initramfs image at " + image)
	}
	res, err := runCommand(ctx, &runRequest{
		Name:    "lsinitramfs",
		Args:    []string{image},
		Timeout: 2 * time.Minute,
	})
	if err != nil {
		stderr := ""
		if res != nil {
			stderr = LastLine(res.Stderr)
		}
		return unknown("lsinitramfs failed: " + stderr)
	}

	const rebuild = ", then run `update-initramfs -u -k all`"
	missing := func(msg string) {
		check.Status = "missing:clevis"
		check.Missing = append(check.Missing, msg)
	}
	if wantClevisTPM2 && !strings.Contains(res.Stdout, clevisTPM2Decrypt) {
		missing("the initramfs cannot unlock with the TPM; install clevis-initramfs and clevis-tpm2" + rebuild)
	}
	if wantTang && !strings.Contains(res.Stdout, clevisTangDecrypt) {
		missing("the initramfs cannot unlock with Tang; install clevis-initramfs" + rebuild)
	}
	return check
}

// cmdlineHasNeednet checks the running kernel cmdline for rd.neednet=1.
func cmdlineHasNeednet() bool {
	data, err := os.ReadFile(rooted("proc/cmdline"))
	if err != nil {
		return false
	}
	for _, f := range strings.Fields(string(data)) {
		if f == "rd.neednet=1" {
			return true
		}
	}
	return false
}

// DracutDropInContent renders the Bor-managed dracut drop-in (MANAGE mode).
func DracutDropInContent(wantTPM2, tangOnRoot bool) string {
	var b strings.Builder
	b.WriteString("# Managed by Bor (DiskEncryption policy) - do not edit.\n")
	b.WriteString("# Enables boot-time unlocking for the protectors the policy configures.\n")
	if wantTPM2 {
		b.WriteString("add_dracutmodules+=\" tpm2-tss \"\n")
	}
	if tangOnRoot {
		// Detects Tang bindings and adds rd.neednet=1 to the cmdline.
		b.WriteString("hostonly_cmdline=\"yes\"\n")
	}
	return b.String()
}

// WriteDracutDropIn writes (or removes, when content is empty) the drop-in.
// Returns whether the file changed.
func WriteDracutDropIn(content string) (bool, error) {
	path := rooted(strings.TrimPrefix(DracutDropInPath, "/"))
	if content == "" {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return false, nil
		}
		if err := os.Remove(path); err != nil {
			return false, fmt.Errorf("luks: remove dracut drop-in: %w", err)
		}
		return true, nil
	}
	if existing, err := os.ReadFile(path); err == nil && string(existing) == content { //nolint:gosec // fixed path
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: /etc/dracut.conf.d is world-readable by convention
		return false, fmt.Errorf("luks: create dracut.conf.d: %w", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil { //nolint:gosec // world-readable config, no secrets
		return false, fmt.Errorf("luks: write dracut drop-in: %w", err)
	}
	return true, nil
}

// EnsureCrypttabOptions appends missing option tokens to the crypttab line
// of one mapping - a minimal in-place edit that preserves every other byte
// of the file and never rewrites other lines. Returns whether the
// file changed.
func EnsureCrypttabOptions(path, mappingName string, options []string) (bool, error) {
	data, err := os.ReadFile(path) //nolint:gosec // fixed system path (test-rooted)
	if err != nil {
		return false, fmt.Errorf("luks: read crypttab: %w", err)
	}
	lines := strings.Split(string(data), "\n")
	changed := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 || fields[0] != mappingName {
			continue
		}
		// crypttab: name device [keyfile [options]]
		for len(fields) < 3 {
			fields = append(fields, "none")
		}
		var opts []string
		if len(fields) >= 4 && fields[3] != "" {
			opts = strings.Split(fields[3], ",")
		}
		lineChanged := false
		for _, want := range options {
			if !hasCrypttabOption(opts, want) {
				opts = append(opts, want)
				lineChanged = true
			}
		}
		if !lineChanged {
			continue
		}
		if len(fields) >= 4 {
			fields[3] = strings.Join(opts, ",")
			fields = fields[:4]
		} else {
			fields = append(fields[:3], strings.Join(opts, ","))
		}
		lines[i] = strings.Join(fields, " ")
		changed = true
	}
	if !changed {
		return false, nil
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o644); err != nil { //nolint:gosec // crypttab is world-readable by convention
		return false, fmt.Errorf("luks: write crypttab: %w", err)
	}
	return true, nil
}

// crypttabHasOption checks one mapping's options for a token.
func crypttabHasOption(path, mappingName, option string) bool {
	data, err := os.ReadFile(path) //nolint:gosec // fixed system path (test-rooted)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 4 || fields[0] != mappingName {
			continue
		}
		return hasCrypttabOption(strings.Split(fields[3], ","), option)
	}
	return false
}

func hasCrypttabOption(opts []string, want string) bool {
	for _, o := range opts {
		if strings.TrimSpace(o) == want {
			return true
		}
	}
	return false
}

// RebuildInitramfs runs `dracut -f --regenerate-all`, rate-limited so a
// tamper loop cannot become a rebuild storm.
func RebuildInitramfs(ctx context.Context) error {
	rebuildMu.Lock()
	if time.Since(lastRebuild) < rebuildMinDelay {
		rebuildMu.Unlock()
		return fmt.Errorf("%w (last run %s ago)", errRebuildRateLimited, time.Since(lastRebuild).Round(time.Second))
	}
	lastRebuild = time.Now()
	rebuildMu.Unlock()

	_, err := runCommand(ctx, &runRequest{
		Name:    "dracut",
		Args:    []string{"-f", "--regenerate-all"},
		Timeout: dracutTimeout,
	})
	if err != nil {
		return fmt.Errorf("luks: rebuild initramfs: %w", err)
	}
	return nil
}
