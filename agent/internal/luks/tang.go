// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// tangPinConfig builds the Clevis pin name and JSON config for the desired
// Tang servers, always with encoding/json (never string concatenation) and
// always with a pinned thumbprint - `-y` would disable the thumbprint check
// entirely and is never passed.
func tangPinConfig(servers []*pb.TangServer, threshold uint32) (pin, cfg string, err error) {
	if len(servers) == 0 {
		return "", "", fmt.Errorf("luks: tang binding needs at least one server")
	}
	// adv carries the advertisement inline when the server handed it out
	// over the agent channel (the Bor Tang responder); Clevis then binds
	// with it instead of fetching /adv.
	type tangCfg struct {
		URL string          `json:"url"`
		Thp string          `json:"thp"`
		Adv json.RawMessage `json:"adv,omitempty"`
	}
	one := func(s *pb.TangServer) tangCfg {
		return tangCfg{URL: s.GetUrl(), Thp: s.GetThumbprint(), Adv: json.RawMessage(s.GetAdvertisement())}
	}
	if len(servers) == 1 {
		b, marshalErr := json.Marshal(one(servers[0]))
		if marshalErr != nil {
			return "", "", marshalErr
		}
		return "tang", string(b), nil
	}
	if threshold == 0 {
		threshold = 1
	}
	pins := make([]tangCfg, 0, len(servers))
	for _, s := range servers {
		pins = append(pins, one(s))
	}
	b, err := json.Marshal(map[string]interface{}{
		"t":    threshold,
		"pins": map[string]interface{}{"tang": pins},
	})
	if err != nil {
		return "", "", err
	}
	return "sss", string(b), nil
}

// ClevisBind binds a new Clevis slot for the desired Tang servers. The
// existing credential goes in on stdin (`-k -`); with `thp` set there is no
// prompt, and any unexpected prompt reads /dev/tty, which the daemon lacks -
// it fails safely. TMPDIR points at the root-only tmpfs run
// directory because Clevis writes a full LUKS header backup there during a
// bind. Returns the new slot index.
func ClevisBind(ctx context.Context, cfg *Config, device string, credential []byte, servers []*pb.TangServer, threshold uint32) (int, error) {
	pin, pinCfg, err := tangPinConfig(servers, threshold)
	if err != nil {
		Zero(credential)
		return -1, err
	}
	return clevisBindPin(ctx, cfg, device, credential, pin, pinCfg)
}

// clevisTPM2PCRBank is the PCR bank of every tpm2 pin Bor binds.
const clevisTPM2PCRBank = "sha256"

// tpm2PinConfig builds the Clevis tpm2 pin config for a PCR list. The list
// is never empty: a tpm2 pin without PCRs unseals in any machine state.
func tpm2PinConfig(pcrs []uint32) (string, error) {
	if len(pcrs) == 0 {
		return "", fmt.Errorf("luks: refusing a TPM2 binding with an empty PCR list")
	}
	ids := make([]string, 0, len(pcrs))
	for _, p := range pcrs {
		ids = append(ids, strconv.FormatUint(uint64(p), 10))
	}
	b, err := json.Marshal(struct {
		PCRBank string `json:"pcr_bank"`
		PCRIDs  string `json:"pcr_ids"`
	}{clevisTPM2PCRBank, strings.Join(ids, ",")})
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ClevisBindTPM2 binds a new Clevis slot sealed to the TPM against pcrs.
// It is the TPM2 protector of systems whose initramfs cannot open systemd
// TPM2 enrollments. Returns the new slot index.
func ClevisBindTPM2(ctx context.Context, cfg *Config, device string, credential []byte, pcrs []uint32) (int, error) {
	pinCfg, err := tpm2PinConfig(pcrs)
	if err != nil {
		Zero(credential)
		return -1, err
	}
	return clevisBindPin(ctx, cfg, device, credential, "tpm2", pinCfg)
}

// CombinedWanted reports whether the policy asks for one binding that needs
// the TPM and Tang together instead of two independent keyslots.
func CombinedWanted(pol *pb.DiskEncryptionPolicy) bool {
	return pol.GetTang().GetEnabled() && pol.GetTang().GetRequireTpm2Too()
}

// combinedPinConfig builds the sss config of a binding that unlocks only
// with the TPM and the Tang set together: threshold 2 over exactly two
// pins, tpm2 and the Tang pin (itself an sss pin for several servers).
// The servers never sit next to tpm2 in one flat pin list: there, two Tang
// servers would reach the threshold without the TPM.
func combinedPinConfig(servers []*pb.TangServer, threshold uint32, pcrs []uint32) (string, error) {
	tangPin, tangCfg, err := tangPinConfig(servers, threshold)
	if err != nil {
		return "", err
	}
	tpmCfg, err := tpm2PinConfig(pcrs)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(map[string]interface{}{
		"t": 2,
		"pins": map[string]json.RawMessage{
			"tpm2":  json.RawMessage(tpmCfg),
			tangPin: json.RawMessage(tangCfg),
		},
	})
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ClevisBindCombined binds a new Clevis slot that needs the TPM (sealed
// against pcrs) and the Tang set together. Returns the new slot index.
func ClevisBindCombined(ctx context.Context, cfg *Config, device string, credential []byte,
	servers []*pb.TangServer, threshold uint32, pcrs []uint32) (int, error) {
	pinCfg, err := combinedPinConfig(servers, threshold, pcrs)
	if err != nil {
		Zero(credential)
		return -1, err
	}
	return clevisBindPin(ctx, cfg, device, credential, "sss", pinCfg)
}

// CombinedBindingCurrent reports whether a Clevis binding is the combined
// TPM and Tang binding for exactly the desired servers and PCRs.
func CombinedBindingCurrent(slot *Keyslot, servers []*pb.TangServer, threshold uint32, pcrs []uint32) bool {
	if slot.Kind != pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS || slot.ClevisPin != "sss" || slot.ClevisThreshold != 2 {
		return false
	}
	wantTop := []string{"tang", "tpm2"}
	if len(servers) > 1 {
		wantTop = []string{"sss", "tpm2"}
		if threshold == 0 {
			threshold = 1
		}
		if slot.ClevisNestedThreshold != threshold {
			return false
		}
	}
	if !slices.Equal(slot.ClevisTopPins, wantTop) {
		return false
	}
	if slot.ClevisPCRBank != clevisTPM2PCRBank || !PCRsMatch(slot, pcrs) {
		return false
	}
	return tangServersMatch(slot, servers)
}

// tangServersMatch reports whether a binding covers exactly the desired
// server URLs and embeds each server's preferred signing key.
func tangServersMatch(slot *Keyslot, servers []*pb.TangServer) bool {
	wantURLs := make([]string, 0, len(servers))
	for _, s := range servers {
		wantURLs = append(wantURLs, s.GetUrl())
	}
	slices.Sort(wantURLs)
	if !slices.Equal(wantURLs, slot.TangURLs) {
		return false
	}
	for _, s := range servers {
		if !slices.Contains(slot.TangSigningThumbprints, s.GetThumbprint()) {
			return false
		}
		// An advertisement handed out by the server names the exchange
		// key this node has now. A binding to an earlier key (the node
		// was enrolled again) no longer unlocks and is replaced.
		for _, thp := range advExchangeThumbprints(s.GetAdvertisement()) {
			if !slices.Contains(slot.TangExchangeThumbprints, thp) {
				return false
			}
		}
	}
	return true
}

// combinedTokenBytes estimates the LUKS2 metadata a combined binding takes.
// Every Tang pin embeds the server's advertisement, and each level of sss
// nesting base64-encodes it once more.
func combinedTokenBytes(servers int) int {
	if servers <= 1 {
		return combinedTokenOneServer
	}
	return combinedTokenSetBase + servers*combinedTokenPerServer
}

// Sizes measured with Clevis 20 and P-521 Tang keys, rounded up.
const (
	combinedTokenOneServer = 4096
	combinedTokenSetBase   = 2048
	combinedTokenPerServer = 2560
)

// tangReachable reports whether every server answers its advertisement
// request right now. Package var so tests can stub the network.
var tangReachable = func(ctx context.Context, servers []*pb.TangServer) bool {
	client := &http.Client{Timeout: 10 * time.Second}
	for _, s := range servers {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(s.GetUrl(), "/")+"/adv", http.NoBody)
		if err != nil {
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false
		}
	}
	return len(servers) > 0
}

// ClevisTPM2ShareUnseals reports whether the TPM half of a combined binding
// unseals in the current PCR state. It decrypts only the tpm2 share, so
// the answer does not depend on Tang being reachable; one share reveals
// nothing about the slot passphrase and is discarded.
func ClevisTPM2ShareUnseals(ctx context.Context, cfg *Config, slot *Keyslot) bool {
	if slot.ClevisTPM2Share == "" || ensureRunDir(cfg) != nil {
		return false
	}
	_, err := runCommand(ctx, &runRequest{
		Name:  cfg.ClevisBinary(),
		Args:  []string{"decrypt"},
		Stdin: []byte(slot.ClevisTPM2Share),
		Env:   []string{"TMPDIR=" + cfg.RunDirPath()},
	})
	return err == nil
}

// clevisBindPin runs `clevis luks bind` for one pin and finds the slot it
// created.
func clevisBindPin(ctx context.Context, cfg *Config, device string, credential []byte, pin, pinCfg string) (int, error) {
	if dirErr := ensureRunDir(cfg); dirErr != nil {
		Zero(credential)
		return -1, dirErr
	}

	before, err := DumpHeader(ctx, cfg.CryptsetupBinary(), device, "")
	if err != nil {
		Zero(credential)
		return -1, err
	}
	occupied := map[int]bool{}
	for _, ks := range before.Keyslots {
		occupied[ks.Index] = true
	}

	_, err = runCommand(ctx, &runRequest{
		Name:  cfg.ClevisBinary(),
		Args:  []string{"luks", "bind", "-k", "-", "-d", device, pin, pinCfg},
		Stdin: credential,
		Env:   []string{"TMPDIR=" + cfg.RunDirPath()},
	})
	cleanRunDir(cfg)
	if err != nil {
		return -1, fmt.Errorf("luks: clevis bind on %s: %w", device, err)
	}

	after, err := DumpHeader(ctx, cfg.CryptsetupBinary(), device, "")
	if err != nil {
		return -1, err
	}
	for _, ks := range after.Keyslots {
		if !occupied[ks.Index] && ks.Kind == pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS {
			return ks.Index, nil
		}
	}
	return -1, fmt.Errorf("luks: clevis bind on %s succeeded but no new clevis slot found", device)
}

// ClevisUnbind removes a Clevis binding (luksKillSlot + token remove).
func ClevisUnbind(ctx context.Context, cfg *Config, device string, slot int) error {
	_, err := runCommand(ctx, &runRequest{
		Name: cfg.ClevisBinary(),
		Args: []string{"luks", "unbind", "-d", device, "-s", strconv.Itoa(slot), "-f"},
	})
	if err != nil {
		return fmt.Errorf("luks: clevis unbind slot %d on %s: %w", slot, device, err)
	}
	return nil
}

// ClevisPass decrypts a Clevis slot's passphrase through its pin (release
// v16) - a usable unlock credential while Tang is reachable, and the
// verification step after every bind. The caller must Zero the result.
func ClevisPass(ctx context.Context, cfg *Config, device string, slot int) ([]byte, error) {
	// The pins create their work files under TMPDIR.
	if err := ensureRunDir(cfg); err != nil {
		return nil, err
	}
	res, err := runCommand(ctx, &runRequest{
		Name: cfg.ClevisBinary(),
		Args: []string{"luks", "pass", "-d", device, "-s", strconv.Itoa(slot)},
		Env:  []string{"TMPDIR=" + cfg.RunDirPath()},
	})
	if err != nil {
		return nil, fmt.Errorf("luks: clevis pass for slot %d on %s: %w", slot, device, err)
	}
	// The passphrase is printed verbatim; strip at most one trailing newline.
	pass := strings.TrimSuffix(res.Stdout, "\n")
	if pass == "" {
		return nil, fmt.Errorf("luks: clevis pass for slot %d on %s returned nothing", slot, device)
	}
	return []byte(pass), nil
}

// ClevisAvailable reports whether the clevis luks tooling is installed.
// Unlike application-management types, its absence under a Tang policy is
// NON_COMPLIANT, not INAPPLICABLE: a required security control is missing.
func ClevisAvailable(cfg *Config) bool {
	return lookPath(cfg.ClevisBinary()) == nil
}

// TangBindingCurrent reports whether an existing Clevis binding matches the
// desired server set: same URLs, and every preferred signing thumbprint
// present in the advertisement embedded at bind time. A binding made before
// a Tang key rotation is stale and gets re-bound (bind new -> verify ->
// unbind stale; never `clevis luks regen`, which trusts blindly).
func TangBindingCurrent(slot *Keyslot, servers []*pb.TangServer, threshold uint32) bool {
	if slot.Kind != pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS || slot.ClevisTPM2 {
		return false
	}
	wantPin := "tang"
	wantThreshold := uint32(0)
	if len(servers) > 1 {
		wantPin = "sss"
		wantThreshold = threshold
		if wantThreshold == 0 {
			wantThreshold = 1
		}
	}
	if slot.ClevisPin != wantPin {
		return false
	}
	if wantPin == "sss" && slot.ClevisThreshold != wantThreshold {
		return false
	}
	return tangServersMatch(slot, servers)
}

// ClevisTPM2BindingCurrent reports whether a Clevis binding is a plain tpm2
// pin sealed against exactly the desired PCRs in the SHA-256 bank.
func ClevisTPM2BindingCurrent(slot *Keyslot, pcrs []uint32) bool {
	return IsClevisTPM2Slot(slot) && slot.ClevisPCRBank == clevisTPM2PCRBank && PCRsMatch(slot, pcrs)
}

// IsClevisTPM2Slot reports whether a keyslot is a Clevis binding whose pin
// is tpm2 itself (not a threshold of several pins).
func IsClevisTPM2Slot(slot *Keyslot) bool {
	return slot.Kind == pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS && slot.ClevisPin == "tpm2"
}

// ensureRunDir creates the root-only tmpfs work directory.
func ensureRunDir(cfg *Config) error {
	if err := os.MkdirAll(cfg.RunDirPath(), 0o700); err != nil {
		return fmt.Errorf("luks: create run dir: %w", err)
	}
	return nil
}

// cleanRunDir removes everything inside the run directory (Clevis header
// backups must not outlive the run).
func cleanRunDir(cfg *Config) {
	entries, err := os.ReadDir(cfg.RunDirPath())
	if err != nil {
		return
	}
	for _, e := range entries {
		// The lock is held through its file: removing the file would let
		// a second run lock a new one beside the first.
		if e.Name() == lockFileName {
			continue
		}
		_ = os.RemoveAll(cfg.RunDirPath() + "/" + e.Name())
	}
}
