// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"context"
	"os"
	"strings"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// TestLiveClevisTPM2 drives the Clevis TPM2 protector against a real LUKS2
// device and TPM. It changes keyslots, so it only runs when asked to, as
// root, on a disposable volume:
//
//	BOR_LUKS_LIVE_DEVICE=/dev/vdb BOR_LUKS_LIVE_KEYFILE=/root/key \
//	    ./luks.test -test.run TestLiveClevisTPM2 -test.v
//
// BOR_LUKS_LIVE_EXTEND_PCR=1 also extends PCR 14 to prove the re-bind after
// a PCR change; the PCR stays extended until the next boot.
func TestLiveClevisTPM2(t *testing.T) {
	device := os.Getenv("BOR_LUKS_LIVE_DEVICE")
	keyFile := os.Getenv("BOR_LUKS_LIVE_KEYFILE")
	if device == "" || keyFile == "" {
		t.Skip("set BOR_LUKS_LIVE_DEVICE and BOR_LUKS_LIVE_KEYFILE to run against a real volume")
	}
	key, err := os.ReadFile(keyFile) //nolint:gosec // G304: test input chosen by the operator
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}
	ctx := context.Background()
	cfg := &Config{StateFile: t.TempDir() + "/state.json", RunDir: t.TempDir()}
	state := &State{Volumes: map[string]*VolumeState{}}

	platform := CollectPlatform(ctx, cfg)
	t.Logf("platform: %+v", *platform)
	if !platform.TPM2Present {
		t.Fatal("no TPM 2.0 on this machine")
	}
	backend, reason := EffectiveTPMBackend(&pb.Tpm2Protector{}, platform)
	t.Logf("automatic TPM backend: %v %s", backend, reason)

	dump := func() *Header {
		t.Helper()
		h, dumpErr := DumpHeader(ctx, cfg.CryptsetupBinary(), device, "live")
		if dumpErr != nil {
			t.Fatalf("DumpHeader: %v", dumpErr)
		}
		return h
	}
	tpmSlots := func(h *Header) []*Keyslot {
		var out []*Keyslot
		for _, s := range h.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS) {
			if IsClevisTPM2Slot(s) {
				out = append(out, s)
			}
		}
		return out
	}
	enforce := func(profile pb.TpmPcrProfile, wantPCRs []uint32) *Keyslot {
		t.Helper()
		header := dump()
		vi := &VolumeInfo{Volume: &Volume{LuksUUID: "live", DevicePath: device}, Header: header}
		pol := &pb.DiskEncryptionPolicy{Tpm2: &pb.Tpm2Protector{Enabled: true, PcrProfile: profile}}
		cred := &Credential{Key: append([]byte(nil), key...), Source: "live test"}
		items := enforceClevisTPM2(ctx, cfg, pol, vi, header, cred, state)
		if len(items) != 1 || items[0].Status != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
			t.Fatalf("enforce = %+v", items)
		}
		t.Logf("enforce: %s", items[0].Message)
		slots := tpmSlots(dump())
		if len(slots) != 1 {
			t.Fatalf("TPM2 bindings afterwards = %d, want 1", len(slots))
		}
		if !ClevisTPM2BindingCurrent(slots[0], wantPCRs) {
			t.Fatalf("binding = PCRs %v bank %q, want %v", slots[0].TPM2PCRs, slots[0].ClevisPCRBank, wantPCRs)
		}
		pass, passErr := ClevisPass(ctx, cfg, device, slots[0].Index)
		if passErr != nil {
			t.Fatalf("the binding does not unseal: %v", passErr)
		}
		Zero(pass)
		return slots[0]
	}

	first := enforce(pb.TpmPcrProfile_TPM_PCR_PROFILE_SECURE_BOOT, []uint32{7})
	if again := enforce(pb.TpmPcrProfile_TPM_PCR_PROFILE_SECURE_BOOT, []uint32{7}); again.Index != first.Index {
		t.Errorf("a healthy binding was replaced: slot %d -> %d", first.Index, again.Index)
	}
	shim := enforce(pb.TpmPcrProfile_TPM_PCR_PROFILE_SECURE_BOOT_SHIM, []uint32{7, 14})
	t.Logf("PCR profile change: slot %d -> %d", first.Index, shim.Index)

	if os.Getenv("BOR_LUKS_LIVE_EXTEND_PCR") == "1" {
		zeros := strings.Repeat("00", 32)
		if _, runErr := runCommand(ctx, &runRequest{Name: "tpm2_pcrextend", Args: []string{"14:sha256=" + zeros}}); runErr != nil {
			t.Fatalf("tpm2_pcrextend: %v", runErr)
		}
		if pass, passErr := ClevisPass(ctx, cfg, device, shim.Index); passErr == nil {
			Zero(pass)
			t.Fatal("the binding still unseals after the PCR change")
		}
		resealed := enforce(pb.TpmPcrProfile_TPM_PCR_PROFILE_SECURE_BOOT_SHIM, []uint32{7, 14})
		if resealed.Index == shim.Index && state.Volume("live").LastResealBoot == "" {
			t.Error("no re-bind recorded after the PCR change")
		}
		t.Logf("re-bind after PCR change: slot %d -> %d", shim.Index, resealed.Index)
	}

	check := VerifyInitramfsTools(ctx, true, false)
	t.Logf("initramfs: %s %v", check.Status, check.Missing)
	if platform.InitramfsGenerator == "initramfs-tools" && check.Status != "ok" {
		t.Errorf("initramfs check = %s %v", check.Status, check.Missing)
	}
}

// TestLiveCombined drives the combined TPM2 and Tang binding against a real
// LUKS2 device, TPM and Tang server. It needs the variables of
// TestLiveClevisTPM2 plus the server:
//
//	BOR_LUKS_LIVE_TANG_URL=http://localhost BOR_LUKS_LIVE_TANG_THP=<thumbprint>
//
// A second server (BOR_LUKS_LIVE_TANG_URL2, same thumbprint) also covers the
// server-set form. BOR_LUKS_LIVE_EXTEND_PCR=1 extends PCR 14 as above.
func TestLiveCombined(t *testing.T) {
	device := os.Getenv("BOR_LUKS_LIVE_DEVICE")
	keyFile := os.Getenv("BOR_LUKS_LIVE_KEYFILE")
	url, thp := os.Getenv("BOR_LUKS_LIVE_TANG_URL"), os.Getenv("BOR_LUKS_LIVE_TANG_THP")
	if device == "" || keyFile == "" || url == "" || thp == "" {
		t.Skip("set BOR_LUKS_LIVE_DEVICE, BOR_LUKS_LIVE_KEYFILE, BOR_LUKS_LIVE_TANG_URL and BOR_LUKS_LIVE_TANG_THP to run against a real volume")
	}
	key, err := os.ReadFile(keyFile) //nolint:gosec // G304: test input chosen by the operator
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}
	ctx := context.Background()
	cfg := &Config{StateFile: t.TempDir() + "/state.json", RunDir: t.TempDir()}
	state := &State{Volumes: map[string]*VolumeState{}}
	inv := &Inventory{Platform: CollectPlatform(ctx, cfg)}
	if !inv.Platform.TPM2Present {
		t.Fatal("no TPM 2.0 on this machine")
	}

	enforce := func(servers []*pb.TangServer, profile pb.TpmPcrProfile, wantPCRs []uint32) *Keyslot {
		t.Helper()
		header, dumpErr := DumpHeader(ctx, cfg.CryptsetupBinary(), device, "live")
		if dumpErr != nil {
			t.Fatalf("DumpHeader: %v", dumpErr)
		}
		vi := &VolumeInfo{Volume: &Volume{LuksUUID: "live", DevicePath: device}, Header: header}
		pol := &pb.DiskEncryptionPolicy{
			Tpm2: &pb.Tpm2Protector{Enabled: true, PcrProfile: profile},
			Tang: &pb.TangProtector{Enabled: true, RequireTpm2Too: true, Servers: servers},
		}
		t.Logf("needs a key credential: %v; %d metadata bytes free", needsClevisBind(pol, header, inv), header.JSONAreaFree)
		cred := &Credential{Key: append([]byte(nil), key...), Source: "live test"}
		items := enforceCombined(ctx, cfg, pol, vi, header, cred, inv, state)
		for _, it := range items {
			if it.Status != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
				t.Fatalf("enforce = %+v", items)
			}
		}
		t.Logf("enforce: %s", items[0].Message)
		after, dumpErr := DumpHeader(ctx, cfg.CryptsetupBinary(), device, "live")
		if dumpErr != nil {
			t.Fatalf("DumpHeader: %v", dumpErr)
		}
		if n := len(after.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_TPM2)); n != 0 {
			t.Fatalf("%d standalone systemd TPM2 slot(s) left", n)
		}
		slots := after.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS)
		if len(slots) != 1 {
			t.Fatalf("clevis bindings afterwards = %d, want 1", len(slots))
		}
		s := slots[0]
		t.Logf("%d metadata bytes free afterwards", after.JSONAreaFree)
		t.Logf("slot %d: pin %s t=%d top pins %v nested t=%d PCRs %v urls %v", s.Index, s.ClevisPin,
			s.ClevisThreshold, s.ClevisTopPins, s.ClevisNestedThreshold, s.TPM2PCRs, s.TangURLs)
		if !CombinedBindingCurrent(s, servers, 0, wantPCRs) {
			t.Fatalf("the binding is not the combined one: %+v", s)
		}
		if !ClevisTPM2ShareUnseals(ctx, cfg, s) {
			t.Fatal("the TPM share does not unseal on its own")
		}
		pass, passErr := ClevisPass(ctx, cfg, device, s.Index)
		if passErr != nil {
			t.Fatalf("the binding does not unlock: %v", passErr)
		}
		Zero(pass)
		return s
	}

	one := []*pb.TangServer{{Url: url, Thumbprint: thp}}
	const secureBoot, shim = pb.TpmPcrProfile_TPM_PCR_PROFILE_SECURE_BOOT, pb.TpmPcrProfile_TPM_PCR_PROFILE_SECURE_BOOT_SHIM
	first := enforce(one, secureBoot, []uint32{7})
	if again := enforce(one, secureBoot, []uint32{7}); again.Index != first.Index {
		t.Errorf("a healthy binding was replaced: slot %d -> %d", first.Index, again.Index)
	}
	last := enforce(one, shim, []uint32{7, 14})
	t.Logf("PCR profile change: slot %d -> %d", first.Index, last.Index)

	if url2 := os.Getenv("BOR_LUKS_LIVE_TANG_URL2"); url2 != "" {
		two := []*pb.TangServer{one[0], {Url: url2, Thumbprint: thp}}
		set := enforce(two, shim, []uint32{7, 14})
		t.Logf("server set: slot %d -> %d", last.Index, set.Index)
		last = enforce(one, shim, []uint32{7, 14})
	}

	if os.Getenv("BOR_LUKS_LIVE_EXTEND_PCR") == "1" {
		zeros := strings.Repeat("00", 32)
		if _, runErr := runCommand(ctx, &runRequest{Name: "tpm2_pcrextend", Args: []string{"14:sha256=" + zeros}}); runErr != nil {
			t.Fatalf("tpm2_pcrextend: %v", runErr)
		}
		if ClevisTPM2ShareUnseals(ctx, cfg, last) {
			t.Fatal("the TPM share still unseals after the PCR change")
		}
		resealed := enforce(one, shim, []uint32{7, 14})
		if resealed.Index == last.Index {
			t.Error("no re-bind after the PCR change")
		}
		t.Logf("re-bind after PCR change: slot %d -> %d", last.Index, resealed.Index)
	}

	check := VerifyInitramfsTools(ctx, true, true)
	t.Logf("initramfs: %s %v", check.Status, check.Missing)
}
