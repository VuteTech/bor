// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"context"
	"strings"
	"testing"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

type fakeFactsRepo struct {
	sha  map[string]string
	data map[string]any
}

func (f *fakeFactsRepo) PutNodeFact(_ context.Context, _, kind, sha256 string, data any) error {
	f.sha[kind], f.data[kind] = sha256, data
	return nil
}

func (f *fakeFactsRepo) TouchNodeFact(_ context.Context, _, kind, sha256 string) (bool, error) {
	return sha256 != "" && f.sha[kind] == sha256, nil
}

type fakeMacRepo struct{ inv *database.MacInventory }

func (f *fakeMacRepo) ReplaceNodeInventory(_ context.Context, _ string, inv *database.MacInventory) error {
	f.inv = inv
	return nil
}

type fakeUpdatesRepo struct{ inv *pb.UpdatesInventory }

func (f *fakeUpdatesRepo) ReplaceNodeInventory(_ context.Context, _ string, inv *pb.UpdatesInventory) error {
	f.inv = inv
	return nil
}

func TestStoreFactSection(t *testing.T) {
	facts := &fakeFactsRepo{sha: map[string]string{}, data: map[string]any{}}
	macRepo, updRepo := &fakeMacRepo{}, &fakeUpdatesRepo{}
	s := &PolicyServer{factsRepo: facts, macRepo: macRepo, updatesRepo: updRepo}
	node := &models.Node{ID: "n1", Name: "node1"}
	ctx := context.Background()
	sha := strings.Repeat("ab", 32)

	// Each kind reaches its own store and is recorded.
	for _, sec := range []*pb.NodeFactSection{
		{Kind: "mac", Sha256: sha, Body: &pb.NodeFactSection_Mac{Mac: &pb.ReportMacInventoryRequest{Lsm: "selinux"}}},
		{Kind: "updates", Sha256: sha, Body: &pb.NodeFactSection_Updates{Updates: &pb.UpdatesInventory{Engine: "rpm-ostree"}}},
		{Kind: "hardware", Sha256: sha, Body: &pb.NodeFactSection_Hardware{Hardware: &pb.HardwareInfo{SysVendor: "ACME"}}},
		{Kind: "crypto", Sha256: sha, Body: &pb.NodeFactSection_Crypto{Crypto: &pb.CryptoInventory{Assets: []*pb.CryptoAsset{{Algorithm: "rsa"}}}}},
		{Kind: "disk_encryption", Sha256: sha, Body: &pb.NodeFactSection_DiskEncryption{DiskEncryption: &pb.ReportDiskEncryptionStateRequest{
			Volumes: []*pb.LuksVolumeState{{MappingName: "luks-1", Cipher: "aes-xts-plain64", VolumeKeyBits: 512,
				Keyslots: []*pb.LuksKeyslot{{Kdf: "argon2id", Fingerprint: "secret-ish"}, {Kdf: "argon2id"}}}},
		}}},
	} {
		if r := s.storeFactSection(ctx, node, sec); r.GetError() != "" || r.GetResend() {
			t.Fatalf("%s: %+v", sec.GetKind(), r)
		}
		if facts.sha[sec.GetKind()] != sha {
			t.Errorf("%s not recorded", sec.GetKind())
		}
	}
	if macRepo.inv == nil || macRepo.inv.LSM != "selinux" || updRepo.inv.GetEngine() != "rpm-ostree" {
		t.Fatalf("mac %+v updates %+v", macRepo.inv, updRepo.inv)
	}
	if facts.data["mac"] != nil || facts.data["updates"] != nil {
		t.Error("kinds with their own tables must not store a body")
	}
	if inv := facts.data["crypto"].(*models.CryptoInventoryData); len(inv.Assets) != 1 {
		t.Fatalf("crypto %+v", inv)
	}
	disk := facts.data["disk_encryption"].(*models.DiskEncryptionFacts)
	if len(disk.Volumes) != 1 || disk.Volumes[0].KeyBits != 512 || len(disk.Volumes[0].KDFs) != 1 {
		t.Fatalf("disk %+v", disk)
	}

	// Unchanged: known fingerprint is accepted, an unknown one asks for
	// the body.
	if r := s.storeFactSection(ctx, node, &pb.NodeFactSection{Kind: "crypto", Sha256: sha, Unchanged: true}); r.GetError() != "" || r.GetResend() {
		t.Fatalf("unchanged: %+v", r)
	}
	if r := s.storeFactSection(ctx, node, &pb.NodeFactSection{Kind: "crypto", Sha256: strings.Repeat("cd", 32), Unchanged: true}); !r.GetResend() {
		t.Fatalf("unknown fingerprint: %+v", r)
	}

	// Rejected sections.
	for name, sec := range map[string]*pb.NodeFactSection{
		"unknown kind":  {Kind: "secrets", Sha256: sha},
		"bad sha":       {Kind: "crypto", Sha256: "zz", Body: &pb.NodeFactSection_Crypto{Crypto: &pb.CryptoInventory{}}},
		"kind mismatch": {Kind: "crypto", Sha256: sha, Body: &pb.NodeFactSection_Hardware{Hardware: &pb.HardwareInfo{}}},
		"no body":       {Kind: "crypto", Sha256: sha},
		"bad lsm":       {Kind: "mac", Sha256: sha, Body: &pb.NodeFactSection_Mac{Mac: &pb.ReportMacInventoryRequest{Lsm: "x"}}},
	} {
		if r := s.storeFactSection(ctx, node, sec); r.GetError() == "" {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSanitizeCryptoInventory(t *testing.T) {
	attrs := map[string]string{}
	for i := 0; i < 40; i++ {
		attrs[strings.Repeat("k", i+1)] = "v"
	}
	assets := make([]*pb.CryptoAsset, maxCryptoAssets+5)
	for i := range assets {
		assets[i] = &pb.CryptoAsset{Category: "ssh", Algorithm: "rsa\x00\x1b[31m", Parameter: strings.Repeat("9", 1000), Attrs: attrs}
	}
	inv := sanitizeCryptoInventory(&pb.CryptoInventory{Assets: assets})
	if len(inv.Assets) != maxCryptoAssets {
		t.Fatalf("%d assets kept", len(inv.Assets))
	}
	a := inv.Assets[0]
	if a.Algorithm != "rsa[31m" || len(a.Parameter) != maxCryptoField || len(a.Attrs) != maxCryptoAttrs {
		t.Fatalf("asset not sanitized: %q %d %d", a.Algorithm, len(a.Parameter), len(a.Attrs))
	}
	if hw := sanitizeHardware(&pb.HardwareInfo{SysVendor: "ACME\n"}); hw.SysVendor != "ACME" {
		t.Fatalf("hardware %q", hw.SysVendor)
	}
}

func TestFactKind(t *testing.T) {
	cases := []struct {
		sec  *pb.NodeFactSection
		kind string
	}{
		{&pb.NodeFactSection{Body: &pb.NodeFactSection_System{System: &pb.SystemFacts{}}}, "system"},
		{&pb.NodeFactSection{Body: &pb.NodeFactSection_Hardware{Hardware: &pb.HardwareInfo{}}}, "hardware"},
		{&pb.NodeFactSection{Body: &pb.NodeFactSection_Mac{Mac: &pb.ReportMacInventoryRequest{}}}, "mac"},
		{&pb.NodeFactSection{Body: &pb.NodeFactSection_Updates{Updates: &pb.UpdatesInventory{}}}, "updates"},
		{&pb.NodeFactSection{Body: &pb.NodeFactSection_DiskEncryption{DiskEncryption: &pb.ReportDiskEncryptionStateRequest{}}}, "disk_encryption"},
		{&pb.NodeFactSection{Body: &pb.NodeFactSection_Crypto{Crypto: &pb.CryptoInventory{}}}, "crypto"},
		{&pb.NodeFactSection{}, ""},
	}
	for _, tc := range cases {
		if got := factKind(tc.sec); got != tc.kind || (tc.kind != "" && !knownFactKind(got)) {
			t.Errorf("factKind = %q, want %q", got, tc.kind)
		}
	}
	if knownFactKind("secrets") {
		t.Fatal("unknown kind accepted")
	}
}
