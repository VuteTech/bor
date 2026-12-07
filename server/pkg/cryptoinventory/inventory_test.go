// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinventory

import (
	"strings"
	"testing"
)

func TestFinish(t *testing.T) {
	inv := &NodeInventory{Assets: []Asset{
		{Usage: "signature", Algorithm: "ed25519", Parameter: "Ed25519"},
		{Usage: "key_establishment", Algorithm: "mlkem", Parameter: "mlkem768x25519"},
		{Usage: "signature", Algorithm: "rsa", Parameter: "4096"},
		{Usage: "signature", Algorithm: "rsa", Parameter: "2048"},
		{Usage: "key_establishment", Algorithm: "extension", Parameter: "ext-info-s"},
	}}
	inv.Finish()
	want := []string{"vulnerable", "pq", "interim", "vulnerable", "info"}
	for i, w := range want {
		if inv.Assets[i].Status != w {
			t.Errorf("asset %d status %s, want %s", i, inv.Assets[i].Status, w)
		}
	}
	if inv.Counts["vulnerable"] != 2 || inv.Counts["pq"] != 1 || inv.Counts["interim"] != 1 || inv.Worst != "vulnerable" {
		t.Fatalf("counts %v worst %s", inv.Counts, inv.Worst)
	}

	empty := &NodeInventory{}
	empty.Finish()
	if empty.Worst != StatusNotReported || empty.Assets == nil {
		t.Fatalf("empty inventory: %+v", empty)
	}
}

func TestLuksCipher(t *testing.T) {
	cases := []struct {
		spec             string
		bits             uint32
		alg, param, mode string
	}{
		{"aes-xts-plain64", 512, "aes", "256", "xts"},
		{"aes-xts-plain64", 256, "aes", "128", "xts"},
		{"aes-cbc-essiv:sha256", 256, "aes", "256", "cbc"},
		{"serpent-xts-plain64", 0, "serpent", "", "xts"},
	}
	for _, tc := range cases {
		alg, param, mode := luksCipher(tc.spec, tc.bits)
		if alg != tc.alg || param != tc.param || mode != tc.mode {
			t.Errorf("luksCipher(%q, %d) = %s %s %s", tc.spec, tc.bits, alg, param, mode)
		}
	}
}

func TestDiskEncryptionAssets(t *testing.T) {
	inv := &NodeInventory{Assets: DiskEncryptionAssets(&DiskEncryptionFacts{
		Volumes: []DiskEncryptionVol{{
			Mapping: "luks-1", Mountpoints: []string{"/"}, IsSystem: true, LUKSVersion: 2,
			Cipher: "aes-xts-plain64", KeyBits: 512, KDFs: []string{"argon2id"},
		}},
		UnencryptedMounts: []string{"/boot"},
	})}
	inv.Finish()
	if len(inv.Assets) != 3 || inv.Counts["pq"] != 1 || inv.Counts["info"] != 1 || inv.Counts["legacy"] != 1 {
		t.Fatalf("assets %+v counts %v", inv.Assets, inv.Counts)
	}
	if inv.Assets[0].Source != "/" || inv.Assets[0].Attrs["system"] != "true" {
		t.Fatalf("volume asset %+v", inv.Assets[0])
	}
}

func TestConnectionAssets(t *testing.T) {
	cases := []struct {
		group, key           string
		kexStatus, sigStatus string
	}{
		{"SecP384r1MLKEM1024", "ML-DSA-87", StatusPQ, StatusPQ},
		{"X25519MLKEM768", "ECDSA P-384", StatusPQ, StatusInterim},
		{"X25519", "ECDSA P-256", StatusVulnerable, StatusVulnerable},
		{"CurveP384", "RSA 2048", StatusInterim, StatusVulnerable},
	}
	for _, tc := range cases {
		inv := &NodeInventory{Assets: ConnectionAssets("TLS 1.3", tc.group, tc.key)}
		inv.Finish()
		if len(inv.Assets) != 2 || inv.Assets[0].Status != tc.kexStatus || inv.Assets[1].Status != tc.sigStatus {
			t.Errorf("%s / %s: %+v", tc.group, tc.key, inv.Assets)
		}
	}
	if got := ConnectionAssets("", "", ""); len(got) != 0 {
		t.Fatalf("assets for a node that never connected: %+v", got)
	}
}

func TestNewFleet(t *testing.T) {
	node := func(name string, assets ...Asset) NodeInventory {
		inv := NodeInventory{NodeID: name, Assets: assets}
		inv.Finish()
		return inv
	}
	rsa := Asset{Category: "ssh", Component: "sshd", Usage: "signature", Algorithm: "rsa", Parameter: "2048"}
	dsa := Asset{Category: "ssh", Component: "sshd", Usage: "signature", Algorithm: "dsa", Parameter: "1024"}
	f := NewFleet([]NodeInventory{node("a", rsa, rsa, dsa), node("b", rsa), node("c")})
	if f.NodesByWorst["legacy"] != 1 || f.NodesByWorst["vulnerable"] != 1 || f.NodesByWorst[StatusNotReported] != 1 {
		t.Fatalf("nodes by worst %v", f.NodesByWorst)
	}
	if len(f.Findings) != 2 || f.Findings[0].Algorithm != "dsa" {
		t.Fatalf("findings %+v", f.Findings)
	}
	if r := f.Findings[1]; r.Nodes != 2 || r.Assets != 3 || r.Status != "vulnerable" {
		t.Fatalf("rsa finding %+v", r)
	}
	if f.AssetsByStatus["vulnerable"] != 3 {
		t.Fatalf("assets by status %v", f.AssetsByStatus)
	}
}

func TestFleetFilter(t *testing.T) {
	node := func(name string, groups []string, assets ...Asset) NodeInventory {
		n := NodeInventory{NodeID: name, NodeName: name, NodeGroups: groups, Assets: assets}
		n.Finish()
		return n
	}
	exposed := Asset{Category: "ssh", Component: "sshd", Usage: "key_establishment", Algorithm: "x25519", Parameter: "X25519",
		Attrs: map[string]string{"network_exposed": "true"}}
	local := Asset{Category: "ssh", Component: "sshd", Usage: "signature", Algorithm: "mldsa", Parameter: "ML-DSA-87"}
	fleet := NewFleet([]NodeInventory{
		node("a", []string{"Lab", "Office"}, exposed, local),
		node("b", []string{"Office"}, local),
		node("c", nil, exposed),
	})
	if got := strings.Join(fleet.NodeGroups, ","); got != "Lab,Office" {
		t.Fatalf("node groups %q", got)
	}
	if fleet.Filter("", "") != fleet {
		t.Error("no filter must return the fleet itself")
	}

	office := fleet.Filter("Office", "")
	if len(office.Nodes) != 2 || len(office.Findings) != 2 || strings.Join(office.NodeGroups, ",") != "Lab,Office" {
		t.Errorf("group filter: %d nodes, %d findings, groups %v", len(office.Nodes), len(office.Findings), office.NodeGroups)
	}

	net := fleet.Filter("", "network_exposed")
	if len(net.Nodes) != 2 || len(net.Findings) != 1 || net.Findings[0].Nodes != 2 || net.NodesByWorst[StatusVulnerable] != 2 {
		t.Errorf("flag filter: %+v", net)
	}
	if len(fleet.Nodes[0].Assets) != 2 || fleet.Nodes[0].Counts[StatusPQ] != 1 {
		t.Error("filtering changed the fleet it was called on")
	}

	both := fleet.Filter("Lab", "network_exposed")
	if len(both.Nodes) != 1 || both.Nodes[0].NodeID != "a" || len(both.Nodes[0].Assets) != 1 {
		t.Errorf("both filters: %+v", both.Nodes)
	}
}
