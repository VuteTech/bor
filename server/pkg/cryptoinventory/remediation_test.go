// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinventory

import "testing"

func TestRemediationFor(t *testing.T) {
	cases := []struct {
		name string
		f    Finding
		want string // "Type action", "" for none
	}{
		{"crypto policy", Finding{Category: "system_policy", Component: "crypto-policies", Usage: "policy", Status: StatusVulnerable}, "CryptoPolicy set"},
		{"post-quantum crypto policy", Finding{Category: "system_policy", Component: "crypto-policies", Usage: "policy", Status: StatusPQ}, ""},
		{"sshd key exchange", Finding{Category: "ssh", Component: "sshd", Usage: "key_establishment", Status: StatusVulnerable}, "SshServer set"},
		{"sshd host key", Finding{Category: "ssh", Component: "sshd", Usage: "signature", Status: StatusInterim}, "SshServer set"},
		{"user keys", Finding{Category: "ssh", Component: "authorized_keys", Usage: "signature", Status: StatusVulnerable}, ""},
		{"firefox hybrid turned off", Finding{Category: "browser", Component: "firefox", Usage: "key_establishment", Status: StatusVulnerable}, "Firefox set"},
		{"old firefox", Finding{Category: "browser", Component: "firefox", Usage: "library", Status: StatusVulnerable}, "Updates update"},
		{"old chrome", Finding{Category: "browser", Component: "chrome", Usage: "library", Status: StatusVulnerable}, "Updates update"},
		{"current chrome", Finding{Category: "browser", Component: "chrome", Usage: "library", Status: StatusPQ}, ""},
		{"browser of unknown version", Finding{Category: "browser", Component: "chrome", Usage: "library", Status: StatusUnknown}, ""},
		{"tang binding", Finding{Category: "disk_encryption", Component: "clevis-tang", Usage: "key_establishment", Status: StatusInterim}, "DiskEncryption set"},
		{"weak cipher", Finding{Category: "disk_encryption", Component: "luks", Usage: "symmetric", Status: StatusVulnerable}, "DiskEncryption require"},
		{"not encrypted", Finding{Category: "disk_encryption", Component: "filesystem", Usage: "symmetric", Status: StatusLegacy}, "DiskEncryption require"},
		{"keyslot kdf", Finding{Category: "disk_encryption", Component: "luks", Usage: "kdf", Status: StatusInfo}, ""},
		{"vpn", Finding{Category: "vpn", Component: "wireguard", Usage: "key_establishment", Status: StatusVulnerable}, ""},
	}
	for _, tc := range cases {
		got := ""
		if r := RemediationFor(&tc.f); r != nil {
			got = r.PolicyType + " " + r.Action
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestTangBindingAsset(t *testing.T) {
	assets := DiskEncryptionAssets(&DiskEncryptionFacts{Volumes: []DiskEncryptionVol{
		{Mapping: "luks-root", Cipher: "aes-xts-plain64", KeyBits: 512, TangServers: 2},
		{Mapping: "luks-data", Cipher: "aes-xts-plain64", KeyBits: 512},
	}})
	var tang []Asset
	for i := range assets {
		if assets[i].Component == "clevis-tang" {
			tang = append(tang, assets[i])
		}
	}
	if len(tang) != 1 || tang[0].Source != "luks-root" || tang[0].Attrs["count"] != "2" {
		t.Fatalf("tang assets %+v", tang)
	}
	if got := Classify(tang[0].Usage, tang[0].Algorithm, tang[0].Parameter); got != StatusInterim {
		t.Errorf("status %s", got)
	}
}
