// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinventory

import "testing"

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
