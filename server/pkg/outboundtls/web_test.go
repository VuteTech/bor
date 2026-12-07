// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package outboundtls

import (
	"crypto/tls"
	"testing"
)

func TestWebHandshakes(t *testing.T) {
	w := &WebHandshakes{counts: map[[2]string]uint64{}}
	for _, s := range []tls.ConnectionState{
		{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768},
		{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768},
		{Version: tls.VersionTLS13, CurveID: tls.CurveP384},
		{Version: tls.VersionTLS12},
	} {
		if version, _ := w.Observe(&s); version == "" {
			t.Fatal("no version label")
		}
	}
	want := []WebCount{
		{TLSVersion: "TLS 1.3", Group: "X25519MLKEM768", Connections: 2},
		{TLSVersion: "TLS 1.2", Group: "", Connections: 1},
		{TLSVersion: "TLS 1.3", Group: "CurveP384", Connections: 1},
	}
	got := w.Snapshot()
	if len(got) != len(want) {
		t.Fatalf("snapshot %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}
