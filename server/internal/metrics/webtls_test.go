// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package metrics

import (
	"crypto/tls"
	"testing"

	"github.com/VuteTech/Bor/server/pkg/cryptoinventory"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestWebTLSHandshakes(t *testing.T) {
	w := NewWebTLSHandshakes()
	for _, s := range []tls.ConnectionState{
		{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768},
		{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768},
		{Version: tls.VersionTLS13, CurveID: tls.CurveP384},
		{Version: tls.VersionTLS12},
	} {
		w.Observe(s)
	}
	if got := testutil.ToFloat64(w.WithLabelValues("TLS 1.3", "X25519MLKEM768")); got != 2 {
		t.Errorf("metric for the hybrid group = %v, want 2", got)
	}
	want := []cryptoinventory.WebTLSCount{
		{TLSVersion: "TLS 1.3", Group: "X25519MLKEM768", Status: cryptoinventory.StatusPQ, Connections: 2},
		{TLSVersion: "TLS 1.2", Group: "", Status: cryptoinventory.StatusUnknown, Connections: 1},
		{TLSVersion: "TLS 1.3", Group: "CurveP384", Status: cryptoinventory.StatusInterim, Connections: 1},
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
