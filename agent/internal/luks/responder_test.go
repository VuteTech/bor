// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

type fakeResponder struct {
	url, thp string
	adv      []byte
	err      error
}

func (f *fakeResponder) GetTangBinding(context.Context) (url, thumbprint string, advertisement []byte, err error) {
	return f.url, f.thp, f.adv, f.err
}

func TestResolveResponder(t *testing.T) {
	cfg := &Config{StateFile: filepath.Join(t.TempDir(), "state.json")}
	external := &pb.TangServer{Url: "http://tang1.corp", Thumbprint: "ext"}
	pol := &pb.DiskEncryptionPolicy{Tang: &pb.TangProtector{Enabled: true, BorResponder: true, Servers: []*pb.TangServer{external}}}
	ctx := context.Background()

	// Nothing known and the server unreachable: no enforcement.
	if _, err := ResolveResponder(ctx, cfg, &fakeResponder{err: errors.New("down")}, pol); err == nil {
		t.Fatal("resolved without a binding")
	}

	live := &fakeResponder{url: "http://bor.corp:8445", thp: "sig", adv: []byte(`{"payload":"e30","signatures":[]}`)}
	got, err := ResolveResponder(ctx, cfg, live, pol)
	if err != nil {
		t.Fatal(err)
	}
	servers := got.GetTang().GetServers()
	if len(servers) != 2 || servers[1].GetUrl() != live.url || servers[1].GetThumbprint() != "sig" || len(servers[1].GetAdvertisement()) == 0 {
		t.Fatalf("servers = %v", servers)
	}
	if len(pol.GetTang().GetServers()) != 1 {
		t.Error("the cached policy was modified")
	}
	pin, pinCfg, err := tangPinConfig(servers, 1)
	if err != nil || pin != "sss" {
		t.Fatalf("pin = %s, %v", pin, err)
	}
	if !strings.Contains(pinCfg, `"adv":{"payload":"e30","signatures":[]}`) || strings.Count(pinCfg, `"adv"`) != 1 {
		t.Errorf("pin config = %s", pinCfg)
	}

	// The server is unreachable later: the remembered binding, no advertisement.
	got, err = ResolveResponder(ctx, cfg, &fakeResponder{err: errors.New("down")}, pol)
	if err != nil {
		t.Fatal(err)
	}
	last := got.GetTang().GetServers()[1]
	if last.GetUrl() != live.url || last.GetThumbprint() != "sig" || len(last.GetAdvertisement()) != 0 {
		t.Errorf("remembered entry = %v", last)
	}

	// The responder listed as an external server as well is refused.
	dup := &pb.DiskEncryptionPolicy{Tang: &pb.TangProtector{Enabled: true, BorResponder: true,
		Servers: []*pb.TangServer{{Url: "http://bor.corp:8445/", Thumbprint: "x"}}}}
	if _, err := ResolveResponder(ctx, cfg, live, dup); err == nil {
		t.Error("duplicate responder entry accepted")
	}

	// A policy without the responder is left alone.
	plain := &pb.DiskEncryptionPolicy{Tang: &pb.TangProtector{Enabled: true, Servers: []*pb.TangServer{external}}}
	if got, err := ResolveResponder(ctx, cfg, live, plain); err != nil || got != plain {
		t.Errorf("plain policy changed: %v %v", got, err)
	}
}

func TestTangServersMatchExchangeKey(t *testing.T) {
	key := func(x string) string {
		return `{"kty":"EC","crv":"P-521","x":"` + x + `","y":"eQ","alg":"ECMR","key_ops":["deriveKey"]}`
	}
	adv := func(x string) []byte { return []byte(`{"keys":[` + key(x) + `]}`) }
	bound := advExchangeThumbprints(adv("b2xk"))
	if len(bound) != 1 {
		t.Fatalf("exchange thumbprints = %v", bound)
	}
	slot := &Keyslot{TangURLs: []string{"http://bor.corp:8445"}, TangSigningThumbprints: []string{"sig"}, TangExchangeThumbprints: bound}
	server := func(a []byte) []*pb.TangServer {
		return []*pb.TangServer{{Url: "http://bor.corp:8445", Thumbprint: "sig", Advertisement: a}}
	}
	if !tangServersMatch(slot, server(adv("b2xk"))) {
		t.Error("binding to the current key reported stale")
	}
	if tangServersMatch(slot, server(adv("bmV3"))) {
		t.Error("binding to an earlier key reported current")
	}
	if !tangServersMatch(slot, server(nil)) {
		t.Error("without an advertisement the exchange key must not be compared")
	}
}
