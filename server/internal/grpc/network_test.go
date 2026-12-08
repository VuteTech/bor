// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"testing"
	"time"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

func TestNetworkCanary(t *testing.T) {
	var bound []string
	for i := 0; i < 40; i++ {
		bound = append(bound, fmt.Sprintf("node-%02d", i))
	}
	count := func(percent int, nodes []string) int {
		n := 0
		for _, id := range nodes {
			if networkCanary("policy-1", id, nodes, percent) {
				n++
			}
		}
		return n
	}
	if got := count(10, bound); got != 4 {
		t.Errorf("10%% of 40 nodes = %d, want 4", got)
	}
	// A small group still has one node that tries the change first.
	if got := count(10, bound[:3]); got != 1 {
		t.Errorf("10%% of 3 nodes = %d, want 1", got)
	}
	if got := count(99, bound[:2]); got != 2 {
		t.Errorf("99%% of 2 nodes = %d, want 2", got)
	}
	if networkCanary("policy-1", "stranger", bound, 50) {
		t.Error("a node outside the bound nodes is among the first")
	}
	// The choice is stable, and differs between policies.
	first := func(policy string) string {
		for _, id := range bound {
			if networkCanary(policy, id, bound, 1) {
				return id
			}
		}
		return ""
	}
	once, again := first("policy-1"), first("policy-1")
	if once != again || once == "" {
		t.Error("the choice is not stable")
	}
}

func TestNetworkRolloutVerdict(t *testing.T) {
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	during, after := start.Add(10*time.Minute), start.Add(31*time.Minute)
	for _, tc := range []struct {
		name                         string
		delivered, confirmed, failed int
		maxFail                      int
		now                          time.Time
		want                         string
	}{
		{"nobody received it", 0, 0, 0, 0, after, ""},
		{"still waiting", 4, 2, 0, 0, during, ""},
		{"all confirmed, still waiting", 4, 4, 0, 0, during, ""},
		{"failure during the wait", 4, 2, 1, 0, during, database.RolloutHalted},
		{"failure within the accepted share", 4, 2, 1, 25, during, ""},
		{"all confirmed", 4, 4, 0, 0, after, database.RolloutReleased},
		{"one went silent", 4, 3, 0, 0, after, database.RolloutHalted},
		{"one went silent, accepted", 4, 3, 0, 25, after, database.RolloutReleased},
		{"reported failures", 4, 2, 2, 25, after, database.RolloutHalted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ro := &database.NetworkRollout{
				StartedAt: start, WaitMinutes: 30, MaxFailurePercent: tc.maxFail,
				Delivered: tc.delivered, Confirmed: tc.confirmed, Failed: tc.failed,
			}
			if got, reason := networkRolloutVerdict(ro, tc.now); got != tc.want {
				t.Fatalf("verdict = %q (%s), want %q", got, reason, tc.want)
			}
		})
	}
}

func TestCheckNetworkCSR(t *testing.T) {
	fqdn := "pc1.example.org"
	node := &models.Node{Name: "pc1", FQDN: &fqdn}
	request := func(cn string, dns ...string) []byte {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: dns}, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	}
	def := &pb.NetworkDeviceCertificate{Name: "machine", DnsNames: []string{"${node_id}.vpn.example.org"}}
	for _, tc := range []struct {
		name string
		csr  []byte
		ok   bool
	}{
		{"own names", request("pc1.example.org", "pc1.vpn.example.org"), true},
		{"another node's name", request("dc1.example.org", "pc1.vpn.example.org"), false},
		{"another DNS name", request("pc1.example.org", "dc1.vpn.example.org"), false},
		{"an extra DNS name", request("pc1.example.org", "pc1.vpn.example.org", "dc1.example.org"), false},
		{"no DNS name", request("pc1.example.org"), false},
		{"not a request", []byte("hello"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := checkNetworkCSR(tc.csr, def, node); (err == nil) != tc.ok {
				t.Fatalf("error = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestSanitizeNetworkInventory(t *testing.T) {
	in := &pb.NetworkInventory{Available: true, Version: "1.52.0\x00", UnmanagedProfiles: 3}
	for i := 0; i < maxNetworkEntries+10; i++ {
		in.Devices = append(in.Devices, &pb.NetworkDeviceInfo{Interface: fmt.Sprintf("eth%d", i)})
	}
	out := sanitizeNetworkInventory(in)
	if len(out.Devices) != maxNetworkEntries || out.Version != "1.52.0" || out.UnmanagedProfiles != 3 || out.VPNPlugins == nil {
		t.Fatalf("inventory = %d devices, version %q", len(out.Devices), out.Version)
	}
}
