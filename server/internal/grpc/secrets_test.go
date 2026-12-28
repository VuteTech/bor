// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/secrets"
	"github.com/VuteTech/Bor/server/internal/secrets/secretstest"
)

func networkPolicyWith(ref string) *models.Policy {
	return &models.Policy{
		ID: "p1", Name: "Wi-Fi", Type: "Network", State: models.PolicyStateReleased, Version: 3,
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
		Content: `{"connections":[{"name":"Office","kind":"NETWORK_CONNECTION_KIND_WIFI","wifi":{"ssid":"Office","security":"NETWORK_WIFI_SECURITY_SAE","psk":"` + ref + `"}}]}`,
	}
}

func TestResolveSecretsPerNode(t *testing.T) {
	const marker = "DELIVERY-CANARY-psk"
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	st, _ := secretstest.NewStore(t)
	ctx := context.Background()
	rec, err := st.Create(ctx, secrets.System("t"), &secrets.CreateInput{Name: "psk", Value: secrets.NewValue(marker), Scoped: true, GroupIDs: []string{"berlin"}})
	if err != nil {
		t.Fatal(err)
	}
	srv := (&PolicyServer{}).WithSecrets(st)
	stored := networkPolicyWith(secrets.Ref(rec.ID))

	// A node of the group gets the value, in both forms of the content.
	pol := modelToProto(stored)
	srv.resolveSecrets(ctx, &models.Node{ID: "n1", NodeGroupIDs: []string{"berlin"}}, pol)
	if got := pol.GetNetworkPolicy().GetConnections()[0].GetWifi().GetPsk(); got != marker {
		t.Errorf("typed psk = %q", got)
	}
	if !strings.Contains(pol.GetContent(), marker) || strings.Contains(pol.GetContent(), secrets.RefPrefix) {
		t.Errorf("content = %s", pol.GetContent())
	}
	if pol.GetVersion() != 3 {
		t.Error("resolving changed the version")
	}

	// A node of another group gets the policy without content, and no
	// reference either.
	for _, node := range []*models.Node{{ID: "n2", NodeGroupIDs: []string{"paris"}}, {ID: "n3"}} {
		pol = modelToProto(stored)
		srv.resolveSecrets(ctx, node, pol)
		if pol.GetTypedContent() != nil || pol.GetContent() != "" {
			t.Errorf("node %s got content: %s", node.ID, pol.GetContent())
		}
	}
	// So does every node when the secret is gone or no manager is there.
	pol = modelToProto(networkPolicyWith(secrets.Ref("11111111-1111-4111-8111-111111111111")))
	srv.resolveSecrets(ctx, &models.Node{ID: "n1", NodeGroupIDs: []string{"berlin"}}, pol)
	if pol.GetTypedContent() != nil || pol.GetContent() != "" {
		t.Error("a policy with a missing secret kept its content")
	}
	pol = modelToProto(stored)
	(&PolicyServer{}).resolveSecrets(ctx, &models.Node{ID: "n1", NodeGroupIDs: []string{"berlin"}}, pol)
	if pol.GetTypedContent() != nil || pol.GetContent() != "" {
		t.Error("without a secrets manager the reference was delivered")
	}

	// A policy without references is left alone.
	plain := modelToProto(&models.Policy{ID: "p2", Type: "Firefox", Content: `{"DisableTelemetry":true}`, CreatedAt: time.Now(), UpdatedAt: time.Now()})
	srv.resolveSecrets(ctx, &models.Node{ID: "n2"}, plain)
	if plain.GetContent() != `{"DisableTelemetry":true}` || plain.GetFirefoxPolicy() == nil {
		t.Error("a policy without secrets changed")
	}

	// The calls outside the stream never carry a secret.
	pol = withoutSecrets(modelToProto(stored))
	if got := pol.GetNetworkPolicy().GetConnections()[0].GetWifi().GetPsk(); got != "" {
		t.Errorf("GetPolicy carries psk %q", got)
	}
	if strings.Contains(pol.GetContent(), secrets.RefPrefix) || strings.Contains(pol.GetContent(), marker) {
		t.Errorf("GetPolicy content = %s", pol.GetContent())
	}
	generic := withoutSecrets(modelToProto(&models.Policy{ID: "p3", Type: "Chrome", Content: `{"CloudManagementEnrollmentToken":"` + secrets.Ref(rec.ID) + `"}`, CreatedAt: time.Now(), UpdatedAt: time.Now()}))
	if strings.Contains(generic.GetContent(), secrets.RefPrefix) {
		t.Errorf("GetPolicy content = %s", generic.GetContent())
	}

	if strings.Contains(logs.String(), marker) {
		t.Error("the value appears in the log")
	}
	if !strings.Contains(logs.String(), "without content") {
		t.Error("a withheld policy was not logged")
	}
}

// downResolver stands in for an external secret store that does not
// answer.
type downResolver struct{}

func (downResolver) ResolveForMember(context.Context, string, []string) (secrets.Value, error) {
	return secrets.Value{}, secrets.ErrVaultUnavailable
}

func TestSecretOutageIsRetried(t *testing.T) {
	old := secretRetryDelay
	secretRetryDelay = 20 * time.Millisecond
	t.Cleanup(func() { secretRetryDelay = old })

	hub := NewPolicyHub()
	events, cancel := hub.Subscribe(context.Background(), "n1")
	defer cancel()
	srv := (&PolicyServer{hub: hub}).WithSecrets(downResolver{})
	node := &models.Node{ID: "n1", NodeGroupIDs: []string{"berlin"}}
	for i := 0; i < 3; i++ {
		pol := modelToProto(networkPolicyWith(secrets.Ref("11111111-1111-4111-8111-111111111111")))
		srv.resolveSecrets(context.Background(), node, pol)
		if pol.GetContent() != "" {
			t.Fatal("content was delivered during the outage")
		}
	}
	select {
	case ev := <-events:
		if !IsResyncSignal(ev.update) || len(ev.affectedGroupIDs) != 1 || ev.affectedGroupIDs[0] != "berlin" {
			t.Errorf("event = %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the nodes were not told to fetch their policies again")
	}
	// One retry for the three failures.
	select {
	case ev := <-events:
		t.Errorf("a second retry was published: %+v", ev)
	case <-time.After(100 * time.Millisecond):
	}
}

// A secret must not bring into a policy what the checks of the policy
// type refuse as text.
func TestResolveSecretsChecksValues(t *testing.T) {
	const marker = "VALUE-CANARY"
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	st, _ := secretstest.NewStore(t)
	ctx := context.Background()
	srv := (&PolicyServer{}).WithSecrets(st)
	node := &models.Node{ID: "n1"}

	tests := []struct {
		name  string
		typ   string
		value string
		// content gets the reference for %s.
		content string
		ok      bool
	}{
		{"firefox https address", "Firefox", "https://example.org/?t=" + marker, `{"Homepage":{"URL":%q}}`, true},
		{"firefox javascript address", "Firefox", "javascript:alert('" + marker + "')", `{"Homepage":{"URL":%q}}`, false},
		{"firefox file address", "Firefox", "file:///etc/" + marker, `{"Homepage":{"URL":%q}}`, false},
		{"firefox malformed address", "Firefox", "https://" + marker + "/%%zz", `{"Homepage":{"URL":%q}}`, false},
		{"firefox resolver address", "Firefox", "ftp://" + marker, `{"DNSOverHTTPS":{"Enabled":true,"ProviderURL":%q}}`, false},
		{"thunderbird resolver address", "Thunderbird", "data:" + marker, `{"DNSOverHTTPS":{"Enabled":true,"ProviderURL":%q}}`, false},
		{"chrome token", "Chrome", marker, `{"CloudManagementEnrollmentToken":%q}`, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			rec, err := st.Create(ctx, secrets.System("t"), &secrets.CreateInput{Name: tc.name, Value: secrets.NewValue(tc.value)})
			if err != nil {
				t.Fatal(err)
			}
			pol := modelToProto(&models.Policy{ID: "p1", Type: tc.typ, Version: 1, Content: fmt.Sprintf(tc.content, secrets.Ref(rec.ID))})
			srv.resolveSecrets(ctx, node, pol)
			if tc.ok {
				if !strings.Contains(pol.GetContent(), marker) {
					t.Fatalf("the value was not delivered: %q\n%s", pol.GetContent(), logs.String())
				}
				return
			}
			if pol.GetContent() != "" || pol.GetTypedContent() != nil {
				t.Fatalf("a refused value was delivered: %s", pol.GetContent())
			}
			if !strings.Contains(logs.String(), "does not pass the checks") {
				t.Errorf("the log does not say why: %s", logs.String())
			}
			if strings.Contains(logs.String(), marker) {
				t.Errorf("the log quotes the value: %s", logs.String())
			}
		})
	}
}
