// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policysecret

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/VuteTech/Bor/server/internal/secrets"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// fakeSealer reverses the text, so a sealed value never contains the
// secret, and checks the associated data.
type fakeSealer struct{ configured bool }

func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

func (f fakeSealer) Configured() bool { return f.configured }

func (f fakeSealer) Seal(plaintext []byte, volumeID, luksUUID, _ string) (wrapped, ciphertext []byte, kekID string, err error) {
	return []byte(volumeID + "|" + luksUUID), reverse(plaintext), "kek-1", nil
}

func (f fakeSealer) Open(wrapped, ciphertext []byte, kekID, volumeID, luksUUID, _ string) ([]byte, error) {
	if kekID != "kek-1" || string(wrapped) != volumeID+"|"+luksUUID {
		return nil, errors.New("wrong key or associated data")
	}
	return reverse(ciphertext), nil
}

const networkContent = `{"connections":[
 {"name":"Guest","kind":"NETWORK_CONNECTION_KIND_WIFI","wifi":{"ssid":"Guest","security":"NETWORK_WIFI_SECURITY_SAE","psk":"correct horse"}},
 {"name":"Corp","kind":"NETWORK_CONNECTION_KIND_WIFI","wifi":{"ssid":"Corp","security":"NETWORK_WIFI_SECURITY_WPA_EAP"},
  "ieee8021x":{"eap":"NETWORK_EAP_METHOD_PEAP","identity":"svc","passwordSource":"NETWORK_SECRET_SOURCE_POLICY","password":"s3cret"}}]}`

func TestSealOpenStrip(t *testing.T) {
	SetSealer(fakeSealer{configured: true})
	t.Cleanup(func() { SetSealer(nil) })

	sealed, err := SealContent(context.Background(), "Network", "p", networkContent)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "correct horse") || strings.Contains(sealed, "s3cret") {
		t.Fatalf("a secret is still readable:\n%s", sealed)
	}
	if strings.Count(sealed, Prefix) != 2 {
		t.Fatalf("expected two sealed values:\n%s", sealed)
	}

	// Sealing again leaves sealed values alone.
	again, err := SealContent(context.Background(), "Network", "p", sealed)
	if err != nil || again != sealed {
		t.Fatalf("second seal changed the content: %v", err)
	}

	var pol pb.NetworkPolicy
	if err := protojson.Unmarshal([]byte(sealed), &pol); err != nil {
		t.Fatal(err)
	}
	if err := OpenNetwork(&pol); err != nil {
		t.Fatal(err)
	}
	if pol.GetConnections()[0].GetWifi().GetPsk() != "correct horse" || pol.GetConnections()[1].GetIeee8021X().GetPassword() != "s3cret" {
		t.Fatal("secrets were not restored")
	}

	for _, content := range []string{networkContent, sealed} {
		stripped, err := StripContent("Network", content)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(stripped, "correct horse") || strings.Contains(stripped, Prefix) || strings.Contains(stripped, "s3cret") {
			t.Fatalf("stripped content still holds a secret:\n%s", stripped)
		}
	}
}

func TestSealWithoutKey(t *testing.T) {
	for name, s := range map[string]Sealer{"no sealer": nil, "not configured": fakeSealer{}} {
		t.Run(name, func(t *testing.T) {
			SetSealer(s)
			t.Cleanup(func() { SetSealer(nil) })
			if _, err := SealContent(context.Background(), "Network", "p", networkContent); !errors.Is(err, ErrNoKey) {
				t.Fatalf("error = %v, want ErrNoKey", err)
			}
			// Content without secrets needs no key.
			const plain = `{"connections":[{"name":"Open","kind":"NETWORK_CONNECTION_KIND_WIFI","wifi":{"ssid":"Open"}}]}`
			if got, err := SealContent(context.Background(), "Network", "p", plain); err != nil || got != plain {
				t.Fatalf("content without secrets: %q, %v", got, err)
			}
		})
	}
}

func TestOtherTypesAreUntouched(t *testing.T) {
	SetSealer(nil)
	const content = `{"password":"not ours"}`
	if got, err := SealContent(context.Background(), "Firefox", "p", content); err != nil || got != content {
		t.Fatalf("SealContent = %q, %v", got, err)
	}
	if got, err := StripContent("Firefox", content); err != nil || got != content {
		t.Fatalf("StripContent = %q, %v", got, err)
	}
	if _, err := SealContent(context.Background(), "Network", "p", "{broken"); err == nil {
		t.Fatal("invalid network content was accepted")
	}
}

func TestOpenRejectsMalformed(t *testing.T) {
	SetSealer(fakeSealer{configured: true})
	t.Cleanup(func() { SetSealer(nil) })
	pol := &pb.NetworkPolicy{Connections: []*pb.NetworkConnection{{Wifi: &pb.NetworkWifi{Psk: Prefix + "only-one-part"}}}}
	if err := OpenNetwork(pol); err == nil {
		t.Fatal("a malformed sealed value was accepted")
	}
}

const networkVPNContent = `{"connections":[
 {"name":"wg","kind":"NETWORK_CONNECTION_KIND_WIREGUARD","wireguard":{"keySource":"NETWORK_WIREGUARD_KEY_SOURCE_POLICY","privateKey":"wg-private",
   "peers":[{"publicKey":"pub","presharedKey":"wg-shared"}]}},
 {"name":"ovpn","kind":"NETWORK_CONNECTION_KIND_VPN","vpn":{"type":"NETWORK_VPN_TYPE_OPENVPN","password":"vpn-pass","psk":"vpn-psk",
   "privateKeyPassword":"key-pass","tlsAuthKey":"ta-key","tlsCryptKey":"tc-key"}},
 {"name":"ms","kind":"NETWORK_CONNECTION_KIND_MACSEC","macsec":{"cak":"macsec-cak","ckn":"abcd"}}],
 "deviceCertificates":[{"name":"m","estPassword":"est-pass","scepChallenge":"scep-pass"}]}`

func TestSealNetworkVPNSecrets(t *testing.T) {
	SetSealer(fakeSealer{configured: true})
	t.Cleanup(func() { SetSealer(nil) })
	plainValues := []string{"wg-private", "wg-shared", "vpn-pass", "vpn-psk", "key-pass", "ta-key", "tc-key", "macsec-cak", "est-pass", "scep-pass"}

	sealed, err := SealContent(context.Background(), "Network", "p", networkVPNContent)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range plainValues {
		if strings.Contains(sealed, s) {
			t.Errorf("%s is still readable", s)
		}
	}
	if n := strings.Count(sealed, Prefix); n != len(plainValues) {
		t.Fatalf("sealed %d values, want %d", n, len(plainValues))
	}
	var pol pb.NetworkPolicy
	if err = protojson.Unmarshal([]byte(sealed), &pol); err != nil {
		t.Fatal(err)
	}
	if err = OpenNetwork(&pol); err != nil {
		t.Fatal(err)
	}
	opened, err := protojson.Marshal(&pol)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range plainValues {
		if !strings.Contains(string(opened), s) {
			t.Errorf("%s was not restored", s)
		}
	}
	stripped, err := StripContent("Network", sealed)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stripped, Prefix) {
		t.Fatalf("stripped content still holds a secret:\n%s", stripped)
	}
}

// fakeManager stands in for the secrets manager.
type fakeManager struct {
	created map[string]string // id -> name
	values  map[string]string
	refuse  bool
}

func (m *fakeManager) CreateForReferrer(_ context.Context, name, _ string, v secrets.Value) (string, error) {
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", len(m.created)+1)
	m.created[id] = name
	m.values[id] = v.RevealString()
	return id, nil
}

func (m *fakeManager) CheckContentRefs(_ context.Context, content string) error {
	for _, id := range secrets.FindRefs(content) {
		if _, ok := m.created[id]; !ok || m.refuse {
			return errors.New("the policy refers to a secret that does not exist")
		}
	}
	return nil
}

func withManager(t *testing.T) *fakeManager {
	t.Helper()
	m := &fakeManager{created: map[string]string{}, values: map[string]string{}}
	SetManager(m)
	t.Cleanup(func() { SetManager(nil) })
	return m
}

func TestSealContentStoresSecretsInTheManager(t *testing.T) {
	m := withManager(t)
	stored, err := SealContent(context.Background(), "Network", "Office", networkContent)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.created) == 0 {
		t.Fatal("no secret was created")
	}
	for id, name := range m.created {
		if !strings.HasPrefix(name, "Office: ") {
			t.Errorf("secret name %q", name)
		}
		if strings.Contains(stored, m.values[id]) {
			t.Errorf("the stored content holds the value of %q", name)
		}
		if !strings.Contains(stored, secrets.Ref(id)) {
			t.Errorf("the stored content has no reference to %q", name)
		}
	}
	if strings.Contains(stored, Prefix) {
		t.Error("a value was sealed in place although the manager is there")
	}
	// Saving again creates nothing new.
	n := len(m.created)
	again, err := SealContent(context.Background(), "Network", "Office", stored)
	if err != nil || again != stored || len(m.created) != n {
		t.Errorf("second save: %v, %d new secrets", err, len(m.created)-n)
	}
	// References the author may not use are refused, in any policy type.
	m.refuse = true
	if _, err = SealContent(context.Background(), "Network", "Office", stored); err == nil {
		t.Error("a refused reference was saved")
	}
	if _, err = SealContent(context.Background(), "Chrome", "C", `{"CloudManagementEnrollmentToken":"`+secrets.Ref("00000000-0000-4000-8000-000000000001")+`"}`); err == nil {
		t.Error("a refused reference was saved in another policy type")
	}
	m.refuse = false
	// Something that only looks like a reference is not stored as a value.
	broken := strings.Replace(stored, secrets.RefPrefix, secrets.RefPrefix+"x", 1)
	if _, err = SealContent(context.Background(), "Network", "Office", broken); err == nil {
		t.Error("a malformed reference was accepted")
	}
	generic, gerr := StripContent("Chrome", `{"Token":"`+secrets.Ref("00000000-0000-4000-8000-000000000001")+`","Other":"x"}`)
	if gerr != nil || strings.Contains(generic, secrets.RefPrefix) || !strings.Contains(generic, `"Other"`) {
		t.Errorf("export of another policy type: %v %s", gerr, generic)
	}
	// Exports carry neither values nor references.
	stripped, err := StripContent("Network", stored)
	if err != nil || strings.Contains(stripped, secrets.RefPrefix) {
		t.Errorf("export: %v %s", err, stripped)
	}
}

func TestMigrateContent(t *testing.T) {
	SetSealer(fakeSealer{configured: true})
	t.Cleanup(func() { SetSealer(nil) })
	sealed, err := SealContent(context.Background(), "Network", "Old", networkContent)
	if err != nil || !strings.Contains(sealed, Prefix) {
		t.Fatalf("sealing in place: %v", err)
	}
	if _, changed, merr := MigrateContent(context.Background(), "Network", "Old", sealed); merr != nil || changed {
		t.Errorf("without a manager nothing moves: %v", merr)
	}
	m := withManager(t)
	migrated, changed, err := MigrateContent(context.Background(), "Network", "Old", sealed)
	if err != nil || !changed {
		t.Fatalf("migrate: %v", err)
	}
	if strings.Contains(migrated, Prefix) || len(secrets.FindRefs(migrated)) != len(m.created) || len(m.created) == 0 {
		t.Errorf("migrated content: %s", migrated)
	}
	// The values survived the move.
	var pol pb.NetworkPolicy
	if err = protojson.Unmarshal([]byte(networkContent), &pol); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, f := range networkSecrets(&pol) {
		if *f != "" {
			want[*f] = true
		}
	}
	for _, v := range m.values {
		if !want[v] {
			t.Errorf("a migrated secret has an unexpected value")
		}
	}
	if _, changed, _ = MigrateContent(context.Background(), "Network", "Old", migrated); changed {
		t.Error("a second migration changed the content")
	}
}
