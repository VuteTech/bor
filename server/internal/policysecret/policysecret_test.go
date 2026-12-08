// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policysecret

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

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

	sealed, err := SealContent("Network", networkContent)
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
	again, err := SealContent("Network", sealed)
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
			if _, err := SealContent("Network", networkContent); !errors.Is(err, ErrNoKey) {
				t.Fatalf("error = %v, want ErrNoKey", err)
			}
			// Content without secrets needs no key.
			const plain = `{"connections":[{"name":"Open","kind":"NETWORK_CONNECTION_KIND_WIFI","wifi":{"ssid":"Open"}}]}`
			if got, err := SealContent("Network", plain); err != nil || got != plain {
				t.Fatalf("content without secrets: %q, %v", got, err)
			}
		})
	}
}

func TestOtherTypesAreUntouched(t *testing.T) {
	SetSealer(nil)
	const content = `{"password":"not ours"}`
	if got, err := SealContent("Firefox", content); err != nil || got != content {
		t.Fatalf("SealContent = %q, %v", got, err)
	}
	if got, err := StripContent("Firefox", content); err != nil || got != content {
		t.Fatalf("StripContent = %q, %v", got, err)
	}
	if _, err := SealContent("Network", "{broken"); err == nil {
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
	secrets := []string{"wg-private", "wg-shared", "vpn-pass", "vpn-psk", "key-pass", "ta-key", "tc-key", "macsec-cak", "est-pass", "scep-pass"}

	sealed, err := SealContent("Network", networkVPNContent)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		if strings.Contains(sealed, s) {
			t.Errorf("%s is still readable", s)
		}
	}
	if n := strings.Count(sealed, Prefix); n != len(secrets) {
		t.Fatalf("sealed %d values, want %d", n, len(secrets))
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
	for _, s := range secrets {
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
