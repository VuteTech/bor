// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// testCert returns a self-signed P-384 certificate in DER form.
func testCert(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pemCert(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// efiList builds one EFI_SIGNATURE_LIST holding a single entry.
func efiList(typ [16]byte, payload []byte) []byte {
	sigSize := 16 + len(payload)
	out := append([]byte{}, typ[:]...)
	out = binary.LittleEndian.AppendUint32(out, uint32(28+sigSize))
	out = binary.LittleEndian.AppendUint32(out, 0)
	out = binary.LittleEndian.AppendUint32(out, uint32(sigSize))
	out = append(out, make([]byte, 16)...) // owner
	return append(out, payload...)
}

func keytabEntry(enctype uint16) []byte {
	str := func(s string) []byte {
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...)
	}
	e := binary.BigEndian.AppendUint16(nil, 2)
	e = append(e, str("EXAMPLE.ORG")...)
	e = append(e, str("host")...)
	e = append(e, str("node.example.org")...)
	e = append(e, 0, 0, 0, 1, 0, 0, 0, 0, 2) // name type, timestamp, key version
	e = binary.BigEndian.AppendUint16(e, enctype)
	e = append(e, str("0123456789abcdef")...) // the key
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(e))), e...)
}

func TestIKEGroups(t *testing.T) {
	cases := []struct{ proposals, want string }{
		{"aes256-sha2_512;dh21", "ecdh/P-521"},
		{"aes_gcm256-sha2_512+sha2_256-dh19+dh20", "ecdh/P-256 ecdh/P-384"},
		{"aes256-sha256-modp2048!", "dh/2048"},
		{"aes256-sha384-ecp384, aes256-sha384-x25519-ke1_mlkem768", "ecdh/P-384 mlkem/x25519-ke1_mlkem768"},
		{"aes256-sha256-curve25519,aes256-sha256-curve25519", "x25519/X25519"},
		{"aes256-sha256-ecp384bp", "ecdh/brainpoolP384r1"},
		{"aes256-sha256", ""},
		{"", ""},
	}
	for _, tc := range cases {
		var got []string
		for _, g := range ikeGroups(tc.proposals) {
			got = append(got, g.alg+"/"+g.param)
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("ikeGroups(%q) = %v, want %s", tc.proposals, got, tc.want)
		}
	}
}

func TestParseIPsecConf(t *testing.T) {
	conns := parseIPsecConf(`config setup
	logfile=/var/log/pluto.log

conn %default
	ike=aes256-sha2;dh20   # inherited

conn office
	left=%defaultroute
conn lab
	ike="aes256-sha1;dh14"
`)
	if len(conns) != 2 || conns[0] != (ipsecConn{"office", "aes256-sha2;dh20"}) || conns[1] != (ipsecConn{"lab", "aes256-sha1;dh14"}) {
		t.Fatalf("got %+v", conns)
	}
}

func TestParseKrb5Enctypes(t *testing.T) {
	got := parseKrb5Enctypes("[libdefaults]\n permitted_enctypes = DEFAULT -des3 +rc4 aes256-cts-hmac-sha384-192\n default_realm = EXAMPLE.ORG\n")
	if len(got) != 2 || got[0].name != "rc4" || got[1].name != "aes256-cts-hmac-sha384-192" {
		t.Fatalf("got %+v", got)
	}
}

func TestKeytabEnctypes(t *testing.T) {
	data := []byte{5, 2}
	data = append(data, keytabEntry(18)...)
	data = append(data, 0xff, 0xff, 0xff, 0xfc, 1, 2, 3, 4) // a deleted entry of four bytes
	data = append(data, keytabEntry(18)...)
	data = append(data, keytabEntry(23)...)
	got := keytabEnctypes(data)
	if len(got) != 2 || got[18] != 2 || got[23] != 1 {
		t.Fatalf("got %v", got)
	}
	if keytabEnctypes([]byte{5, 1, 0}) != nil || len(keytabEnctypes([]byte{5, 2, 0, 0, 0, 9, 1})) != 0 {
		t.Fatal("malformed keytab was read")
	}
}

func TestParseAuthorizedKey(t *testing.T) {
	cases := []struct{ line, alg, param string }{
		{"ssh-ed25519 AAAA user@host", "ed25519", "Ed25519"},
		{`command="/bin/true",no-pty ecdsa-sha2-nistp384 AAAA`, "ecdsa", "P-384"},
		{"sk-ssh-ed25519@openssh.com AAAA", "ed25519", "Ed25519"},
		{rsaSSHKey(4096), "rsa", "4096"},
		{"# ssh-rsa commented out", "", ""},
		{"", "", ""},
	}
	for _, tc := range cases {
		if alg, param := parseAuthorizedKey(tc.line); alg != tc.alg || param != tc.param {
			t.Errorf("parseAuthorizedKey(%.40q) = %s %s, want %s %s", tc.line, alg, param, tc.alg, tc.param)
		}
	}
}

func TestMajorVersion(t *testing.T) {
	for in, want := range map[string]string{"140.0.2-1.fc43": "140", "1:131.0.6778.85-1": "131", "esr": "", "": ""} {
		if got := majorVersion(in); got != want {
			t.Errorf("majorVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCollectMoreFixture(t *testing.T) {
	root := t.TempDir()
	write := func(p string, content []byte) {
		t.Helper()
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	text := func(p, content string) { t.Helper(); write(p, []byte(content)) }
	ca := testCert(t, "Corp Wi-Fi CA")

	text("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbin:x:1:1:bin:/:/sbin/nologin\n")
	text("/root/.ssh/authorized_keys", "ssh-ed25519 AAAA a\n"+rsaSSHKey(2048)+"\n")
	text("/home/alice/.ssh/authorized_keys", "# comment\nssh-ed25519 AAAA b\n")

	nm := nmConnections + "/"
	text(nm+"wg0.nmconnection", "[connection]\nid=wg0\ntype=wireguard\n\n[wireguard-peer.abc=]\npreshared-key=secret\n")
	text(nm+"office.nmconnection", "[connection]\nid=Office\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.libreswan\nike=aes256-sha2;dh20\n")
	text(nm+"ovpn.nmconnection", "[connection]\nid=Remote\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.openvpn\n")
	text(nm+"home.nmconnection", "[connection]\nid=Home\ntype=wifi\n\n[wifi-security]\nkey-mgmt=wpa-psk\npsk=secret\n")
	text(nm+"flat.nmconnection", "[connection]\nid=Flat\ntype=wifi\n\n[wifi-security]\nkey-mgmt=wpa-psk\n")
	text(nm+"cafe.nmconnection", "[connection]\nid=Cafe\ntype=wifi\n\n[wifi]\nssid=Cafe\n")
	text(nm+"corp.nmconnection", "[connection]\nid=Corp\ntype=wifi\n\n[wifi-security]\nkey-mgmt=wpa-eap\n\n[802-1x]\neap=tls;\nca-cert=/etc/pki/corp-ca.pem\n")
	text("/etc/pki/corp-ca.pem", pemCert(ca))
	text("/etc/wireguard/wg1.conf", "[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\n")
	text("/etc/swanctl/swanctl.conf", "connections {\n  gw {\n    proposals = aes256-sha384-x25519-ke1_mlkem768\n    children {\n      net { esp_proposals = aes256gcm16 }\n    }\n  }\n}\n")

	hash := [16]byte{0x26, 0x16, 0xc4, 0xc1}
	db := append([]byte{7, 0, 0, 0}, efiList(hash, make([]byte, 32))...)
	db = append(db, efiList(efiCertX509GUID, testCert(t, "Vendor UEFI CA"))...)
	write(efivarsDir+"db-d719b2cb-3d3a-4596-a3bc-dad00e67656f", db)
	write(efivarsDir+"SecureBoot-"+efiGlobalGUID, []byte{6, 0, 0, 0, 1})

	text("/etc/krb5.conf", "[libdefaults]\n permitted_enctypes = aes256-cts-hmac-sha1-96 rc4-hmac\n")
	write(keytabPath, append([]byte{5, 2}, keytabEntry(17)...))

	c := &Collector{Root: root, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "rpm" && args[1] != "gpg-pubkey" && strings.Contains(strings.Join(args, " "), "firefox"):
			return []byte("firefox\t128.5.0-1.el9\n"), nil
		case name == "flatpak":
			return []byte("com.google.Chrome\t131.0.6778.85\norg.gnome.Calculator\t47.0\n"), nil
		case name == "snap":
			return []byte("Name      Version  Rev\nfirefox   140.0-1  5000\ncore22    2025     1\n"), nil
		}
		return nil, errors.New("not found")
	}}
	byKey := map[string]*pb.CryptoAsset{}
	for _, a := range c.Collect(context.Background()).GetAssets() {
		byKey[a.GetCategory()+"/"+a.GetComponent()+"/"+a.GetAlgorithm()+"/"+a.GetParameter()] = a
	}
	want := map[string]map[string]string{
		"ssh/authorized_keys/ed25519/Ed25519":       {"count": "2"},
		"ssh/authorized_keys/rsa/2048":              {"count": "1"},
		"vpn/wireguard/x25519/X25519":               nil,
		"vpn/libreswan/ecdh/P-384":                  {"connection": "Office", "name": "dh20"},
		"vpn/openvpn/tls/":                          {"connection": "Remote"},
		"vpn/strongswan/mlkem/x25519-ke1_mlkem768":  nil,
		"wifi/networkmanager/wifi-key-mgmt/wpa-psk": {"count": "2"},
		"wifi/networkmanager/wifi-key-mgmt/open":    {"count": "1"},
		"wifi/networkmanager/wifi-key-mgmt/wpa-eap": {"connection": "Corp", "eap": "tls"},
		"wifi/networkmanager/ecdsa/P-384":           {"role": "ca_certificate", "subject": "Corp Wi-Fi CA", "not_after": "2030-06-01", "signature_algorithm": "ECDSA-SHA384"},
		"secure_boot/db/ecdsa/P-384":                {"subject": "Vendor UEFI CA", "root_of_trust": "true", "secure_boot_enabled": "true"},
		"kerberos/krb5/aes/256":                     {"setting": "permitted_enctypes"},
		"kerberos/krb5/rc4/":                        {"name": "rc4-hmac"},
		"kerberos/keytab/aes/128":                   {"count": "1", "name": "aes128-cts-hmac-sha1-96"},
		"browser/firefox/firefox/128":               nil,
		"browser/firefox/firefox/140":               nil,
		"browser/chrome/chromium/131":               nil,
	}
	for k, attrs := range want {
		a := byKey[k]
		if a == nil {
			t.Errorf("missing asset %s (have %v)", k, keys(byKey))
			continue
		}
		for name, v := range attrs {
			if a.GetAttrs()[name] != v {
				t.Errorf("%s: attr %s = %q, want %q", k, name, a.GetAttrs()[name], v)
			}
		}
	}
	for k, a := range byKey {
		if strings.HasPrefix(k, "wifi/") && a.GetAttrs()["count"] != "" && strings.Contains(a.GetSource(), ".nmconnection") {
			t.Errorf("%s names a personal network: %s", k, a.GetSource())
		}
		for _, v := range a.GetAttrs() {
			if v == "secret" || strings.Contains(v, "alice") {
				t.Errorf("%s leaks %q", k, v)
			}
		}
	}
}
