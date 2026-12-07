// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"google.golang.org/protobuf/proto"
)

func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

func rsaSSHKey(bits int) string {
	n := make([]byte, bits/8)
	n[0] = 0x80
	blob := append(sshString([]byte("ssh-rsa")), sshString([]byte{1, 0, 1})...)
	blob = append(blob, sshString(append([]byte{0}, n...))...)
	return "ssh-rsa " + base64.StdEncoding.EncodeToString(blob) + " root@host"
}

func TestParseSSHPublicKey(t *testing.T) {
	cases := []struct{ line, alg, param string }{
		{rsaSSHKey(3072), "rsa", "3072"},
		{rsaSSHKey(2048), "rsa", "2048"},
		{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA root@host", "ed25519", "Ed25519"},
		{"ecdsa-sha2-nistp256 AAAA root@host", "ecdsa", "P-256"},
		{"ecdsa-sha2-nistp384 AAAA", "ecdsa", "P-384"},
		{"ssh-dss AAAA", "dsa", "1024"},
		{"garbage", "", ""},
	}
	for _, tc := range cases {
		alg, param := parseSSHPublicKey(tc.line)
		if alg != tc.alg || param != tc.param {
			t.Errorf("parseSSHPublicKey(%.30q) = %s %s, want %s %s", tc.line, alg, param, tc.alg, tc.param)
		}
	}
}

func TestNormalizeSSHKex(t *testing.T) {
	cases := []struct{ name, alg, param string }{
		{"mlkem768x25519-sha256", "mlkem", "mlkem768x25519"},
		{"sntrup761x25519-sha512@openssh.com", "sntrup", "sntrup761x25519"},
		{"curve25519-sha256@libssh.org", "x25519", "X25519"},
		{"ecdh-sha2-nistp384", "ecdh", "P-384"},
		{"diffie-hellman-group16-sha512", "dh", "4096"},
		{"diffie-hellman-group14-sha1", "dh", "2048-sha1"},
		{"diffie-hellman-group1-sha1", "dh", "1024-sha1"},
		{"diffie-hellman-group-exchange-sha256", "dh", "gex"},
		{"kex-strict-s-v00@openssh.com", "extension", "kex-strict-s-v00"},
	}
	for _, tc := range cases {
		alg, param := normalizeSSHKex(tc.name)
		if alg != tc.alg || param != tc.param {
			t.Errorf("normalizeSSHKex(%q) = %s %s, want %s %s", tc.name, alg, param, tc.alg, tc.param)
		}
	}
}

func TestParseOpenSSLConf(t *testing.T) {
	conf := `[openssl_init]
# comment
MinProtocol = TLSv1.2
Groups = *X25519MLKEM768:?SecP384r1MLKEM1024/*X25519:secp256r1:/secp384r1:ffdhe3072
`
	assets := parseOpenSSLConf(conf, "/etc/ssl/openssl.cnf")
	got := map[string]string{}
	for _, a := range assets {
		got[a.GetAttrs()["name"]+a.GetAlgorithm()] = a.GetParameter()
	}
	want := map[string]string{
		"X25519MLKEM768mlkem":     "X25519MLKEM768",
		"SecP384r1MLKEM1024mlkem": "SecP384r1MLKEM1024",
		"X25519x25519":            "X25519",
		"secp256r1ecdh":           "P-256",
		"secp384r1ecdh":           "P-384",
		"ffdhe3072dh":             "3072",
		"tls-min-version":         "TLSv1.2",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
}

// v4 public key packets built by hand.
func pgpPacket(tag byte, body []byte) []byte {
	return append([]byte{0xc0 | tag, byte(len(body))}, body...)
}

func pgpRSA(bits uint16) []byte {
	body := []byte{4, 0, 0, 0, 0, 1}
	body = binary.BigEndian.AppendUint16(body, bits)
	return pgpPacket(6, append(body, make([]byte, 16)...))
}

func pgpECC(algo byte, oid []byte) []byte {
	body := append([]byte{4, 0, 0, 0, 0, algo, byte(len(oid))}, oid...)
	return pgpPacket(6, body)
}

func TestParseOpenPGPKeys(t *testing.T) {
	ring := append(pgpRSA(4096), pgpPacket(13, []byte("user id"))...)
	ring = append(ring, pgpPacket(14, []byte{4, 0, 0, 0, 0, 1, 0, 8, 0})...) // subkey: skipped
	ring = append(ring, pgpECC(22, []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01})...)
	ring = append(ring, pgpECC(19, []byte{0x2b, 0x81, 0x04, 0x00, 0x22})...)
	ring = append(ring, pgpPacket(6, []byte{6, 0, 0, 0, 0, 31, 0, 0, 0, 0})...)

	want := []openPGPKey{{"rsa", "4096"}, {"ed25519", "Ed25519"}, {"ecdsa", "P-384"}, {"mldsa", "ML-DSA-87+Ed448"}}
	check := func(name string, got []openPGPKey) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: got %v, want %v", name, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s: key %d = %v, want %v", name, i, got[i], want[i])
			}
		}
	}
	check("binary", parseOpenPGPKeys(ring))

	b64 := base64.StdEncoding.EncodeToString(ring)
	armored := "-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: test\n\n"
	for len(b64) > 64 {
		armored += b64[:64] + "\n"
		b64 = b64[64:]
	}
	armored += b64 + "\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n"
	check("armored", parseOpenPGPKeys([]byte(armored)))

	if got := parseOpenPGPKeys([]byte{0xff, 0x01}); len(got) != 0 {
		t.Fatalf("garbage parsed as %v", got)
	}
}

func TestSignedByPaths(t *testing.T) {
	text := "deb [arch=amd64 signed-by=/usr/share/keyrings/a.gpg] https://x stable main\n" +
		"Types: deb\nSigned-By: /etc/apt/keyrings/b.asc\n"
	got := signedByPaths(text)
	if strings.Join(got, ",") != "/usr/share/keyrings/a.gpg,/etc/apt/keyrings/b.asc" {
		t.Fatalf("got %v", got)
	}
}

func TestCollectFixture(t *testing.T) {
	root := t.TempDir()
	write := func(p, content string) {
		t.Helper()
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("/etc/crypto-policies/state/current", "DEFAULT\n")
	write("/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAA root@x\n")
	write("/etc/ssh/ssh_host_rsa_key.pub", rsaSSHKey(3072)+"\n")
	write("/etc/apt/keyrings/vendor.gpg", string(pgpRSA(2048)))
	write("/sys/class/dmi/id/sys_vendor", "LENOVO\n")
	write("/sys/class/tpm/tpm0/tpm_version_major", "2\n")

	c := &Collector{Root: root, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "sshd":
			return []byte("port 22\nlistenaddress 0.0.0.0:22\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\n"), nil
		case "rpm":
			if args[0] == "-q" && args[1] != "gpg-pubkey" {
				return []byte("openssh-server\t9.9p1-1\npackage openssl-libs is not installed\n"), errors.New("exit status 1")
			}
		}
		return nil, errors.New("not found")
	}}
	req := c.Collect(context.Background())
	if hw := c.Hardware(); hw.GetSysVendor() != "LENOVO" || hw.GetTpmVersion() != "2" {
		t.Fatalf("hardware %+v", hw)
	}
	byKey := map[string]*pb.CryptoAsset{}
	for _, a := range req.GetAssets() {
		byKey[a.GetComponent()+"/"+a.GetAlgorithm()+"/"+a.GetParameter()] = a
	}
	for _, k := range []string{
		"crypto-policies/crypto-policy/DEFAULT",
		"sshd/ed25519/Ed25519",
		"sshd/rsa/3072",
		"sshd/mlkem/mlkem768x25519",
		"sshd/x25519/X25519",
		"apt/rsa/2048",
	} {
		if byKey[k] == nil {
			t.Errorf("missing asset %s (have %v)", k, keys(byKey))
		}
	}
	if a := byKey["sshd/mlkem/mlkem768x25519"]; a != nil && (a.GetAttrs()["network_exposed"] != "true" || a.GetVersion() != "9.9p1-1") {
		t.Errorf("sshd kex asset %+v", a)
	}
	if !proto.Equal(req, c.Collect(context.Background())) {
		t.Fatal("inventory is not stable")
	}
}

func keys(m map[string]*pb.CryptoAsset) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
