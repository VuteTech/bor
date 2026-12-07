// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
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

func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func assetSet(assets []*pb.CryptoAsset) map[string]*pb.CryptoAsset {
	out := map[string]*pb.CryptoAsset{}
	for _, a := range assets {
		out[a.GetComponent()+"/"+a.GetUsage()+"/"+a.GetAlgorithm()+"/"+a.GetParameter()] = a
	}
	return out
}

func requireAssets(t *testing.T, got map[string]*pb.CryptoAsset, want ...string) {
	t.Helper()
	for _, k := range want {
		if got[k] == nil {
			t.Errorf("missing asset %s (have %v)", k, keys(got))
		}
	}
}

// Output captured on real installations: the commands and files differ
// between distributions in ways hand-written input does not show.
func TestDistributionFixtures(t *testing.T) {
	t.Run("debian 13", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "/etc/apt/trusted.gpg.d/debian-archive-trixie-automatic.asc", fixture(t, "debian13/trixie-automatic.asc"))
		c := &Collector{Root: root, Run: func(_ context.Context, name string, _ ...string) ([]byte, error) {
			switch name {
			case "sshd":
				return []byte(fixture(t, "debian13/sshd-T.txt")), nil
			case "dpkg-query":
				return []byte(fixture(t, "debian13/dpkg-query.txt")), errors.New("exit status 1")
			}
			return nil, errors.New("not found")
		}}
		got := assetSet(c.Collect(context.Background()).GetAssets())
		requireAssets(t, got,
			"sshd/key_establishment/mlkem/mlkem768x25519",
			"sshd/key_establishment/sntrup/sntrup761x25519",
			"sshd/key_establishment/x25519/X25519",
			"sshd/key_establishment/ecdh/P-384",
			"openssl/library/tls-library/",
			"gnutls/library/tls-library/",
			"nss/library/tls-library/",
			"apt/signature/rsa/4096",
		)
		if a := got["sshd/key_establishment/mlkem/mlkem768x25519"]; a != nil &&
			(a.GetVersion() != "1:10.0p1-7+deb13u4" || a.GetAttrs()["network_exposed"] != "true") {
			t.Errorf("sshd asset %+v", a)
		}
		if a := got["openssl/library/tls-library/"]; a != nil && (a.GetProduct() != "libssl3t64" || a.GetVersion() != "3.5.7-1~deb13u3") {
			t.Errorf("openssl asset %+v", a)
		}
	})

	t.Run("fedora 43", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "/etc/crypto-policies/back-ends/opensslcnf.config", fixture(t, "fedora43/opensslcnf.config"))
		c := &Collector{Root: root, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			switch {
			case name == "sshd":
				return []byte(fixture(t, "fedora43/sshd-T.txt")), nil
			case name == "rpm" && args[1] != "gpg-pubkey":
				return []byte(fixture(t, "fedora43/rpm-q.txt")), errors.New("exit status 1")
			}
			return nil, errors.New("not found")
		}}
		got := assetSet(c.Collect(context.Background()).GetAssets())
		requireAssets(t, got,
			"sshd/key_establishment/mlkem/mlkem768x25519",
			"openssl/key_establishment/mlkem/X25519MLKEM768",
			"openssl/key_establishment/mlkem/SecP384r1MLKEM1024",
			"openssl/key_establishment/x25519/X25519",
			"openssl/key_establishment/ecdh/P-384",
			"openssl/key_establishment/dh/2048",
			"openssl/protocol/tls-min-version/TLSv1.2",
			"openssl/library/tls-library/",
			"gnutls/library/tls-library/",
		)
		if a := got["openssl/library/tls-library/"]; a != nil && a.GetVersion() != "3.5.9-1.fc43" {
			t.Errorf("openssl asset %+v", a)
		}
		for k := range got {
			if strings.Contains(k, "DTLS") {
				t.Errorf("DTLS limit reported as a TLS one: %s", k)
			}
		}
	})
}

func writeFile(t *testing.T, root, p, content string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func selfSigned(t *testing.T, key, pub any) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestTrustStore(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	bundle := selfSigned(t, ec, &ec.PublicKey) + selfSigned(t, ec, &ec.PublicKey) + selfSigned(t, rk, &rk.PublicKey)
	writeFile(t, root, "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", bundle)
	c := &Collector{Root: root}
	got := assetSet(c.TrustStore(context.Background()))
	if len(got) != 2 {
		t.Fatalf("assets %v", keys(got))
	}
	if a := got["ca-certificates/trust_anchor/ecdsa/P-384"]; a == nil || a.GetAttrs()["count"] != "2" {
		t.Errorf("P-384 roots: %+v", a)
	}
	if a := got["ca-certificates/trust_anchor/rsa/2048"]; a == nil || a.GetAttrs()["count"] != "1" {
		t.Errorf("RSA roots: %+v", a)
	}
	if got := (&Collector{Root: t.TempDir()}).TrustStore(context.Background()); got != nil {
		t.Errorf("no bundle: %v", got)
	}
}

func TestApkAndFlatpakSigningKeys(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	writeFile(t, root, "/etc/apk/keys/alpine-devel@lists.alpinelinux.org-1.rsa.pub", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	writeFile(t, root, "/etc/apk/keys/broken.pub", "not a key")
	writeFile(t, root, "/var/lib/flatpak/repo/flathub.trustedkeys.gpg", string(pgpRSA(4096)))
	c := &Collector{Root: root}
	got := assetSet(c.SigningKeys(context.Background()))
	if len(got) != 2 {
		t.Fatalf("assets %v", keys(got))
	}
	if a := got["apk/signature/rsa/2048"]; a == nil || a.GetAttrs()["root_of_trust"] != "true" {
		t.Errorf("apk key: %+v", a)
	}
	if a := got["flatpak/signature/rsa/4096"]; a == nil || a.GetAttrs()["remote"] != "flathub" {
		t.Errorf("flatpak key: %+v", a)
	}
}
