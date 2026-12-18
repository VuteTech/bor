// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package pki

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// The post-quantum CA is a second certificate authority with an ML-DSA-87
// key (FIPS 204, CNSA 2.0) that runs next to the classical CA instead of
// replacing it:
//
//   - The classical CA keeps issuing the web certificate (browsers do not
//     accept ML-DSA certificates) and the certificates of agents that
//     cannot verify ML-DSA.
//   - Agents that can verify ML-DSA renew with an ML-DSA-87 key and get
//     their certificate from the post-quantum CA. The issuer follows the
//     key type of the request.
//   - The agent port presents an ML-DSA-87 server certificate to clients
//     that announce ML-DSA in the TLS handshake and the classical one to
//     everyone else.
//
// It lives in the directory "pq" next to the classical CA certificate:
// ca.crt and ca.key, and the directory "rotation" while it is replaced (see
// CARotation). The key is always a file; PKCS#11 tokens with ML-DSA support
// are not used yet.

// PostQuantumCAName is the common name of a generated post-quantum CA.
const PostQuantumCAName = "Bor Post-Quantum CA"

// PostQuantumCA is a loaded post-quantum CA.
type PostQuantumCA struct {
	Chain *CAChain
	Key   crypto.Signer
	Store CAStore
}

func (ca *PostQuantumCA) rotation() CARotation {
	return CARotation{Store: ca.Store, PostQuantum: true}
}

// checkPostQuantumChain refuses a CA certificate bundle in which a
// certificate is signed with a classical algorithm: whoever can break that
// signature could put another CA in its place.
func checkPostQuantumChain(bundlePEM []byte) error {
	chain, err := ParseCAChain(bundlePEM)
	if err != nil {
		return err
	}
	for _, cert := range append([]*x509.Certificate{chain.Signing}, chain.Issuers...) {
		if cert.SignatureAlgorithm != x509.MLDSA65 && cert.SignatureAlgorithm != x509.MLDSA87 {
			return fmt.Errorf("the certificate of %s is signed with %s; the post-quantum CA needs ML-DSA-65 or ML-DSA-87 up to the root",
				cert.Subject, cert.SignatureAlgorithm)
		}
	}
	return nil
}

// PostQuantumCAStore returns where the post-quantum CA of the classical CA
// certificate at classicalCertPath is stored.
func PostQuantumCAStore(classicalCertPath string) CAStore {
	dir := filepath.Join(filepath.Dir(classicalCertPath), "pq")
	return CAStore{CertPath: filepath.Join(dir, "ca.crt"), KeyPath: filepath.Join(dir, "ca.key")}
}

// MLDSAAvailable reports whether the crypto module the binary was built
// with implements ML-DSA. The certified Go FIPS 140-3 module v1.0.0 does
// not; v1.26.0 and later do.
func MLDSAAvailable() error {
	if _, err := mldsa.GenerateKey(mldsa.MLDSA44()); err != nil {
		return fmt.Errorf("ML-DSA is not available in this build (%w); build with GOFIPS140=v1.26.0 or later", err)
	}
	return nil
}

// IsMLDSA reports whether pub is an ML-DSA public key.
func IsMLDSA(pub crypto.PublicKey) bool {
	_, ok := pub.(*mldsa.PublicKey)
	return ok
}

func mldsaName(p mldsa.Parameters) string {
	switch p {
	case mldsa.MLDSA44():
		return "ML-DSA-44"
	case mldsa.MLDSA65():
		return "ML-DSA-65"
	case mldsa.MLDSA87():
		return "ML-DSA-87"
	default:
		return "ML-DSA"
	}
}

func newMLDSA87Key() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA87()) }

// LoadPostQuantumCA loads the post-quantum CA at store. It returns nil and
// no error when none has been created.
func LoadPostQuantumCA(store CAStore) (*PostQuantumCA, error) {
	if !fileExists(store.CertPath) && !fileExists(store.KeyPath) {
		return nil, nil
	}
	if err := MLDSAAvailable(); err != nil {
		return nil, fmt.Errorf("a post-quantum CA exists in %s but %w", filepath.Dir(store.CertPath), err)
	}
	_, key, err := LoadCA(store.CertPath, store.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("post-quantum CA: %w", err)
	}
	if !IsMLDSA(key.Public()) {
		return nil, fmt.Errorf("post-quantum CA key %s is %s, not ML-DSA", store.KeyPath, KeyAlgorithm(key.Public()))
	}
	chain, err := LoadCAChain(store.CertPath)
	if err != nil {
		return nil, fmt.Errorf("post-quantum CA: %w", err)
	}
	if err = chain.Validate(key); err != nil {
		return nil, fmt.Errorf("post-quantum CA: %w", err)
	}
	return &PostQuantumCA{Chain: chain, Key: key, Store: store}, nil
}

// EnsurePostQuantumCA loads the post-quantum CA at store, creating a
// self-signed ML-DSA-87 CA valid for lifetime (non-positive means
// DefaultCALifetime) when there is none.
func EnsurePostQuantumCA(store CAStore, lifetime time.Duration) (ca *PostQuantumCA, created bool, err error) {
	if ca, err = LoadPostQuantumCA(store); err != nil || ca != nil {
		return ca, false, err
	}
	if availErr := MLDSAAvailable(); availErr != nil {
		return nil, false, availErr
	}
	if lifetime <= 0 {
		lifetime = DefaultCALifetime
	}
	if err = os.MkdirAll(filepath.Dir(store.CertPath), 0o700); err != nil {
		return nil, false, fmt.Errorf("failed to create %s: %w", filepath.Dir(store.CertPath), err)
	}
	key, err := newMLDSA87Key()
	if err != nil {
		return nil, false, fmt.Errorf("failed to generate ML-DSA-87 CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, false, fmt.Errorf("failed to generate CA serial number: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"Bor"}, CommonName: PostQuantumCAName},
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(lifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, false, fmt.Errorf("failed to create post-quantum CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, false, fmt.Errorf("failed to marshal post-quantum CA key: %w", err)
	}
	// Key first, like the classical CA: a certificate without its key is
	// never left behind.
	if writeErr := writePEM(store.KeyPath, "PRIVATE KEY", keyDER); writeErr != nil {
		return nil, false, writeErr
	}
	if err = os.WriteFile(store.CertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return nil, false, fmt.Errorf("failed to write %s: %w", store.CertPath, err)
	}
	ca, err = LoadPostQuantumCA(store)
	if err != nil {
		return nil, false, err
	}
	if ca == nil {
		return nil, false, errors.New("post-quantum CA was written but cannot be loaded")
	}
	return ca, true, nil
}

// EnsurePostQuantumServerCert is EnsureServerCertWithChain for the
// post-quantum CA: an ML-DSA-87 server certificate in <dir>/ui-mldsa.crt
// and ui-mldsa.key, with the same names as the classical one.
func EnsurePostQuantumServerCert(dir string, ca *PostQuantumCA, extraHostnames []string) (certPath, keyPath string, err error) {
	return ensureServerCert(&serverCertSpec{
		dir: dir, base: "ui-mldsa", caCert: ca.Chain.Signing, caKey: ca.Key,
		extraHostnames: extraHostnames, issuers: ca.Chain.ServedIssuers(),
		newKey: newMLDSA87Key,
		keyOK:  certHasMLDSA87Key,
	})
}

// certHasMLDSA87Key reports whether the PEM certificate at certPath
// carries an ML-DSA-87 public key. Returns false on any error.
func certHasMLDSA87Key(certPath string) bool {
	certPEM, err := os.ReadFile(certPath) //nolint:gosec // cert path is admin-configured
	if err != nil {
		return false
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	return ok && pub.Parameters() == mldsa.MLDSA87()
}
