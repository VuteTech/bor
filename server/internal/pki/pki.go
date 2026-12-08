// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package pki provides internal certificate authority and TLS certificate management for Bor.
package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// EnsureServerCert checks for an existing cert/key pair at dir/ui.crt
// and dir/ui.key. If they exist, are signed by the provided CA, AND
// contain all required SANs, they are reused. Otherwise a new TLS
// server certificate is generated (ECDSA P-256, 365 days) and signed
// by the given CA. This means changing BOR_HOSTNAMES and restarting
// the server is sufficient to pick up a new hostname — no manual cert
// deletion required.
//
// ECDSA P-256 satisfies FIPS 140-3, BSI TR-02102-1 (2024), ANSSI RGS,
// ENISA 2023, and ETSI TS 119 312 recommendations.
//
// The certificate always includes SANs for localhost, 127.0.0.1, ::1,
// and the system hostname. Additional DNS names or IP addresses can be
// provided via extraHostnames.
//
// When caCert/caKey are nil the certificate is self-signed (fallback
// for when no CA is available).
// Returns the paths to the cert and key files.
func EnsureServerCert(dir string, caCert *x509.Certificate, caKey crypto.Signer, extraHostnames []string) (certPath, keyPath string, err error) {
	return EnsureServerCertWithChain(dir, caCert, caKey, extraHostnames, nil)
}

// ServerCertSANs returns the subject alternative names of the auto-generated
// server certificate: localhost, the loopback addresses, the system hostname
// and extraHostnames (entries that parse as an IP address become IP SANs).
func ServerCertSANs(extraHostnames []string) (dnsNames []string, ipAddresses []net.IP) {
	hostname, _ := os.Hostname()
	dnsNames = []string{"localhost"}
	ipAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	if hostname != "" {
		dnsNames = append(dnsNames, hostname)
	}
	for _, h := range extraHostnames {
		if ip := net.ParseIP(h); ip != nil {
			ipAddresses = append(ipAddresses, ip)
		} else {
			dnsNames = append(dnsNames, h)
		}
	}
	return dnsNames, ipAddresses
}

// EnsureServerCertWithChain is EnsureServerCert that additionally stores
// issuers after the leaf certificate in the certificate file, so the server
// presents them during the TLS handshake. Pass CAChain.ServedIssuers() to
// let clients that trust only an external root build the path. An existing
// certificate file whose appended certificates differ from issuers is
// regenerated.
func EnsureServerCertWithChain(dir string, caCert *x509.Certificate, caKey crypto.Signer, extraHostnames []string, issuers []*x509.Certificate) (certPath, keyPath string, err error) {
	return ensureServerCert(&serverCertSpec{
		dir: dir, base: "ui", caCert: caCert, caKey: caKey,
		extraHostnames: extraHostnames, issuers: issuers,
		// ECDSA P-384: the CNSA 1.0 curve, FIPS 140-3 and BSI TR-02102-1 approved.
		newKey: func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) },
		keyOK:  certHasP384Key,
	})
}

// serverCertSpec describes one auto-generated server certificate.
type serverCertSpec struct {
	dir, base      string // files <dir>/<base>.crt and <dir>/<base>.key
	caCert         *x509.Certificate
	caKey          crypto.Signer
	extraHostnames []string
	issuers        []*x509.Certificate
	newKey         func() (crypto.Signer, error)
	keyOK          func(certPath string) bool // the stored key has the wanted type
}

func ensureServerCert(spec *serverCertSpec) (certPath, keyPath string, err error) {
	dir, caCert, caKey, issuers := spec.dir, spec.caCert, spec.caKey, spec.issuers
	certPath = filepath.Join(dir, spec.base+".crt")
	keyPath = filepath.Join(dir, spec.base+".key")

	// Compute required SANs up front so we can check existing certs for drift.
	dnsNames, ipAddresses := ServerCertSANs(spec.extraHostnames)

	if fileExists(certPath) && fileExists(keyPath) {
		caOK := caCert == nil || isSignedByCA(certPath, caCert)
		sansOK := certHasAllSANs(certPath, dnsNames, ipAddresses)
		keyOK := spec.keyOK(certPath)
		if caOK && sansOK && keyOK && servesIssuers(certPath, issuers) {
			return certPath, keyPath, nil
		}
		// Stale cert: wrong CA, missing SANs, different chain or another
		// key type (e.g. P-256 from an earlier release) - regenerate.
		if err = os.Remove(certPath); err != nil {
			return "", "", fmt.Errorf("failed to remove old server cert %s: %w", certPath, err)
		}
		if err = os.Remove(keyPath); err != nil {
			return "", "", fmt.Errorf("failed to remove old server key %s: %w", keyPath, err)
		}
	}

	if err = os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("failed to create TLS autogen dir %s: %w", dir, err)
	}

	key, err := spec.newKey()
	if err != nil {
		return "", "", fmt.Errorf("failed to generate server key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", fmt.Errorf("failed to generate serial number: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Bor"},
			CommonName:   "Bor UI",
		},
		NotBefore: time.Now().Add(-1 * time.Minute),
		NotAfter:  time.Now().Add(365 * 24 * time.Hour),
		// KeyUsageDigitalSignature only — KeyUsageKeyEncipherment is RSA-specific
		// and must not be set for ECDSA certs (ETSI EN 319 412, RFC 5480).
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddresses,
	}

	// Sign with CA if available, otherwise self-sign.
	issuer := tmpl
	signingKey := key
	if caCert != nil && caKey != nil {
		issuer = caCert
		signingKey = caKey
	}

	tmpl.SignatureAlgorithm = signatureAlgorithmFor(signingKey)
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signingKey)
	if err != nil {
		return "", "", fmt.Errorf("failed to create server certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	for _, issuer := range issuers {
		certPEM = append(certPEM, EncodeCertPEM(issuer)...)
	}
	if err = os.WriteFile(certPath, certPEM, 0o600); err != nil { //nolint:gocritic // sloppyReassign: named return err updated intentionally
		return "", "", fmt.Errorf("failed to write %s: %w", certPath, err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", fmt.Errorf("failed to marshal server key: %w", err)
	}
	if err = writePEM(keyPath, "PRIVATE KEY", keyDER); err != nil { //nolint:gocritic // sloppyReassign: named return err updated intentionally
		return "", "", err
	}

	return certPath, keyPath, nil
}

// DefaultCALifetime is the validity of a newly generated internal CA
// certificate when no lifetime is configured.
const DefaultCALifetime = 10 * 365 * 24 * time.Hour

// EnsureCA is EnsureCAWithLifetime with DefaultCALifetime.
func EnsureCA(dir string) (certPath, keyPath string, err error) {
	return EnsureCAWithLifetime(dir, DefaultCALifetime)
}

// EnsureCAWithLifetime checks for an existing CA cert/key at dir/ca.crt and
// dir/ca.key. If they do not exist it generates a new CA (ECDSA P-384) valid
// for lifetime; a non-positive lifetime means DefaultCALifetime. The lifetime
// only applies at generation time: an existing CA is returned unchanged.
//
// ECDSA P-384 provides 192-bit security - appropriate for a long-lived CA.
// Satisfies FIPS 140-3, BSI TR-02102-1, ANSSI RGS, and ETSI TS 119 312.
//
// Returns the paths to the CA cert and key files.
func EnsureCAWithLifetime(dir string, lifetime time.Duration) (certPath, keyPath string, err error) {
	if lifetime <= 0 {
		lifetime = DefaultCALifetime
	}
	certPath = filepath.Join(dir, "ca.crt")
	keyPath = filepath.Join(dir, "ca.key")

	if fileExists(certPath) && fileExists(keyPath) {
		return certPath, keyPath, nil
	}

	if err = os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("failed to create CA autogen dir %s: %w", dir, err)
	}

	// ECDSA P-384: 192-bit security, appropriate for a long-lived CA key.
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate ECDSA P-384 CA key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", fmt.Errorf("failed to generate CA serial number: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Bor"},
			CommonName:   "Bor Internal CA",
		},
		NotBefore:             time.Now().Add(-1 * time.Minute),
		NotAfter:              time.Now().Add(lifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return "", "", fmt.Errorf("failed to create CA certificate: %w", err)
	}

	if err = writePEM(certPath, "CERTIFICATE", certDER); err != nil { //nolint:gocritic // sloppyReassign: named return err updated intentionally
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", fmt.Errorf("failed to marshal CA key: %w", err)
	}
	if err = writePEM(keyPath, "PRIVATE KEY", keyDER); err != nil { //nolint:gocritic // sloppyReassign: named return err updated intentionally
		return "", "", err
	}

	return certPath, keyPath, nil
}

// LoadCA loads a CA certificate and private key from PEM files and returns
// the parsed certificate and a crypto.Signer for the private key.
// Accepts PKCS#8 ECDSA and RSA keys (the latter for operational flexibility
// when an externally-provided RSA CA is in use).
func LoadCA(certPath, keyPath string) (*x509.Certificate, crypto.Signer, error) {
	certPEM, err := os.ReadFile(certPath) //nolint:gosec // cert path is admin-configured
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read CA cert: %w", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("failed to decode CA cert PEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse CA cert: %w", err)
	}

	keyPEM, err := os.ReadFile(keyPath) //nolint:gosec // cert path is admin-configured
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read CA key: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, fmt.Errorf("failed to decode CA key PEM")
	}
	caKey, err := parsePrivateKey(keyBlock)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse CA key: %w", err)
	}

	return caCert, caKey, nil
}

// SignCSR signs a PEM-encoded CSR with the given CA and returns the signed
// certificate PEM, the certificate serial number as a hex string, and the
// NotAfter time. The issued certificate is valid for 90 days with
// client-auth extended key usage.
//
// subjectCN, when non-empty, overrides the Common Name of the issued
// certificate. The CN is the authoritative node identity used for mTLS
// authorization, so callers MUST pass the server-assigned node name rather than
// trusting the CN embedded in the (attacker-controlled) CSR. When subjectCN is
// empty the CSR's own subject is used (used only by tests / non-agent callers).
func SignCSR(csrPEM []byte, caCert *x509.Certificate, caKey crypto.Signer, subjectCN string) (certPEM []byte, serial string, notAfter time.Time, err error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, "", time.Time{}, fmt.Errorf("failed to decode CSR PEM")
	}

	csr, parseErr := x509.ParseCertificateRequest(block.Bytes)
	if parseErr != nil {
		return nil, "", time.Time{}, fmt.Errorf("failed to parse CSR: %w", parseErr)
	}
	if sigErr := csr.CheckSignature(); sigErr != nil {
		return nil, "", time.Time{}, fmt.Errorf("CSR signature verification failed: %w", sigErr)
	}
	// Reject keys weaker than the compliance baseline (FIPS 140-3, BSI
	// TR-02102, SOG-IS): RSA must be >= 3072 bits, ECDSA must use a NIST
	// curve P-256 or stronger; Ed25519 is also accepted.
	if keyErr := validateCSRPublicKey(csr.PublicKey); keyErr != nil {
		return nil, "", time.Time{}, keyErr
	}

	serialNumber, randErr := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if randErr != nil {
		return nil, "", time.Time{}, fmt.Errorf("failed to generate serial number: %w", randErr)
	}

	// Use the server-assigned CN as the authoritative identity. Any other
	// subject fields from the CSR are intentionally discarded so an enrolling
	// agent cannot request an identity (CN) it was not assigned.
	subject := csr.Subject
	if subjectCN != "" {
		subject = pkix.Name{CommonName: subjectCN}
	}

	tmpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      subject,
		NotBefore:    time.Now().Add(-1 * time.Minute),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		// KeyUsageDigitalSignature only — KeyUsageKeyEncipherment is RSA-specific
		// and must not appear in ECDSA client certs (RFC 5480, ETSI EN 319 412).
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    signatureAlgorithmFor(caKey),
	}

	certDER, certErr := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if certErr != nil {
		return nil, "", time.Time{}, fmt.Errorf("failed to sign CSR: %w", certErr)
	}

	parsedCert, parseErr2 := x509.ParseCertificate(certDER)
	if parseErr2 != nil {
		return nil, "", time.Time{}, fmt.Errorf("failed to parse signed cert: %w", parseErr2)
	}
	serialHex := parsedCert.SerialNumber.Text(16)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), serialHex, tmpl.NotAfter, nil
}

// minRSABits is the minimum accepted RSA modulus size for issued certificates,
// per BSI TR-02102 / SOG-IS / FIPS 140-3.
const minRSABits = 3072

// validateCSRPublicKey enforces the cryptographic strength baseline on the
// public key contained in a CSR. Weak or non-approved keys are rejected so the
// internal CA never issues a certificate that violates the compliance targets.
func validateCSRPublicKey(pub crypto.PublicKey) error {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < minRSABits {
			return fmt.Errorf("RSA key too small: %d bits (minimum %d)", key.N.BitLen(), minRSABits)
		}
		return nil
	case *ecdsa.PublicKey:
		switch key.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return nil
		default:
			return fmt.Errorf("unsupported ECDSA curve: only NIST P-256/P-384/P-521 are permitted")
		}
	case ed25519.PublicKey:
		return nil
	case *mldsa.PublicKey:
		if key.Parameters() == mldsa.MLDSA44() {
			return errors.New("ML-DSA-44 is not permitted: use ML-DSA-65 or ML-DSA-87")
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key type %T: only RSA-3072+, ECDSA P-256+, Ed25519 and ML-DSA-65/87 are permitted", pub)
	}
}

// signatureAlgorithmFor returns the signature algorithm for certificates
// signed by signer. RSA keys sign with SHA-384 (CNSA 1.0) instead of Go's
// SHA-256 default; for ECDSA the default already matches the curve (SHA-384
// for P-384), so UnknownSignatureAlgorithm keeps it.
func signatureAlgorithmFor(signer crypto.Signer) x509.SignatureAlgorithm {
	if signer == nil {
		return x509.UnknownSignatureAlgorithm
	}
	if _, ok := signer.Public().(*rsa.PublicKey); ok {
		return x509.SHA384WithRSA
	}
	return x509.UnknownSignatureAlgorithm
}

// CheckCNSAPublicKey reports whether pub is approved for signatures under
// CNSA 1.0 (ECDSA P-384 or P-521, RSA with at least 3072 bits) or CNSA 2.0
// (ML-DSA-87). P-256, Ed25519 and ML-DSA-65, which validateCSRPublicKey
// still accepts, are rejected.
func CheckCNSAPublicKey(pub crypto.PublicKey) error {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < minRSABits {
			return fmt.Errorf("RSA key too small: %d bits (minimum %d)", key.N.BitLen(), minRSABits)
		}
		return nil
	case *ecdsa.PublicKey:
		if key.Curve == elliptic.P384() || key.Curve == elliptic.P521() {
			return nil
		}
		return fmt.Errorf("ECDSA curve %s is not approved: use P-384 or P-521", key.Curve.Params().Name)
	case ed25519.PublicKey:
		return errors.New("ed25519 keys are not approved: use ECDSA P-384 or P-521")
	case *mldsa.PublicKey:
		if key.Parameters() == mldsa.MLDSA87() {
			return nil
		}
		return errors.New("only ML-DSA-87 is approved under CNSA 2.0")
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
}

// CSRPublicKey decodes a PEM certificate signing request and returns its
// public key. The CSR signature is not checked; SignCSR does that.
func CSRPublicKey(csrPEM []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("failed to decode CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CSR: %w", err)
	}
	return csr.PublicKey, nil
}

// certHasP384Key reports whether the PEM certificate at certPath carries an
// ECDSA P-384 public key. Returns false on any error.
func certHasP384Key(certPath string) bool {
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
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	return ok && pub.Curve == elliptic.P384()
}

// LoadTLSCert loads a TLS certificate from cert and key PEM files.
func LoadTLSCert(certPath, keyPath string) (tls.Certificate, error) {
	return tls.LoadX509KeyPair(certPath, keyPath)
}

// EncodeCertPEM encodes a parsed certificate back to PEM format.
func EncodeCertPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func writePEM(path, pemType string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // path is admin-configured
	if err != nil {
		return fmt.Errorf("failed to create %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	return pem.Encode(f, &pem.Block{Type: pemType, Bytes: data})
}

// parsePrivateKey parses a PKCS#8 private key from a PEM block.
// Supports ECDSA (generated by Bor) and RSA (for externally-provided CA keys).
func parsePrivateKey(block *pem.Block) (crypto.Signer, error) {
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("expected PKCS#8 PEM block type \"PRIVATE KEY\", got %q", block.Type)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		return k, nil
	case *rsa.PrivateKey:
		return k, nil
	case *mldsa.PrivateKey:
		return k, nil
	default:
		return nil, fmt.Errorf("unsupported key type %T", key)
	}
}

// certHasAllSANs returns true if the cert at certPath contains every DNS name
// in requiredDNS and every IP in requiredIPs. Returns false on any parse error.
func certHasAllSANs(certPath string, requiredDNS []string, requiredIPs []net.IP) bool {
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
	dnsSet := make(map[string]bool, len(cert.DNSNames))
	for _, d := range cert.DNSNames {
		dnsSet[d] = true
	}
	for _, d := range requiredDNS {
		if !dnsSet[d] {
			return false
		}
	}
	ipSet := make(map[string]bool, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		ipSet[ip.String()] = true
	}
	for _, ip := range requiredIPs {
		if !ipSet[ip.String()] {
			return false
		}
	}
	return true
}

// isSignedByCA loads a PEM certificate from path and verifies that it
// was issued by the given CA. Returns false on any error.
func isSignedByCA(certPath string, caCert *x509.Certificate) bool {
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
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	_, err = cert.Verify(x509.VerifyOptions{Roots: pool})
	return err == nil
}

// servesIssuers reports whether the certificates stored after the leaf in
// the PEM file at certPath are exactly issuers, in order.
func servesIssuers(certPath string, issuers []*x509.Certificate) bool {
	data, err := os.ReadFile(certPath) //nolint:gosec // cert path is admin-configured
	if err != nil {
		return false
	}
	_, rest := pem.Decode(data) // skip the leaf
	for _, want := range issuers {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || !bytes.Equal(block.Bytes, want.Raw) {
			return false
		}
	}
	block, _ := pem.Decode(rest)
	return block == nil
}

// loadCACert loads only the CA certificate from a PEM file.
// Used by pkcs11.go where the key comes from an HSM rather than a file.
//
//nolint:unused // used by pkcs11.go under the pkcs11 build tag
func loadCACert(certPath string) (*x509.Certificate, error) {
	certPEM, err := os.ReadFile(certPath) //nolint:gosec // cert path is admin-configured
	if err != nil {
		return nil, fmt.Errorf("failed to read CA cert %s: %w", certPath, err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode CA cert PEM from %s", certPath)
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CA cert: %w", err)
	}
	return caCert, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// oidDocumentSigning is id-kp-documentSigning (RFC 9336), the extended key
// usage of certificates that sign documents such as compliance reports.
var oidDocumentSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}

// DefaultDocumentSigningValidity is the validity of a document-signing
// certificate when the caller does not choose one.
const DefaultDocumentSigningValidity = 365 * 24 * time.Hour

// IssueDocumentSigningCert issues a certificate for pub from the CA with the
// document-signing extended key usage and no TLS usages, so it can never
// authenticate as a server or an agent. The public key must meet the same
// strength baseline as enrollment keys.
func IssueDocumentSigningCert(pub crypto.PublicKey, caCert *x509.Certificate, caKey crypto.Signer, commonName string, validity time.Duration) ([]byte, error) {
	if commonName == "" {
		return nil, fmt.Errorf("document signing certificate: common name is required")
	}
	if err := validateCSRPublicKey(pub); err != nil {
		return nil, err
	}
	if validity <= 0 {
		validity = DefaultDocumentSigningValidity
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-1 * time.Minute),
		NotAfter:              time.Now().Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidDocumentSigning},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    signatureAlgorithmFor(caKey),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign document signing certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), nil
}

// SignNetworkCSR signs the request of a node for a device certificate
// used to sign in to a network (802.1X, VPN). The names come from the
// caller, never from the request: commonName and dnsNames are what the
// policy allows for this node. The certificate carries the client-auth
// extended key usage only.
func SignNetworkCSR(csrPEM []byte, caCert *x509.Certificate, caKey crypto.Signer, commonName string, dnsNames []string, validity time.Duration) (certPEM []byte, cert *x509.Certificate, err error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, nil, fmt.Errorf("failed to decode CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse CSR: %w", err)
	}
	if err = csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("CSR signature verification failed: %w", err)
	}
	if kerr := validateCSRPublicKey(csr.PublicKey); kerr != nil {
		return nil, nil, kerr
	}
	if commonName == "" || validity <= 0 {
		return nil, nil, fmt.Errorf("a network certificate needs a name and a lifetime")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate serial number: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		DNSNames:              dnsNames,
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    signatureAlgorithmFor(caKey),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to sign CSR: %w", err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse signed cert: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert, nil
}
