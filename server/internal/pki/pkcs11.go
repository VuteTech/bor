// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build pkcs11

// Package pki provides PKI helpers with optional PKCS#11 HSM support.
//
// This file is compiled only when the 'pkcs11' build tag is set (it needs
// CGO and a C compiler):
//
//	make server-pkcs11
//
// Runtime requirements:
//   - A PKCS#11 shared library (.so) for your HSM or software token
//     (e.g. SoftHSMv2: /usr/lib/softhsm/libsofthsm2.so)
//   - The HSM token must be initialised and the CA key must exist (or be
//     generated automatically on first run).
//
// Recommended configuration (env vars, not YAML, to protect the PIN):
//
//	BOR_CA_PKCS11_LIB=/usr/lib/softhsm/libsofthsm2.so
//	BOR_CA_PKCS11_TOKEN_LABEL=bor-ca
//	BOR_CA_PKCS11_KEY_LABEL=bor-ca-key
//	BOR_CA_PKCS11_PIN=<token-pin>
//	BOR_CA_CERT_FILE=/var/lib/bor/pki/ca/ca.crt   # cert on disk, key in HSM
package pki

import (
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/eclipse-keypont/crypto11"
)

// EnsureCAWithHSM loads (or creates) the CA certificate at certPath whose
// private key lives in the PKCS#11 HSM identified by lib/tokenLabel/keyLabel/pin.
//
// Behaviour:
//   - If a key with keyLabel already exists on the token and certPath exists,
//     both are loaded and returned.
//   - If the key exists but certPath is missing, a new self-signed CA
//     certificate is generated (ECDSA P-384, valid for lifetime) and written
//     to certPath. A non-positive lifetime means DefaultCALifetime.
//   - If no key with keyLabel is found on the token, a new ECDSA P-384 key is
//     generated on the HSM, then a CA certificate is created and written to certPath.
//
// The returned crypto.Signer wraps the HSM key; signing operations happen
// inside the HSM. The PKCS#11 context is intentionally kept open for the
// process lifetime so the signer remains valid.
func EnsureCAWithHSM(certPath, lib, tokenLabel, keyLabel, pin string, lifetime time.Duration) (*x509.Certificate, crypto.Signer, error) {
	if lifetime <= 0 {
		lifetime = DefaultCALifetime
	}
	signer, err := OpenHSMKey(lib, tokenLabel, keyLabel, pin)
	if err != nil {
		return nil, nil, err
	}

	// Ensure the CA certificate exists on disk.
	if !fileExists(certPath) {
		if mkErr := os.MkdirAll(filepath.Dir(certPath), 0o700); mkErr != nil {
			return nil, nil, fmt.Errorf("failed to create CA cert directory: %w", mkErr)
		}
		log.Printf("pki: generating CA certificate for HSM key %q -> %s", keyLabel, certPath)
		if genErr := generateCACert(certPath, signer, lifetime); genErr != nil {
			return nil, nil, genErr
		}
	}

	caCert, err := loadCACert(certPath)
	if err != nil {
		return nil, nil, err
	}

	return caCert, signer, nil
}

// OpenHSMKey returns the CA key with keyLabel on the PKCS#11 token, generating
// an ECDSA P-384 key there when none exists. Signing happens inside the
// token. The PKCS#11 context is intentionally kept open for the process
// lifetime so the signer remains valid.
func OpenHSMKey(lib, tokenLabel, keyLabel, pin string) (crypto.Signer, error) {
	ctx, err := crypto11.Configure(&crypto11.Config{
		Path:       lib,
		TokenLabel: tokenLabel,
		Pin:        pin,
	})
	if err != nil {
		return nil, fmt.Errorf("PKCS#11 configure (lib=%s token=%s): %w", lib, tokenLabel, err)
	}
	// On success ctx stays open: the returned signer needs it.
	signer, err := findOrGenerateHSMKey(ctx, tokenLabel, keyLabel)
	if err != nil {
		_ = ctx.Close()
		return nil, err
	}
	return signer, nil
}

// findOrGenerateHSMKey returns the key pair with the label keyLabel, and
// generates it when the token has none.
func findOrGenerateHSMKey(ctx *crypto11.Context, tokenLabel, keyLabel string) (crypto.Signer, error) {
	// FindKeyPair reports a missing key as an error like any other, so the
	// key pairs are listed.
	found, err := ctx.FindKeyPairs(nil, []byte(keyLabel))
	if err != nil {
		return nil, fmt.Errorf("PKCS#11 FindKeyPairs (label=%s): %w", keyLabel, err)
	}
	if len(found) > 0 {
		return found[0], nil
	}

	log.Printf("pki: key %q not found on HSM token %q, generating new ECDSA P-384 CA key", keyLabel, tokenLabel) //nolint:gosec // G706: %q escapes the values, which are operator configuration
	// A key pair is found again only when it has an ID.
	id := make([]byte, 16)
	if _, err = rand.Read(id); err != nil {
		return nil, fmt.Errorf("failed to generate the ID of the CA key: %w", err)
	}
	signer, err := ctx.GenerateECDSAKeyPairWithLabel(id, []byte(keyLabel), elliptic.P384())
	if err != nil {
		return nil, fmt.Errorf("PKCS#11 GenerateECDSAKeyPairWithLabel (label=%s): %w", keyLabel, err)
	}
	return signer, nil
}

// generateCACert creates a self-signed CA certificate valid for lifetime using
// the given signer and writes it to certPath (PEM, 0o644).
func generateCACert(certPath string, signer crypto.Signer, lifetime time.Duration) error {
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("failed to generate CA serial number: %w", err)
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

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		return fmt.Errorf("failed to create HSM CA certificate: %w", err)
	}

	f, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644) //nolint:gosec // certPath is operator configuration
	if err != nil {
		return fmt.Errorf("failed to write CA cert %s: %w", certPath, err)
	}
	if encErr := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: certDER}); encErr != nil {
		_ = f.Close()
		return fmt.Errorf("failed to write CA cert %s: %w", certPath, encErr)
	}
	if closeErr := f.Close(); closeErr != nil {
		return fmt.Errorf("failed to write CA cert %s: %w", certPath, closeErr)
	}
	return nil
}
