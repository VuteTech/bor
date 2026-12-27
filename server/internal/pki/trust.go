// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package pki

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"

	platformpki "dev.vute.tech/Bor/platform/pki"
)

// TrustState is what a running server trusts and tells agents to trust. It
// follows the rotation state on disk: call Reload after every rotation
// step.
type TrustState struct {
	active         *platformpki.CAChain // the CA the server runs with
	includeIssuers bool                 // agent trust "chain": hand out the issuers too
	store          platformpki.CAStore
	rotation       platformpki.CARotation

	mu          sync.RWMutex
	postQuantum *platformpki.PostQuantumCA // nil when there is none
	bundle      []byte
	bundleSHA   string
	clientCAs   *x509.CertPool
	// pqIssuers are the fingerprints of the post-quantum CA the server runs
	// with and of those it replaced.
	pqIssuers map[string]bool
}

// NewTrustState creates the trust state of a server running with the CA
// active, stored at store. With includeIssuers agents receive the
// authorities above each CA as well.
func NewTrustState(active *platformpki.CAChain, store platformpki.CAStore, includeIssuers bool) (*TrustState, error) {
	t := &TrustState{active: active, includeIssuers: includeIssuers, store: store, rotation: platformpki.CARotation{Store: store}}
	if err := t.Reload(); err != nil {
		return nil, err
	}
	return t, nil
}

// SetPostQuantum adds the post-quantum CA: agents are told to trust it and
// client certificates it issued are accepted. It runs next to the CA the
// server runs with, see platformpki.PostQuantumCA.
func (t *TrustState) SetPostQuantum(ca *platformpki.PostQuantumCA) error {
	t.mu.Lock()
	t.postQuantum = ca
	t.mu.Unlock()
	return t.Reload()
}

// PostQuantumIssuer returns the fingerprint of the post-quantum CA, or ""
// when there is none.
func (t *TrustState) PostQuantumIssuer() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.postQuantum == nil {
		return ""
	}
	return platformpki.CertFingerprint(t.postQuantum.Chain.Signing)
}

// IsPostQuantumIssuer reports whether fingerprint is the post-quantum CA or
// one it replaced whose certificates are still accepted.
func (t *TrustState) IsPostQuantumIssuer(fingerprint string) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.pqIssuers[fingerprint]
}

// PostQuantumRotation returns the rotation state of the post-quantum CA;
// ok is false when there is none.
func (t *TrustState) PostQuantumRotation() (rot platformpki.CARotation, ok bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.postQuantum == nil {
		return platformpki.CARotation{}, false
	}
	return t.postQuantum.Rotation(), true
}

// Reload recomputes the trust from the rotation state on disk.
//
// Agents are told to trust the CA the server runs with, the CA on disk when
// it differs (an activated CA waiting for the restart), the staged CA and
// the previous CAs. Client certificates are accepted from the running CA
// and the previous ones. Both apply to the post-quantum CA as well.
func (t *TrustState) Reload() error {
	chains, previous, err := t.rotation.Trusted(t.active)
	if err != nil {
		return err
	}
	pool := t.active.ClientCAPool()
	for _, cert := range previous {
		pool.AddCert(cert)
	}
	t.mu.RLock()
	postQuantum := t.postQuantum
	t.mu.RUnlock()
	pqIssuers := map[string]bool{}
	if postQuantum != nil {
		pqChains, pqPrevious, pqErr := postQuantum.Rotation().Trusted(postQuantum.Chain)
		if pqErr != nil {
			return fmt.Errorf("post-quantum CA: %w", pqErr)
		}
		chains = append(chains, pqChains...)
		for _, cert := range append(pqPrevious, postQuantum.Chain.Signing) {
			pool.AddCert(cert)
			pqIssuers[platformpki.CertFingerprint(cert)] = true
		}
	}

	// The certificates are ordered by fingerprint, so the bundle (and with
	// it the fingerprint agents report) depends only on which CAs are
	// trusted, not on which of them is active.
	certs := make(map[string]*x509.Certificate)
	for _, chain := range chains {
		certs[platformpki.CertFingerprint(chain.Signing)] = chain.Signing
		if t.includeIssuers {
			for _, issuer := range chain.Issuers {
				certs[platformpki.CertFingerprint(issuer)] = issuer
			}
		}
	}
	fingerprints := make([]string, 0, len(certs))
	for fp := range certs {
		fingerprints = append(fingerprints, fp)
	}
	sort.Strings(fingerprints)
	var bundle []byte
	for _, fp := range fingerprints {
		bundle = append(bundle, platformpki.EncodeCertPEM(certs[fp])...)
	}

	sum := sha256.Sum256(bundle)

	t.mu.Lock()
	t.bundle, t.bundleSHA, t.clientCAs, t.pqIssuers = bundle, hex.EncodeToString(sum[:]), pool, pqIssuers
	t.mu.Unlock()
	return nil
}

// AgentTrust returns the CA certificates agents must trust, in PEM, and
// their hex SHA-256 (what an agent that holds exactly this file reports).
func (t *TrustState) AgentTrust() (bundlePEM []byte, sha string) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.bundle, t.bundleSHA
}

// AgentTrustPEM is AgentTrust without the fingerprint.
func (t *TrustState) AgentTrustPEM() []byte {
	bundle, _ := t.AgentTrust()
	return bundle
}

// ClientCAs returns the pool client (agent) certificates are verified
// against.
func (t *TrustState) ClientCAs() *x509.CertPool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.clientCAs
}

// ActiveIssuer returns the fingerprint of the signing certificate the
// server issues agent certificates from.
func (t *TrustState) ActiveIssuer() string { return platformpki.CertFingerprint(t.active.Signing) }

// Rotation returns the rotation state this trust follows.
func (t *TrustState) Rotation() platformpki.CARotation { return t.rotation }
