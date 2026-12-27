// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package exthost

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"time"

	platformpki "dev.vute.tech/Bor/platform/pki"
	"github.com/VuteTech/Bor/server/pkg/ext"
)

var (
	errNoCARotation      = errors.New("ext: the certificate authority cannot be rotated on this server")
	errCARestartRequired = errors.New("ext: a CA certificate was installed and the server has not been restarted yet; restart it first")
)

func caCertificate(cert *x509.Certificate) ext.CACertificate {
	return ext.CACertificate{
		Subject:     cert.Subject.String(),
		Issuer:      cert.Issuer.String(),
		SelfSigned:  bytes.Equal(cert.RawSubject, cert.RawIssuer),
		NotBefore:   cert.NotBefore,
		NotAfter:    cert.NotAfter,
		Fingerprint: platformpki.CertFingerprint(cert),
	}
}

// caRotator rotates one of the server's CAs for a module.
type caRotator struct {
	deps   *Deps
	module string
	// postQuantum selects the post-quantum CA instead of the classical one.
	postQuantum bool
}

func (p *pkiHost) classical() caRotator { return caRotator{deps: p.deps, module: p.module} }

// PostQuantumCA implements ext.PostQuantumPKI.
func (p *pkiHost) PostQuantumCA() ext.CARotator {
	if p.deps.CATrust == nil || p.deps.PostQuantumCACert == nil {
		return nil
	}
	return caRotator{deps: p.deps, module: p.module, postQuantum: true}
}

// running is the signing certificate the server runs with.
func (c caRotator) running() *x509.Certificate {
	if c.postQuantum {
		return c.deps.PostQuantumCACert
	}
	return c.deps.CACert
}

// name is how the log refers to the CA.
func (c caRotator) name() string {
	if c.postQuantum {
		return "post-quantum CA"
	}
	return "CA"
}

// rotation returns the rotation state, or an error when the server has
// none.
func (c caRotator) rotation() (platformpki.CARotation, error) {
	if c.deps.CATrust == nil || c.running() == nil {
		return platformpki.CARotation{}, errNoCARotation
	}
	if !c.postQuantum {
		return c.deps.CATrust.Rotation(), nil
	}
	rot, ok := c.deps.CATrust.PostQuantumRotation()
	if !ok {
		return platformpki.CARotation{}, errNoCARotation
	}
	return rot, nil
}

// restartPending reports whether the CA on disk differs from the one the
// server runs with.
func (c caRotator) restartPending(rot platformpki.CARotation) (bool, error) {
	onDisk, err := platformpki.LoadCAChain(rot.Store.CertPath)
	if err != nil {
		return false, fmt.Errorf("ext: reading the CA certificate file: %w", err)
	}
	return !onDisk.Signing.Equal(c.running()), nil
}

// root is the top of the CA the server runs with, nil when it is unknown.
func (c caRotator) root(rot platformpki.CARotation) *ext.CACertificate {
	top := c.running()
	if chain, err := platformpki.LoadCAChain(rot.Store.CertPath); err == nil && chain.Signing.Equal(top) && len(chain.Issuers) > 0 {
		top = chain.Issuers[len(chain.Issuers)-1]
	}
	cert := caCertificate(top)
	if !cert.SelfSigned {
		return nil
	}
	return &cert
}

// changed makes a rotation step visible: the server recomputes what it
// trusts and asks the connected agents to fetch it.
func (c caRotator) changed(step string) error {
	if err := c.deps.CATrust.Reload(); err != nil {
		return fmt.Errorf("ext: reloading the CA trust: %w", err)
	}
	asked := 0
	if c.deps.RequestMetadata != nil {
		asked = c.deps.RequestMetadata()
	}
	log.Printf("ext: module %q: %s rotation: %s; %d connected agent(s) asked to update their CA certificates", c.module, c.name(), step, asked)
	return nil
}

func (c caRotator) CARotationStatus(ctx context.Context) (ext.CARotationStatus, error) {
	rot, err := c.rotation()
	if err != nil {
		return ext.CARotationStatus{}, err
	}
	active := caCertificate(c.running())
	st := ext.CARotationStatus{Supported: rot.Supported(), Active: &active, Root: c.root(rot)}
	if !st.Supported {
		st.UnsupportedReason = platformpki.ErrRotationUnsupported.Error()
		return st, nil
	}
	staged, err := rot.Staged()
	if err != nil {
		return st, fmt.Errorf("ext: reading the staged CA: %w", err)
	}
	if staged != nil {
		next := caCertificate(staged.Signing)
		st.Staged = &next
	}
	st.StagedRequestPending = rot.StagedRequestPending()
	previous, err := rot.Previous()
	if err != nil {
		return st, fmt.Errorf("ext: reading the previous CAs: %w", err)
	}
	for _, cert := range previous {
		st.Previous = append(st.Previous, caCertificate(cert))
	}
	// An activation is pending when the CA the server runs with has
	// already moved to the previous CAs.
	for _, cert := range previous {
		if cert.Equal(c.running()) {
			st.ActivationPending = true
		}
	}

	if c.deps.CATrustStats != nil {
		_, sha := c.deps.CATrust.AgentTrust()
		issuers := []string{c.deps.CATrust.ActiveIssuer()}
		if pq := c.deps.CATrust.PostQuantumIssuer(); pq != "" {
			issuers = append(issuers, pq)
		}
		stats, statsErr := c.deps.CATrustStats(ctx, sha, issuers)
		if statsErr != nil {
			return st, fmt.Errorf("ext: %w", statsErr)
		}
		st.Nodes, st.NodesHoldingTrust = stats.Nodes, stats.HoldingBundle
		st.NodesNeverReported, st.NodesOnOtherCA = stats.NeverReported, stats.OtherIssuer
		st.LaggingNodes = stats.Lagging
	}
	return st, nil
}

// stageable checks that a new CA may be staged now.
func (c caRotator) stageable() (platformpki.CARotation, error) {
	rot, err := c.rotation()
	if err != nil {
		return rot, err
	}
	pending, err := c.restartPending(rot)
	if err != nil {
		return rot, err
	}
	if pending {
		return rot, errCARestartRequired
	}
	return rot, nil
}

func (c caRotator) StageCA(_ context.Context, lifetime time.Duration) (ext.CACertificate, error) {
	rot, err := c.stageable()
	if err != nil {
		return ext.CACertificate{}, err
	}
	if lifetime <= 0 {
		lifetime = c.deps.CALifetime
	}
	chain, err := rot.StageSelfSigned(lifetime)
	if err != nil {
		return ext.CACertificate{}, err
	}
	if changedErr := c.changed(fmt.Sprintf("staged the new self-signed CA %q", chain.Signing.Subject)); changedErr != nil {
		return ext.CACertificate{}, changedErr
	}
	return caCertificate(chain.Signing), nil
}

func (c caRotator) StageCARequest(_ context.Context, commonName string) ([]byte, error) {
	rot, err := c.stageable()
	if err != nil {
		return nil, err
	}
	csrPEM, err := rot.StageRequest(commonName)
	if err != nil {
		return nil, err
	}
	log.Printf("ext: module %q: %s rotation: created the key and signing request of a new CA", c.module, c.name())
	return csrPEM, nil
}

func (c caRotator) InstallStagedCA(_ context.Context, bundlePEM []byte) (ext.CACertificate, error) {
	rot, err := c.stageable()
	if err != nil {
		return ext.CACertificate{}, err
	}
	chain, err := rot.StageInstall(bundlePEM)
	if err != nil {
		return ext.CACertificate{}, err
	}
	if changedErr := c.changed(fmt.Sprintf("staged the new CA %q issued by %q", chain.Signing.Subject, chain.Signing.Issuer)); changedErr != nil {
		return ext.CACertificate{}, changedErr
	}
	return caCertificate(chain.Signing), nil
}

func (c caRotator) DiscardStagedCA(_ context.Context) error {
	rot, err := c.rotation()
	if err != nil {
		return err
	}
	if discardErr := rot.Discard(); discardErr != nil {
		return discardErr
	}
	return c.changed("discarded the staged CA")
}

func (c caRotator) ActivateStagedCA(_ context.Context) (ext.CACertificate, error) {
	rot, err := c.stageable()
	if err != nil {
		return ext.CACertificate{}, err
	}
	chain, err := rot.Activate()
	if err != nil {
		return ext.CACertificate{}, err
	}
	if changedErr := c.changed(fmt.Sprintf("activated the CA %q; it is used from the next restart", chain.Signing.Subject)); changedErr != nil {
		return ext.CACertificate{}, changedErr
	}
	return caCertificate(chain.Signing), nil
}

func (c caRotator) RetirePreviousCAs(_ context.Context) (int, error) {
	rot, err := c.stageable()
	if err != nil {
		return 0, err
	}
	n, err := rot.RetirePrevious()
	if err != nil {
		return n, err
	}
	return n, c.changed(fmt.Sprintf("retired %d previous CA(s)", n))
}

// The classical CA is the one Host.PKI() itself rotates.

func (p *pkiHost) CARotationStatus(ctx context.Context) (ext.CARotationStatus, error) {
	return p.classical().CARotationStatus(ctx)
}

func (p *pkiHost) StageCA(ctx context.Context, lifetime time.Duration) (ext.CACertificate, error) {
	return p.classical().StageCA(ctx, lifetime)
}

func (p *pkiHost) StageCARequest(ctx context.Context, commonName string) ([]byte, error) {
	return p.classical().StageCARequest(ctx, commonName)
}

func (p *pkiHost) InstallStagedCA(ctx context.Context, bundlePEM []byte) (ext.CACertificate, error) {
	return p.classical().InstallStagedCA(ctx, bundlePEM)
}

func (p *pkiHost) DiscardStagedCA(ctx context.Context) error {
	return p.classical().DiscardStagedCA(ctx)
}

func (p *pkiHost) ActivateStagedCA(ctx context.Context) (ext.CACertificate, error) {
	return p.classical().ActivateStagedCA(ctx)
}

func (p *pkiHost) RetirePreviousCAs(ctx context.Context) (int, error) {
	return p.classical().RetirePreviousCAs(ctx)
}

var (
	_ ext.CARotator      = (*pkiHost)(nil)
	_ ext.PostQuantumPKI = (*pkiHost)(nil)
)
