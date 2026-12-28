// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"time"

	platformpki "dev.vute.tech/Bor/platform/pki"
	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/pki"
)

const enrollmentTokenTTL = 5 * time.Minute

// EnrollmentTokenStore persists pending enrollment tokens so they survive a
// server restart. Implemented by database.EnrollmentTokenRepository.
type EnrollmentTokenStore interface {
	Create(ctx context.Context, tokenHash, nodeGroupID string, expiresAt time.Time) error
	Consume(ctx context.Context, tokenHash string) (nodeGroupID string, expiresAt time.Time, found bool, err error)
}

// EnrollmentService manages enrollment tokens and agent certificate signing.
type EnrollmentService struct {
	reenrollClaim func(ctx context.Context, nodeName string) (string, bool, error)
	// reenrollOpen answers whether the node may enroll again into its
	// record, without using that up.
	reenrollOpen func(ctx context.Context, nodeID string) (bool, error)
	tokenStore   EnrollmentTokenStore

	caCert *x509.Certificate
	caKey  crypto.Signer
	// agentTrust overrides the CA certificate handed to agents; see
	// SetAgentTrustSource.
	agentTrust func() []byte

	nodeGroupSvc *NodeGroupService
	nodeSvc      *NodeService
	revokeRepo   *database.RevocationRepository

	// strictKeys rejects agent keys that are not approved under CNSA 1.0;
	// see SetStrictKeys.
	strictKeys bool

	// pqCert and pqKey are the post-quantum CA, which signs requests with
	// an ML-DSA key; nil when post-quantum issuing is off.
	pqCert *x509.Certificate
	pqKey  crypto.Signer
}

// ErrNoPostQuantumCA is returned for a certificate request with an ML-DSA
// key while post-quantum issuing is off.
var ErrNoPostQuantumCA = errors.New("ML-DSA keys are not accepted: the post-quantum CA is not enabled")

// SetPostQuantumCA makes requests with an ML-DSA key be signed by the
// post-quantum CA (see platformpki.PostQuantumCA). Requests with classical keys
// stay with the classical CA.
func (s *EnrollmentService) SetPostQuantumCA(cert *x509.Certificate, key crypto.Signer) {
	s.pqCert, s.pqKey = cert, key
}

// CanSign returns an error when no CA of this server signs the key of
// csrPEM, so that a caller can refuse before it uses up a token.
func (s *EnrollmentService) CanSign(csrPEM []byte) error {
	_, _, err := s.issuerFor(csrPEM)
	return err
}

// issuerFor returns the CA that signs csrPEM: the post-quantum CA for an
// ML-DSA key, the classical CA otherwise. Malformed CSRs go to the
// classical CA, whose SignCSR reports the error.
func (s *EnrollmentService) issuerFor(csrPEM []byte) (*x509.Certificate, crypto.Signer, error) {
	pub, err := pki.CSRPublicKey(csrPEM)
	if err != nil || !platformpki.IsMLDSA(pub) {
		return s.caCert, s.caKey, nil //nolint:nilerr // pki.SignCSR reports the parse error
	}
	if s.pqCert == nil || s.pqKey == nil {
		return nil, nil, ErrNoPostQuantumCA
	}
	return s.pqCert, s.pqKey, nil
}

// NewEnrollmentService creates a new EnrollmentService.
func NewEnrollmentService(caCert *x509.Certificate, caKey crypto.Signer, tokenStore EnrollmentTokenStore, nodeGroupSvc *NodeGroupService, nodeSvc *NodeService, revokeRepo *database.RevocationRepository) *EnrollmentService {
	return &EnrollmentService{
		tokenStore:   tokenStore,
		caCert:       caCert,
		caKey:        caKey,
		nodeGroupSvc: nodeGroupSvc,
		nodeSvc:      nodeSvc,
		revokeRepo:   revokeRepo,
	}
}

// hashToken returns the hex SHA-256 of a token. Only the hash is persisted,
// so a database compromise does not yield usable enrollment tokens.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CreateToken generates a short-lived, single-use enrollment token for a node group.
func (s *EnrollmentService) CreateToken(ctx context.Context, nodeGroupID string) (*models.EnrollmentToken, error) {
	if nodeGroupID == "" {
		return nil, fmt.Errorf("node_group_id is required")
	}

	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("failed to generate token: %w", err)
	}

	token := &models.EnrollmentToken{
		Token:       hex.EncodeToString(b),
		NodeGroupID: nodeGroupID,
		ExpiresAt:   time.Now().Add(enrollmentTokenTTL),
		Used:        false,
	}

	if err := s.tokenStore.Create(ctx, hashToken(token.Token), nodeGroupID, token.ExpiresAt); err != nil {
		return nil, fmt.Errorf("failed to store enrollment token: %w", err)
	}

	return token, nil
}

// ConsumeToken validates and consumes an enrollment token. Returns the
// associated node group ID on success. Consumption is atomic (the store
// deletes the token in the same operation that returns it), so a token can
// never be used twice even under concurrent enrollment attempts.
func (s *EnrollmentService) ConsumeToken(ctx context.Context, tokenStr string) (string, error) {
	nodeGroupID, expiresAt, found, err := s.tokenStore.Consume(ctx, hashToken(tokenStr))
	if err != nil {
		return "", fmt.Errorf("failed to consume enrollment token: %w", err)
	}
	if !found {
		return "", fmt.Errorf("invalid enrollment token")
	}
	if time.Now().After(expiresAt) {
		return "", fmt.Errorf("enrollment token expired")
	}

	return nodeGroupID, nil
}

// ErrKeyNotApproved is returned by SignCSR and RenewCertificate when strict
// key checking is enabled and the requested key is not CNSA-approved.
var ErrKeyNotApproved = errors.New("certificate request key rejected (BOR_CRYPTO_STRICT)")

// SetStrictKeys controls agent keys that are accepted by the compliance
// baseline but not approved under CNSA 1.0 (ECDSA P-256, Ed25519). With
// strict set they are refused; otherwise the certificate is issued and a
// warning is logged so administrators can find agents still to upgrade.
func (s *EnrollmentService) SetStrictKeys(strict bool) {
	s.strictKeys = strict
}

// checkKeyPolicy applies the SetStrictKeys policy to the key in csrPEM.
// Malformed CSRs pass here and are rejected by pki.SignCSR.
func (s *EnrollmentService) checkKeyPolicy(csrPEM []byte, nodeName string) error {
	pub, err := pki.CSRPublicKey(csrPEM)
	if err != nil {
		return nil //nolint:nilerr // pki.SignCSR reports the parse error
	}
	keyErr := pki.CheckCNSAPublicKey(pub)
	if keyErr == nil {
		return nil
	}
	if s.strictKeys {
		return fmt.Errorf("%w: %w", ErrKeyNotApproved, keyErr)
	}
	log.Printf("WARNING: node %s requested a certificate with a key that is not CNSA-approved (%v); upgrade the agent", nodeName, keyErr)
	return nil
}

// SignCSR signs a PEM-encoded certificate signing request with the internal CA.
// The issued certificate's Common Name is forced to subjectCN (the
// server-assigned node name) so an enrolling agent cannot request an arbitrary
// identity. Returns the signed cert PEM, serial hex, and notAfter time.
func (s *EnrollmentService) SignCSR(csrPEM []byte, subjectCN string) (certPEM []byte, serial string, notAfter time.Time, err error) {
	if policyErr := s.checkKeyPolicy(csrPEM, subjectCN); policyErr != nil {
		return nil, "", time.Time{}, policyErr
	}
	caCert, caKey, err := s.issuerFor(csrPEM)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	return pki.SignCSR(csrPEM, caCert, caKey, subjectCN)
}

// SetNodeCertificate persists the cert serial and notAfter for an enrolled node.
func (s *EnrollmentService) SetNodeCertificate(ctx context.Context, nodeID, serial string, notAfter time.Time) error {
	return s.nodeSvc.UpdateNodeCertificate(ctx, nodeID, serial, notAfter)
}

// ErrStaleCertificate is returned by RenewCertificate when the node
// authenticated with a certificate it no longer holds.
var ErrStaleCertificate = database.ErrStaleCertificate

// RenewCertificate signs a new CSR for an existing node (cert renewal).
// nodeName is the authoritative identity (CN) carried over from the node's
// existing certificate; it is forced onto the renewed certificate.
// presentedSerial is the certificate the node authenticated with. That
// certificate stays valid until the node first connects with the new one
// (ConfirmCertificateInUse), so a lost response can be retried; any
// certificate it supersedes is revoked. Earlier revocations are kept.
// It returns the certificate and the fingerprint of the CA that signed it.
func (s *EnrollmentService) RenewCertificate(ctx context.Context, nodeID, nodeName, presentedSerial string, csrPEM []byte) (certPEM []byte, issuer string, err error) {
	if policyErr := s.checkKeyPolicy(csrPEM, nodeName); policyErr != nil {
		return nil, "", policyErr
	}
	caCert, caKey, err := s.issuerFor(csrPEM)
	if err != nil {
		return nil, "", err
	}
	certPEM, serial, notAfter, err := pki.SignCSR(csrPEM, caCert, caKey, nodeName)
	if err != nil {
		return nil, "", fmt.Errorf("failed to sign renewal CSR: %w", err)
	}
	revoked, err := s.revokeRepo.RotateCertificate(ctx, nodeID, presentedSerial, serial, notAfter)
	if err != nil {
		return nil, "", fmt.Errorf("failed to record renewed certificate: %w", err)
	}
	for _, r := range revoked {
		log.Printf("Revoked superseded certificate %s of node %s", r, nodeName)
	}
	return certPEM, platformpki.CertFingerprint(caCert), nil
}

// ConfirmCertificateInUse is called when a node connects with the
// certificate presentedSerial. Once the renewed certificate is in use, the
// one it replaced is revoked.
func (s *EnrollmentService) ConfirmCertificateInUse(ctx context.Context, nodeID, presentedSerial string) error {
	revoked, err := s.revokeRepo.ConfirmCertificateInUse(ctx, nodeID, presentedSerial)
	if err != nil {
		return err
	}
	if revoked != "" {
		log.Printf("Node %s connected with its renewed certificate; revoked the previous certificate %s", nodeID, revoked)
	}
	return nil
}

// IsRevoked reports whether the certificate serial has been revoked.
func (s *EnrollmentService) IsRevoked(ctx context.Context, serial string) (bool, error) {
	return s.revokeRepo.IsRevoked(ctx, serial)
}

// RevokeNode revokes every certificate the node holds: the current one and,
// shortly after a renewal, the one it replaced. It returns the serials.
func (s *EnrollmentService) RevokeNode(ctx context.Context, nodeID, reason string) ([]string, error) {
	return s.revokeRepo.RevokeNode(ctx, nodeID, reason)
}

// CreateNodeOnEnroll creates a Node record in the database for a newly
// enrolled agent. It rejects a name that already belongs to another node,
// because the node name is the authoritative mTLS identity (CN) and must be
// unique — otherwise a new enrollment could shadow an existing node's identity.
func (s *EnrollmentService) CreateNodeOnEnroll(ctx context.Context, nodeName, nodeGroupID string) (string, error) {
	existing, err := s.nodeSvc.GetNodeByName(ctx, nodeName)
	if err != nil {
		return "", fmt.Errorf("failed to check for existing node: %w", err)
	}
	if existing != nil {
		// A node restored after it was marked as lost may enroll again
		// into its record, once, while the window an administrator opened
		// is open. Its group memberships stay as they are.
		if s.reenrollClaim != nil {
			id, ok, cerr := s.reenrollClaim(ctx, nodeName)
			if cerr != nil {
				return "", fmt.Errorf("failed to check re-enrollment: %w", cerr)
			}
			if ok {
				return id, nil
			}
		}
		return "", fmt.Errorf("a node named %q already exists; delete it before re-enrolling", nodeName)
	}

	node := &models.Node{
		Name: nodeName,
	}
	if err := s.nodeSvc.CreateNode(ctx, node); err != nil {
		return "", fmt.Errorf("failed to create node: %w", err)
	}
	if nodeGroupID != "" {
		if err := s.nodeSvc.AddNodeToGroup(ctx, node.ID, nodeGroupID); err != nil {
			// Without its group the record would hold the name: the next
			// enrollment of this machine would be refused as a duplicate.
			if delErr := s.nodeSvc.DeleteNode(context.WithoutCancel(ctx), node.ID); delErr != nil {
				log.Printf("Failed to remove the record of node %s after its enrollment failed: %v", node.ID, delErr)
			}
			return "", fmt.Errorf("failed to assign node to group: %w", err)
		}
	}
	return node.ID, nil
}

// CheckNodeName answers whether a node may enroll under nodeName: the name
// is free, or it belongs to a restored node that may enroll again. It
// changes nothing, so that it can run before the enrollment token is used
// up; CreateNodeOnEnroll decides.
func (s *EnrollmentService) CheckNodeName(ctx context.Context, nodeName string) error {
	if s.nodeSvc == nil {
		return nil
	}
	existing, err := s.nodeSvc.GetNodeByName(ctx, nodeName)
	if err != nil {
		return fmt.Errorf("failed to check for existing node: %w", err)
	}
	if existing == nil {
		return nil
	}
	if s.reenrollOpen != nil {
		if open, openErr := s.reenrollOpen(ctx, existing.ID); openErr == nil && open {
			return nil
		}
	}
	return fmt.Errorf("a node named %q already exists; delete it before re-enrolling", nodeName)
}

// SetReenrollOpen sets the check behind CheckNodeName. Call it before the
// service handles requests.
func (s *EnrollmentService) SetReenrollOpen(open func(ctx context.Context, nodeID string) (bool, error)) {
	s.reenrollOpen = open
}

// AddNodeToGroups puts a node into further node groups.
func (s *EnrollmentService) AddNodeToGroups(ctx context.Context, nodeID string, groupIDs []string) error {
	for _, id := range groupIDs {
		if err := s.nodeSvc.AddNodeToGroup(ctx, nodeID, id); err != nil {
			return fmt.Errorf("failed to assign node to group: %w", err)
		}
	}
	return nil
}

// SetReenrollClaim sets the check that lets a restored node enroll again
// into its existing record. Call it before the service handles requests.
func (s *EnrollmentService) SetReenrollClaim(claim func(ctx context.Context, nodeName string) (string, bool, error)) {
	s.reenrollClaim = claim
}

// SetAgentTrustSource sets where the CA certificates agents receive at
// enrollment and verify the server against come from. It is asked on every
// enrollment, so it can follow a CA replacement. Without it agents get the
// signing certificate. Call it before the service handles requests.
func (s *EnrollmentService) SetAgentTrustSource(source func() []byte) {
	s.agentTrust = source
}

// GetCACertPEM returns the CA certificates agents trust, in PEM format: the
// signing certificate, or the bundle of SetAgentTrustSource.
func (s *EnrollmentService) GetCACertPEM() []byte {
	if s.agentTrust != nil {
		if trust := s.agentTrust(); len(trust) > 0 {
			return trust
		}
	}
	return platformpki.EncodeCertPEM(s.caCert)
}

// IssueNetworkCertificate signs a node's request for a device
// certificate of a Network policy with the server's CA and returns the
// certificate and the CA certificate, both in PEM.
func (s *EnrollmentService) IssueNetworkCertificate(csrPEM []byte, commonName string, dnsNames []string, validity time.Duration) (certPEM, chainPEM []byte, cert *x509.Certificate, err error) {
	if s.caCert == nil || s.caKey == nil {
		return nil, nil, nil, fmt.Errorf("the server has no certificate authority")
	}
	certPEM, cert, err = pki.SignNetworkCSR(csrPEM, s.caCert, s.caKey, commonName, dnsNames, validity)
	if err != nil {
		return nil, nil, nil, err
	}
	return certPEM, platformpki.EncodeCertPEM(s.caCert), cert, nil
}
