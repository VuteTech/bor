// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/escrow"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/tang"
	auditpb "github.com/VuteTech/Bor/server/pkg/grpc/audit"
)

// The built-in Tang responder: network-bound unlocking with one exchange
// key per node, so a single machine can be cut off, and every unlock is
// audited. It speaks the Tang protocol to unmodified Clevis clients.

// Errors of the responder.
var (
	// ErrTangResponderDisabled: the server does not run the responder.
	ErrTangResponderDisabled = errors.New("the Bor Tang responder is not enabled on this server (BOR_TANG_LISTEN and BOR_TANG_URL)")
	// ErrTangKeyUnknown: no node key has the requested id.
	ErrTangKeyUnknown = errors.New("unknown key")
	// ErrTangKeyDisabled: the node's key was disabled (lost or stolen).
	ErrTangKeyDisabled = errors.New("this key is disabled")
)

// tangResponderEnabled lets the policy validation know whether a policy may
// select the responder.
var tangResponderEnabled atomic.Bool

// aadTangScope separates responder keys from recovery keys in the sealing
// AAD, which is built from (scope, owner, record id).
const aadTangScope = "tang-responder"

// TangResponderService manages the responder's keys and answers recovery
// requests.
type TangResponderService struct {
	repo      *database.TangResponderRepository
	escrowSvc *escrow.Service
	auditSvc  *AuditService
	url       string

	// The signing key is needed for every binding: kept unsealed in memory
	// once loaded.
	mu        sync.Mutex
	signing   *tang.PrivateKey
	sigThp    string
	signingID string
	// recoveries counts unlock requests by result; may be nil.
	recoveries *prometheus.CounterVec
	// denied remembers when a refusal was last audited per key: a machine
	// that is refused retries every second from its initramfs.
	denied map[string]time.Time
}

// deniedAuditInterval spaces the audit events of one refused key.
const deniedAuditInterval = 10 * time.Minute

// auditDenial reports whether a refusal for kid should be audited now.
func (s *TangResponderService) auditDenial(kid string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.denied == nil {
		s.denied = map[string]time.Time{}
	}
	if last, ok := s.denied[kid]; ok && now.Sub(last) < deniedAuditInterval {
		return false
	}
	s.denied[kid] = now
	return true
}

// NewTangResponderService creates the service. url is the address clients
// reach the responder at from the initramfs; an empty url leaves the
// responder disabled.
func NewTangResponderService(repo *database.TangResponderRepository, escrowSvc *escrow.Service, auditSvc *AuditService, url string) *TangResponderService {
	s := &TangResponderService{repo: repo, escrowSvc: escrowSvc, auditSvc: auditSvc, url: url}
	tangResponderEnabled.Store(s.Enabled())
	return s
}

// WithMetrics wires the unlock request counter.
func (s *TangResponderService) WithMetrics(recoveries *prometheus.CounterVec) *TangResponderService {
	s.recoveries = recoveries
	return s
}

func (s *TangResponderService) count(result string) {
	if s.recoveries != nil {
		s.recoveries.WithLabelValues(result).Inc()
	}
}

// Enabled reports whether the responder can serve: it has a public URL and
// a key-encryption key to protect its private keys with.
func (s *TangResponderService) Enabled() bool {
	return s != nil && s.url != "" && s.escrowSvc.Configured()
}

func (s *TangResponderService) seal(key *tang.PrivateKey, owner, id string) (*database.TangKeyRow, error) {
	thp, err := tang.Thumbprint(&key.Public)
	if err != nil {
		return nil, err
	}
	pub, err := json.Marshal(&key.Public)
	if err != nil {
		return nil, err
	}
	wrapped, ct, kekID, err := s.escrowSvc.Seal(key.D, aadTangScope, owner, id)
	if err != nil {
		return nil, err
	}
	return &database.TangKeyRow{ID: id, Thumbprint: thp, PublicJWK: pub, KEKID: kekID, WrappedDEK: wrapped, Ciphertext: ct}, nil
}

func (s *TangResponderService) open(row *database.TangKeyRow, owner string) (*tang.PrivateKey, error) {
	d, err := s.escrowSvc.Open(row.WrappedDEK, row.Ciphertext, row.KEKID, aadTangScope, owner, row.ID)
	if err != nil {
		return nil, err
	}
	key := &tang.PrivateKey{D: d}
	if err := json.Unmarshal(row.PublicJWK, &key.Public); err != nil {
		return nil, fmt.Errorf("tang: stored public key: %w", err)
	}
	return key, nil
}

// signingKey returns the server's signing key, creating it on first use.
func (s *TangResponderService) signingKey(ctx context.Context) (*tang.PrivateKey, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The newest key in the database is the one in use: a key rotated on
	// another replica is picked up here. The unsealed key is kept while
	// the row stays the same.
	row, err := s.repo.LatestSigningKey(ctx)
	if err == nil && s.signing != nil && row.ID == s.signingID {
		return s.signing, s.sigThp, nil
	}
	if errors.Is(err, database.ErrTangKeyNotFound) {
		key, gerr := tang.GenerateSigningKey()
		if gerr != nil {
			return nil, "", gerr
		}
		row, err = s.seal(key, "signing", uuid.NewString())
		if err != nil {
			return nil, "", err
		}
		if ierr := s.repo.InsertSigningKey(ctx, row); ierr != nil {
			return nil, "", ierr
		}
		s.emit(ctx, "system", "tang.signing_key_created", true, "tang_key", row.Thumbprint, "", nil)
		// Another replica may have created one at the same moment: the
		// newest row wins for everybody.
		row, err = s.repo.LatestSigningKey(ctx)
	}
	if err != nil {
		return nil, "", err
	}
	key, err := s.open(row, "signing")
	if err != nil {
		return nil, "", err
	}
	s.signing, s.sigThp, s.signingID = key, row.Thumbprint, row.ID
	return key, row.Thumbprint, nil
}

// Binding returns what a node binds its volumes with: the responder URL,
// the signing thumbprint and an advertisement that holds this node's
// exchange key only. The node's key is created on first use. A node whose
// key is disabled gets no binding.
func (s *TangResponderService) Binding(ctx context.Context, node *models.Node) (url, thumbprint string, advertisement []byte, err error) {
	if !s.Enabled() {
		return "", "", nil, ErrTangResponderDisabled
	}
	signing, sigThp, err := s.signingKey(ctx)
	if err != nil {
		return "", "", nil, err
	}
	row, err := s.repo.NodeKeyByNode(ctx, node.ID)
	if errors.Is(err, database.ErrTangKeyNotFound) {
		key, gerr := tang.GenerateExchangeKey()
		if gerr != nil {
			return "", "", nil, gerr
		}
		fresh, serr := s.seal(key, node.ID, uuid.NewString())
		for i := range key.D {
			key.D[i] = 0
		}
		if serr != nil {
			return "", "", nil, serr
		}
		fresh.NodeID = node.ID
		created, ierr := s.repo.InsertNodeKey(ctx, fresh)
		if ierr != nil {
			return "", "", nil, ierr
		}
		if created {
			s.emit(ctx, node.Name, "tang.node_key_created", true, "node", node.ID, "", map[string]interface{}{"kid": fresh.Thumbprint})
		}
		row, err = s.repo.NodeKeyByNode(ctx, node.ID)
	}
	if err != nil {
		return "", "", nil, err
	}
	if row.Status != "active" {
		return "", "", nil, ErrTangKeyDisabled
	}
	var pub tang.JWK
	if err = json.Unmarshal(row.PublicJWK, &pub); err != nil {
		return "", "", nil, fmt.Errorf("tang: stored public key: %w", err)
	}
	adv, err := tang.BuildAdvertisement(signing, &pub)
	if err != nil {
		return "", "", nil, err
	}
	return s.url, sigThp, adv, nil
}

// PublicAdvertisement is what /adv serves to anybody: the signing key
// alone. Exchange keys are handed out per node over the agent channel, so
// a client that asks the responder directly finds nothing to bind to.
func (s *TangResponderService) PublicAdvertisement(ctx context.Context) ([]byte, error) {
	if !s.Enabled() {
		return nil, ErrTangResponderDisabled
	}
	signing, _, err := s.signingKey(ctx)
	if err != nil {
		return nil, err
	}
	return tang.BuildAdvertisement(signing)
}

// Recover answers a recovery request for the exchange key kid. allowed
// tells whether the request came from a permitted network. Every outcome
// except an unknown key is audited with the node and the source address.
func (s *TangResponderService) Recover(ctx context.Context, kid string, request []byte, srcIP string, allowed bool) ([]byte, error) {
	if !s.Enabled() {
		return nil, ErrTangResponderDisabled
	}
	row, err := s.repo.NodeKeyByThumbprint(ctx, kid)
	if errors.Is(err, database.ErrTangKeyNotFound) {
		s.count("unknown_key")
		return nil, ErrTangKeyUnknown
	}
	if err != nil {
		s.count("error")
		return nil, err
	}
	deny := func(reason string) {
		s.count("denied")
		if !s.auditDenial(kid, time.Now()) {
			return
		}
		s.emit(ctx, row.NodeName, "tang.recovery_denied", false, "node", row.NodeID, srcIP,
			map[string]interface{}{"kid": kid, "reason": reason})
	}
	if row.Status != "active" {
		deny("the node's key is disabled")
		return nil, ErrTangKeyDisabled
	}
	if !allowed {
		deny("the request came from a network that is not allowed")
		return nil, ErrTangKeyDisabled
	}
	key, err := s.open(row, row.NodeID)
	if err != nil {
		s.count("error")
		return nil, err
	}
	reply, err := tang.Recover(key.D, request)
	for i := range key.D {
		key.D[i] = 0
	}
	if err != nil {
		s.count("bad_request")
		return nil, err
	}
	s.count("answered")
	if err := s.repo.RecordUse(ctx, row.ID); err != nil {
		log.Printf("WARNING: tang responder: %v", err)
	}
	s.emit(ctx, row.NodeName, "tang.recovery", true, "node", row.NodeID, srcIP, map[string]interface{}{"kid": kid})
	return reply, nil
}

// DisableNode stops answering for a node (lost or stolen machine). It
// reports whether the node had an active key.
func (s *TangResponderService) DisableNode(ctx context.Context, nodeID, reason string) (bool, error) {
	if s == nil {
		return false, nil
	}
	return s.repo.DisableNodeKey(ctx, nodeID, reason)
}

// TangResponderStatus describes the responder for the settings page.
type TangResponderStatus struct {
	Enabled           bool       `json:"enabled"`
	URL               string     `json:"url,omitempty"`
	SigningThumbprint string     `json:"signing_thumbprint,omitempty"`
	SigningKeySince   *time.Time `json:"signing_key_since,omitempty"`
	NodeKeys          int        `json:"node_keys"`
	DisabledNodeKeys  int        `json:"disabled_node_keys"`
}

// Status returns the state of the responder.
func (s *TangResponderService) Status(ctx context.Context) *TangResponderStatus {
	if !s.Enabled() {
		return &TangResponderStatus{}
	}
	st := &TangResponderStatus{Enabled: true, URL: s.url}
	if row, err := s.repo.LatestSigningKey(ctx); err == nil {
		st.SigningThumbprint = row.Thumbprint
		st.SigningKeySince = &row.CreatedAt
	}
	if total, disabled, err := s.repo.CountNodeKeys(ctx); err == nil {
		st.NodeKeys, st.DisabledNodeKeys = total, disabled
	}
	return st
}

// RotateSigningKey replaces the key that signs advertisements. The node
// exchange keys stay, so every existing binding keeps unlocking; agents
// see the new thumbprint on their next sync and bind again with it.
func (s *TangResponderService) RotateSigningKey(ctx context.Context, actor, srcIP string) (string, error) {
	if !s.Enabled() {
		return "", ErrTangResponderDisabled
	}
	key, err := tang.GenerateSigningKey()
	if err != nil {
		return "", err
	}
	row, err := s.seal(key, "signing", uuid.NewString())
	for i := range key.D {
		key.D[i] = 0
	}
	if err == nil {
		err = s.repo.InsertSigningKey(ctx, row)
	}
	thp := ""
	if row != nil {
		thp = row.Thumbprint
	}
	s.emit(ctx, actor, "tang.signing_key_rotated", err == nil, "tang_key", thp, srcIP, nil)
	return thp, err
}

// RewrapKeys moves the responder's keys to the current key-encryption
// key, in bounded batches. Without it the keys would become unreadable,
// and machines would stop unlocking, once a previous key-encryption key is
// removed from the configuration.
func (s *TangResponderService) RewrapKeys(ctx context.Context) {
	if !s.Enabled() {
		return
	}
	current := s.escrowSvc.KEKID()
	rows, err := s.repo.ListKeysForRewrap(ctx, current, 100)
	if err != nil {
		log.Printf("WARNING: tang responder: list keys for rewrap: %v", err)
		return
	}
	done := 0
	for i := range rows {
		row := &rows[i]
		owner := row.NodeID
		if owner == "" {
			owner = "signing"
		}
		old := row.KEKID
		wrapped, ct, kekID, rerr := s.escrowSvc.Rewrap(row.WrappedDEK, row.Ciphertext, old, aadTangScope, owner, row.ID)
		if rerr != nil {
			log.Printf("WARNING: tang responder: rewrap key %s: %v", row.ID, rerr)
			continue
		}
		row.KEKID, row.WrappedDEK, row.Ciphertext = kekID, wrapped, ct
		if uerr := s.repo.UpdateKeyWrapping(ctx, row, old); uerr != nil {
			log.Printf("WARNING: %v", uerr)
			continue
		}
		done++
	}
	if done > 0 {
		log.Printf("tang responder: rewrapped %d key(s) to KEK %q", done, current)
	}
}

// TangNodeKeyInfo describes a node's responder key for the UI.
type TangNodeKeyInfo struct {
	Status     string     `json:"status"` // active | disabled
	Thumbprint string     `json:"thumbprint"`
	DisabledAt *time.Time `json:"disabled_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	UseCount   int64      `json:"use_count"`
}

// NodeKeyInfo returns the node's responder key, nil when it has none.
func (s *TangResponderService) NodeKeyInfo(ctx context.Context, nodeID string) *TangNodeKeyInfo {
	if s == nil {
		return nil
	}
	row, err := s.repo.NodeKeyByNode(ctx, nodeID)
	if err != nil {
		return nil
	}
	return &TangNodeKeyInfo{Status: row.Status, Thumbprint: row.Thumbprint, DisabledAt: row.DisabledAt, LastUsedAt: row.LastUsedAt, UseCount: row.UseCount}
}

func (s *TangResponderService) emit(ctx context.Context, actor, action string, success bool, resourceType, resourceID, srcIP string, details map[string]interface{}) {
	emitServiceAudit(ctx, s.auditSvc, actor, action, success, resourceType, resourceID, srcIP, details)
}

// emitServiceAudit records an event raised by a service rather than by an
// HTTP request.
func emitServiceAudit(ctx context.Context, auditSvc *AuditService, actor, action string, success bool, resourceType, resourceID, srcIP string, details map[string]interface{}) {
	if auditSvc == nil {
		return
	}
	outcome := auditpb.Outcome_OUTCOME_SUCCESS
	if !success {
		outcome = auditpb.Outcome_OUTCOME_FAILURE
	}
	if details == nil {
		details = map[string]interface{}{}
	}
	body, _ := json.Marshal(details)
	auditSvc.Emit(ctx, &auditpb.AuditEvent{
		OccurredAt: timestamppb.Now(),
		Actor:      &auditpb.Actor{Username: actor},
		Action:     action,
		Resource:   &auditpb.Resource{Type: resourceType, Id: resourceID},
		Outcome:    outcome,
		SrcIp:      srcIP,
		Payload: &auditpb.AuditEvent_HttpChange{
			HttpChange: &auditpb.HttpPayload{BodyJson: string(body)},
		},
	})
}

// NodeLostService handles a machine reported lost or stolen: it must stop
// unlocking from the network and stop talking to the server.
type NodeLostService struct {
	repo      *database.TangResponderRepository
	enrollSvc *EnrollmentService
	tangSvc   *TangResponderService // nil without the responder
	auditSvc  *AuditService
}

// ReenrollWindow is how long a restored node may enroll again.
const ReenrollWindow = 24 * time.Hour

// ErrNodeNotLost is returned when a node that is not marked as lost is
// restored.
var ErrNodeNotLost = errors.New("the node is not marked as lost")

// NewNodeLostService creates the service. tangSvc may be nil.
func NewNodeLostService(repo *database.TangResponderRepository, enrollSvc *EnrollmentService, tangSvc *TangResponderService, auditSvc *AuditService) *NodeLostService {
	enrollSvc.SetReenrollClaim(repo.ClaimReenrollment)
	enrollSvc.SetReenrollOpen(func(ctx context.Context, nodeID string) (bool, error) {
		lostAt, until, err := repo.NodeLostState(ctx, nodeID)
		if err != nil {
			return false, err
		}
		return lostAt == nil && until != nil && until.After(time.Now()), nil
	})
	return &NodeLostService{repo: repo, enrollSvc: enrollSvc, tangSvc: tangSvc, auditSvc: auditSvc}
}

// State returns when the node was marked as lost and until when it may
// enroll again.
func (s *NodeLostService) State(ctx context.Context, nodeID string) (lostAt, reenrollUntil *time.Time) {
	lostAt, reenrollUntil, err := s.repo.NodeLostState(ctx, nodeID)
	if err != nil {
		log.Printf("WARNING: %v", err)
	}
	return lostAt, reenrollUntil
}

// Restore takes back "mark as lost" for a machine that was found: its key
// at the Bor Tang responder answers again, and for ReenrollWindow the
// machine may enroll again into this node record with an enrollment
// token. The revoked certificates stay revoked.
func (s *NodeLostService) Restore(ctx context.Context, actor, srcIP string, node *models.Node, reason string) (reenrollUntil time.Time, keyEnabled bool, err error) {
	reenrollUntil = time.Now().Add(ReenrollWindow)
	wasLost, err := s.repo.RestoreLostNode(ctx, node.ID, reenrollUntil)
	if err == nil && !wasLost {
		return time.Time{}, false, ErrNodeNotLost
	}
	if err == nil && s.tangSvc != nil {
		keyEnabled, err = s.repo.EnableNodeKey(ctx, node.ID)
	}
	emitServiceAudit(ctx, s.auditSvc, actor, "node.lost_restored", err == nil, "node", node.ID, srcIP,
		map[string]interface{}{"node": node.Name, "reason": reason, "network_unlock_enabled": keyEnabled})
	return reenrollUntil, keyEnabled, err
}

// MarkLost disables the node's key at the Bor Tang responder, so the
// machine no longer unlocks from the network, and revokes its agent
// certificates, which also ends an open policy stream. The key is disabled
// first: it is the step that protects the data. It reports whether a key
// was disabled.
func (s *NodeLostService) MarkLost(ctx context.Context, actor, srcIP string, node *models.Node, reason string) (keyDisabled bool, err error) {
	if reason == "" {
		reason = "reported lost"
	}
	details := map[string]interface{}{"node": node.Name, "reason": reason}
	keyDisabled, err = s.tangSvc.DisableNode(ctx, node.ID, reason)
	if err == nil {
		err = s.repo.SetNodeLost(ctx, node.ID)
	}
	if err == nil {
		_, err = s.enrollSvc.RevokeNode(ctx, node.ID, "node marked as lost: "+reason)
	}
	details["network_unlock_disabled"] = keyDisabled
	emitServiceAudit(ctx, s.auditSvc, actor, "node.lost", err == nil, "node", node.ID, srcIP, details)
	return keyDisabled, err
}
