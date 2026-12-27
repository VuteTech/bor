// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	platformpki "dev.vute.tech/Bor/platform/pki"
	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/policysecret"
	"github.com/VuteTech/Bor/server/internal/services"
	"github.com/VuteTech/Bor/server/pkg/ext"
	auditpb "github.com/VuteTech/Bor/server/pkg/grpc/audit"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// PolicyServer implements the gRPC PolicyService.
type PolicyServer struct {
	pb.UnimplementedPolicyServiceServer
	policySvc   *services.PolicyService
	nodeSvc     *services.NodeService
	settingsSvc *services.SettingsService
	auditSvc    *services.AuditService
	enrollSvc   *services.EnrollmentService
	dconfRepo   dconfRepository
	polkitRepo  polkitRepository
	kconfigRepo kconfigRepository
	systemdRepo systemdRepository
	// systemdActions receives on-demand unit action results; nil drops them.
	systemdActions systemdActionSink
	macRepo        macRepository
	// macActions receives on-demand mandatory access control action results.
	macActions macActionSink
	// updatesRepo stores the Software updates inventory.
	updatesRepo updatesRepository
	// factsRepo records every section of a node facts report.
	factsRepo nodeFactsRepository
	// updatesActions receives on-demand Software updates action results.
	updatesActions updatesActionSink
	hub            *PolicyHub
	// moves delivers move orders; nil without moves.
	moves nodeMoves
	// connections records the streams of nodes for the other servers on
	// the same database; nil when this server runs alone.
	connections   nodeConnections
	diskEncSvc    *services.DiskEncryptionService
	tangResponder *services.TangResponderService
	// remoteShell relays terminal sessions; nil switches the stream off.
	remoteShell remoteShellRelays
	// sessionPeers finds sessions other servers relay; nil when this
	// server runs alone.
	sessionPeers SessionPeers
	// compliance is told about every reported compliance result; nil when
	// nobody listens.
	compliance complianceListener
	// caTrust and caTrustStore keep agents' CA certificates current; nil
	// leaves agents with what they received at enrollment.
	caTrust      caTrustSource
	caTrustStore nodeCATrustStore
	// pqIssuing: agents that support ML-DSA are moved to the post-quantum
	// CA (see platformpki.PostQuantumCA). Without it, agents holding a certificate
	// of that CA are moved back to the classical one.
	pqIssuing bool
	// networkRepo keeps WireGuard peers, issued device certificates and
	// staged rollouts of Network policies.
	networkRepo networkRepository
	// secretStore resolves the secrets policies refer to. Nil: policies
	// with references are delivered without content.
	secretStore secretResolver
	// secretRetryGroups are the node groups that fetch their policies
	// again once the external secret store had time to come back.
	secretRetryMu     sync.Mutex
	secretRetryGroups map[string]bool
}

// nodeConnections records which server a node is connected to and keeps
// its online status (ext.Cluster implements it).
type nodeConnections interface {
	NodeConnected(ctx context.Context, nodeID string) (disconnected func(), err error)
}

// WithNodeConnections sets where the streams of nodes are recorded.
func (s *PolicyServer) WithNodeConnections(c nodeConnections) *PolicyServer {
	s.connections = c
	return s
}

// caTrustSource is what the server currently tells agents to trust
// (pki.TrustState implements it).
type caTrustSource interface {
	// AgentTrust returns the CA certificates in PEM and their fingerprint.
	AgentTrust() (bundlePEM []byte, sha string)
	// ActiveIssuer identifies the CA that issues agent certificates.
	ActiveIssuer() string
	// PostQuantumIssuer identifies the post-quantum CA, "" without one.
	PostQuantumIssuer() string
	// IsPostQuantumIssuer reports whether a fingerprint is the
	// post-quantum CA or one it replaced.
	IsPostQuantumIssuer(fingerprint string) bool
}

// Key algorithms of HeartbeatResponse.renew_key_algorithm.
const (
	renewKeyMLDSA87 = "ML-DSA-87"
	renewKeyP384    = "ECDSA-P384"
)

// nodeCATrustStore records what each node holds of the server's CA
// (database.NodeRepository implements it).
type nodeCATrustStore interface {
	GetCATrust(ctx context.Context, nodeID string) (database.NodeCATrust, error)
	SetTrustBundle(ctx context.Context, nodeID, sha string) error
	SetCertIssuer(ctx context.Context, nodeID, issuer string) error
}

// WithCATrust makes heartbeats deliver the CA certificates agents must
// trust and ask agents to renew certificates issued by a replaced CA.
func (s *PolicyServer) WithCATrust(source caTrustSource, store nodeCATrustStore) *PolicyServer {
	s.caTrust, s.caTrustStore = source, store
	return s
}

// WithPostQuantumIssuing moves agents that support ML-DSA to the
// post-quantum CA (on), or agents holding its certificates back to the
// classical CA (off).
func (s *PolicyServer) WithPostQuantumIssuing(on bool) *PolicyServer {
	s.pqIssuing = on
	return s
}

// syncCATrust fills the CA part of a heartbeat answer for a node and
// records what the node holds. It is best-effort: a failure is logged and
// never fails the heartbeat.
func (s *PolicyServer) syncCATrust(ctx context.Context, nodeID, nodeName, reportedSHA string, supportsMLDSA bool, resp *pb.HeartbeatResponse) {
	if s.caTrust == nil || s.caTrustStore == nil {
		return
	}
	held, err := s.caTrustStore.GetCATrust(ctx, nodeID)
	if err != nil {
		log.Printf("CA trust: %v", err)
		return
	}
	// The issuer of a node's certificate is recorded when the server signs
	// it. For certificates signed before that was recorded, take it from
	// the certificate of this connection.
	if held.CertIssuerSHA256 == "" {
		if issuer := peerIssuerFingerprint(ctx); issuer != "" {
			held.CertIssuerSHA256 = issuer
			if err = s.caTrustStore.SetCertIssuer(ctx, nodeID, issuer); err != nil {
				log.Printf("CA trust: %v", err)
			}
		}
	}
	// An agent that reports no fingerprint cannot replace its CA
	// certificates or renew on request; leave it alone.
	if reportedSHA == "" {
		return
	}
	if reportedSHA != held.TrustBundleSHA256 {
		if err = s.caTrustStore.SetTrustBundle(ctx, nodeID, reportedSHA); err != nil {
			log.Printf("CA trust: %v", err)
		}
	}
	bundle, sha := s.caTrust.AgentTrust()
	if reportedSHA != sha {
		resp.CaBundlePem = bundle
		log.Printf("CA trust: sending the current CA certificates to %s", nodeName)
	}
	issuer, pqIssuer := held.CertIssuerSHA256, s.caTrust.PostQuantumIssuer()
	if issuer == "" {
		return
	}
	// Post-quantum: only once the agent holds the current trust, which
	// includes the post-quantum CA, so it can verify the ML-DSA server
	// certificate it gets after the switch.
	if s.pqIssuing && pqIssuer != "" && supportsMLDSA && reportedSHA == sha {
		if issuer != pqIssuer {
			resp.RenewCertificate, resp.RenewKeyAlgorithm = true, renewKeyMLDSA87
			log.Printf("CA trust: asking %s to renew from the post-quantum CA", nodeName)
		}
		return
	}
	onPostQuantum := s.caTrust.IsPostQuantumIssuer(issuer)
	switch {
	case onPostQuantum && s.pqIssuing && supportsMLDSA:
		// On a post-quantum CA, waiting for the trust update above.
	case onPostQuantum:
		// Post-quantum issuing is off (or the agent was downgraded).
		resp.RenewCertificate, resp.RenewKeyAlgorithm = true, renewKeyP384
	case issuer != s.caTrust.ActiveIssuer():
		resp.RenewCertificate = true
	}
}

// peerIssuerFingerprint identifies the CA certificate the calling agent's
// certificate was verified against, or "" without a verified client
// certificate.
func peerIssuerFingerprint(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return ""
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 {
		return ""
	}
	chain := tlsInfo.State.VerifiedChains[0]
	return platformpki.CertFingerprint(chain[len(chain)-1])
}

// peerConnectionCrypto describes the TLS connection of the calling agent,
// or nil when it is not a verified TLS connection.
func peerConnectionCrypto(ctx context.Context) *models.ConnectionCrypto {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.PeerCertificates) == 0 {
		return nil
	}
	state := tlsInfo.State
	group := ""
	if state.CurveID != 0 { // 0 when no key exchange was negotiated
		group = state.CurveID.String()
	}
	return &models.ConnectionCrypto{
		TLSVersion:       tls.VersionName(state.Version),
		Group:            group,
		CertKeyAlgorithm: platformpki.KeyAlgorithm(state.PeerCertificates[0].PublicKey),
	}
}

// complianceListener receives reported compliance results
// (reports.Registry implements it for extension modules).
type complianceListener interface {
	HasComplianceListeners() bool
	ComplianceReported(ctx context.Context, c *ext.ComplianceChange)
}

// WithComplianceListener tells l about every compliance result an agent
// reports.
func (s *PolicyServer) WithComplianceListener(l complianceListener) *PolicyServer {
	s.compliance = l
	return s
}

// dconfRepository is the subset of database.DConfRepository used by PolicyServer.
type dconfRepository interface {
	UpsertSchema(ctx context.Context, schema *pb.GSettingsSchema, source string) error
	ReplaceNodeSchemas(ctx context.Context, nodeID string, schemaIDs []string) error
	UpsertComplianceResult(ctx context.Context, nodeID, policyID, statusStr, message string, itemsJSON []byte) (previous string, err error)
}

// polkitRepository is the subset of database.PolkitRepository used by PolicyServer.
type polkitRepository interface {
	UpsertAction(ctx context.Context, action *pb.PolkitActionDescription, source string) error
	ReplaceNodeActions(ctx context.Context, nodeID string, actionIDs []string) error
}

// NewPolicyServer creates a new PolicyServer.
func NewPolicyServer(policySvc *services.PolicyService, nodeSvc *services.NodeService, settingsSvc *services.SettingsService, auditSvc *services.AuditService, enrollSvc *services.EnrollmentService, dconfRepo dconfRepository, polkitRepo polkitRepository, hub *PolicyHub) *PolicyServer {
	return &PolicyServer{policySvc: policySvc, nodeSvc: nodeSvc, settingsSvc: settingsSvc, auditSvc: auditSvc, enrollSvc: enrollSvc, dconfRepo: dconfRepo, polkitRepo: polkitRepo, hub: hub}
}

// GetPolicy returns a single policy by ID.
func (s *PolicyServer) GetPolicy(ctx context.Context, req *pb.GetPolicyRequest) (*pb.GetPolicyResponse, error) {
	if req.GetPolicyId() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "policy_id is required")
	}

	policy, err := s.policySvc.GetPolicy(ctx, req.GetPolicyId())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to get policy: %v", err)
	}
	if policy == nil {
		return nil, status.Errorf(codes.NotFound, "policy not found: %s", req.GetPolicyId())
	}

	return &pb.GetPolicyResponse{
		Policy: withoutSecrets(modelToProto(policy)),
	}, nil
}

// ListPolicies returns policies bound to the calling node's group with enabled bindings.
func (s *PolicyServer) ListPolicies(ctx context.Context, req *pb.ListPoliciesRequest) (*pb.ListPoliciesResponse, error) {
	// The authoritative identity is the verified certificate CN, not the
	// request-supplied client_id (which is only honoured when it matches).
	clientID, err := requireClientIdentity(ctx, req.GetClientId())
	if err != nil {
		return nil, err
	}

	// Look up the node to determine its node group
	node, err := s.nodeSvc.GetNodeByName(ctx, clientID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to look up node: %v", err)
	}
	if node == nil {
		return nil, status.Errorf(codes.NotFound, "node not found for client_id: %s", clientID)
	}
	if len(node.NodeGroupIDs) == 0 {
		log.Printf("Node %s (%s) has no node group assigned; no policies will be delivered.", node.ID, node.Name)
		return &pb.ListPoliciesResponse{
			Policies:   []*pb.Policy{},
			TotalCount: 0,
		}, nil
	}

	// Fetch only policies with enabled bindings for this node's groups
	policies, err := s.policySvc.ListPoliciesForNodeGroups(ctx, node.NodeGroupIDs)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to list policies for node group: %v", err)
	}

	typeFilter := req.GetTypeFilter()
	var result []*pb.Policy
	for _, p := range policies {
		if typeFilter != "" && p.Type != typeFilter {
			continue
		}
		result = append(result, withoutSecrets(modelToProto(p)))
	}

	return &pb.ListPoliciesResponse{
		Policies:   result,
		TotalCount: int32(len(result)), //nolint:gosec // result count fits in int32
	}, nil
}

// SubscribePolicyUpdates is a server-streaming RPC for policy change notifications.
// It implements initial sync (full snapshot or delta) followed by a live watch.
func (s *PolicyServer) SubscribePolicyUpdates(req *pb.SubscribePolicyUpdatesRequest, stream pb.PolicyService_SubscribePolicyUpdatesServer) error {
	ctx := stream.Context()

	// The authoritative identity is the verified certificate CN.
	clientID, err := requireClientIdentity(ctx, req.GetClientId())
	if err != nil {
		return err
	}

	// Resolve node and its group to scope the snapshot.
	node, err := s.nodeSvc.GetNodeByName(ctx, clientID)
	if err != nil {
		return status.Errorf(codes.Internal, "failed to look up node: %v", err)
	}
	if node == nil {
		return status.Errorf(codes.NotFound, "node not found for client_id: %s", clientID)
	}

	// The certificate this stream authenticated with: once a renewed
	// certificate is in use the one it replaced is revoked, and the stream
	// ends when this certificate is revoked or expires.
	streamCert, err := verifiedClientCert(ctx)
	if err != nil {
		return err
	}
	streamSerial := streamCert.SerialNumber.Text(16)
	if s.enrollSvc != nil {
		if confirmErr := s.enrollSvc.ConfirmCertificateInUse(ctx, node.ID, streamSerial); confirmErr != nil {
			log.Printf("Failed to confirm certificate of node %s: %v", clientID, confirmErr)
		}
	}

	// Subscribed before the initial sync: a change made during it is
	// waiting in the channel when watch mode starts, not lost.
	updates, cancel := s.hub.Subscribe(ctx, clientID)
	defer cancel()

	if s.connections != nil {
		disconnected, connErr := s.connections.NodeConnected(ctx, node.ID)
		if connErr != nil {
			return status.Errorf(codes.Internal, "failed to record the connection: %v", connErr)
		}
		defer disconnected()
		// From here on changes of the node reach this server; take the
		// ones made just before.
		if fresh, lookupErr := s.nodeSvc.GetNodeByName(ctx, clientID); lookupErr == nil && fresh != nil {
			node = fresh
		}
	}

	lastKnown := req.GetLastKnownRevision()
	currentRev := s.hub.Revision()

	// ── Initial sync ──────────────────────────────────────────────────
	if lastKnown == 0 || lastKnown > currentRev {
		// First connect or invalid revision → full snapshot.
		if err := s.sendSnapshot(ctx, stream, node); err != nil {
			return err
		}
	} else if lastKnown < currentRev {
		// Client is behind. Try delta first.
		events := s.hub.EventsSince(lastKnown)
		if events == nil {
			// Delta unavailable (compacted). Fall back to snapshot.
			log.Printf("Delta unavailable for client %s (rev %d → %d), sending full snapshot", clientID, lastKnown, currentRev)
			if err := s.sendSnapshot(ctx, stream, node); err != nil {
				return err
			}
		} else {
			// If any delta event is a resync signal, the event log does not
			// carry group-membership info, so the agent cannot filter it.
			// The agent would silently ignore such signals and enter watch
			// mode with a stale cache. Fall back to a full snapshot instead.
			if slices.ContainsFunc(events, IsResyncSignal) {
				log.Printf("Delta contains resync signal for client %s (rev %d → %d), sending full snapshot", clientID, lastKnown, currentRev)
				if err := s.sendSnapshot(ctx, stream, node); err != nil {
					return err
				}
			} else {
				// Pure CREATED/UPDATED/DELETED delta — send as-is.
				for _, ev := range events {
					if err := stream.Send(ev); err != nil {
						return err
					}
				}
			}
		}
	}
	// else lastKnown == currentRev → client is up-to-date, enter watch mode.

	// Mark node online now that the initial sync is complete. With several
	// servers the status follows the recorded connection instead.
	if s.connections == nil {
		if err := s.nodeSvc.UpdateNodeStatus(ctx, node.ID, "online"); err != nil {
			log.Printf("Failed to set node %s online: %v", clientID, err)
		}
		defer func() {
			// A node that connected again has a newer stream, and that
			// one has set it online: the end of this one, which may come
			// much later for a connection that died silently, must not
			// set it offline.
			if !s.hub.IsCurrent(clientID, updates) {
				return
			}
			if err := s.nodeSvc.UpdateNodeStatus(context.Background(), node.ID, "offline"); err != nil {
				log.Printf("Failed to set node %s offline: %v", clientID, err)
			}
		}()
	}

	log.Printf("Client %s entering watch mode at revision %d", clientID, s.hub.Revision())

	// ── Watch mode ────────────────────────────────────────────────────
	// The agent keeps access requests in memory only; give it the ones
	// that are open for this node.
	if s.remoteShell != nil {
		s.remoteShell.NodeConnected(ctx, node)
	}

	certCheck := time.NewTicker(streamCertCheckInterval)
	defer certCheck.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("Client %s stream ended: %v", clientID, ctx.Err())
			return nil
		case <-certCheck.C:
			if err := s.streamCertStillValid(ctx, streamCert); err != nil {
				log.Printf("Closing policy stream of %s: %v", clientID, err)
				return err
			}
		case ev := <-updates:
			if IsResyncSignal(ev.update) {
				if isNodeResync(ev) {
					continue
				}
				// The node's group membership may have changed since the
				// stream started (an administrator moved the node); the
				// overlap check and the snapshot must see the current set.
				if fresh, lookupErr := s.nodeSvc.GetNodeByName(ctx, clientID); lookupErr == nil && fresh != nil {
					node = fresh
				}
				// Only resync if this agent's groups are in the affected set.
				// An empty affectedGroupIDs means "all agents".
				if !groupsOverlap(node.NodeGroupIDs, ev.affectedGroupIDs) {
					continue
				}
				if err := s.sendSnapshot(ctx, stream, node); err != nil {
					return err
				}
			} else {
				update := ev.update
				if update.GetPolicy().GetNetworkPolicy() != nil || policyHasSecretRefs(update.GetPolicy()) {
					// The event is shared by all streams; this node gets
					// its own copy.
					update, _ = proto.Clone(ev.update).(*pb.PolicyUpdate)
					s.resolveSecrets(ctx, node, update.GetPolicy())
					s.networkForNode(ctx, node, update.GetPolicy())
				}
				if err := stream.Send(update); err != nil {
					return err
				}
			}
		}
	}
}

// streamCertCheckInterval is how often an open policy stream re-checks
// that its client certificate is neither revoked nor expired. Revocation
// is checked when every call starts; this bounds how long an already open
// stream outlives a revocation.
const streamCertCheckInterval = time.Minute

// streamCertStillValid returns a gRPC error when cert has expired or been
// revoked since the stream opened. A failed revocation lookup keeps the
// stream open; the next check retries.
func (s *PolicyServer) streamCertStillValid(ctx context.Context, cert *x509.Certificate) error {
	if time.Now().After(cert.NotAfter) {
		return status.Errorf(codes.Unauthenticated, "client certificate expired")
	}
	if s.enrollSvc == nil {
		return nil
	}
	revoked, err := s.enrollSvc.IsRevoked(ctx, cert.SerialNumber.Text(16))
	if err != nil {
		log.Printf("Revocation check for open stream failed: %v", err)
		return nil
	}
	if revoked {
		return status.Errorf(codes.Unauthenticated, "client certificate revoked")
	}
	return nil
}

// groupsOverlap returns true if nodeGroups and eventGroups share at least one
// element, or if eventGroups is empty (meaning the event targets all agents).
func groupsOverlap(nodeGroups, eventGroups []string) bool {
	if len(eventGroups) == 0 {
		return true
	}
	set := make(map[string]struct{}, len(nodeGroups))
	for _, g := range nodeGroups {
		set[g] = struct{}{}
	}
	for _, g := range eventGroups {
		if _, ok := set[g]; ok {
			return true
		}
	}
	return false
}

// sendSnapshot sends a full policy snapshot to the stream.
func (s *PolicyServer) sendSnapshot(ctx context.Context, stream pb.PolicyService_SubscribePolicyUpdatesServer, node *models.Node) error {
	// The revision is read before the policies: a change made in between
	// is then in the snapshot or after its revision, never before it with
	// the old content.
	currentRev := s.hub.Revision()

	policies, replaced, err := s.policySvc.PoliciesForNode(ctx, node.NodeGroupIDs)
	if err != nil {
		return status.Errorf(codes.Internal, "failed to list policies for snapshot: %v", err)
	}
	s.reportReplaced(ctx, node, replaced)

	for i, p := range policies {
		isLast := i == len(policies)-1
		pol := modelToProto(p)
		s.resolveSecrets(ctx, node, pol)
		s.networkForNode(ctx, node, pol)
		update := &pb.PolicyUpdate{
			Type:             pb.PolicyUpdate_SNAPSHOT,
			Policy:           pol,
			Revision:         currentRev,
			SnapshotComplete: isLast,
		}
		if err := stream.Send(update); err != nil {
			return err
		}
	}

	// If there are no policies, still send a completion marker.
	if len(policies) == 0 {
		if err := stream.Send(&pb.PolicyUpdate{
			Type:             pb.PolicyUpdate_SNAPSHOT,
			Revision:         currentRev,
			SnapshotComplete: true,
		}); err != nil {
			return err
		}
	}

	return nil
}

// reportReplaced records for the policies a node does not get why: nobody
// else would say it, because the agent does not know them.
func (s *PolicyServer) reportReplaced(ctx context.Context, node *models.Node, replaced []*models.Policy) {
	for _, p := range replaced {
		if _, err := s.dconfRepo.UpsertComplianceResult(ctx, node.ID, p.ID, "inapplicable",
			"Not applied: a central policy of this type applies to this node and replaces it.", nil); err != nil {
			log.Printf("WARNING: failed to record that policy %s does not apply to node %s: %v", p.ID, node.ID, err)
		}
	}
}

// ReportCompliance accepts a compliance report from a client.
func (s *PolicyServer) ReportCompliance(ctx context.Context, req *pb.ReportComplianceRequest) (*pb.ReportComplianceResponse, error) {
	clientID, err := requireClientIdentity(ctx, req.GetClientId())
	if err != nil {
		return nil, err
	}
	if req.GetPolicyId() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "policy_id is required")
	}

	log.Printf("Compliance report: client=%s policy=%s compliant=%v status=%s message=%q",
		clientID, req.GetPolicyId(), req.GetCompliant(), req.GetStatus(), req.GetMessage())

	// Resolve the node ID from the authenticated identity (node name).
	node, err := s.nodeSvc.GetNodeByName(ctx, clientID)
	if err != nil {
		log.Printf("WARNING: ReportCompliance: failed to look up node %s: %v", clientID, err)
		return nil, status.Errorf(codes.Internal, "failed to look up node")
	}
	if node == nil {
		log.Printf("WARNING: ReportCompliance: unknown node %s", clientID)
		return nil, status.Errorf(codes.NotFound, "node not found")
	}

	// A report that was on its way when a central policy replaced this one
	// would stay for good: the agent does not know the policy any more.
	replaced, err := s.policySvc.IsReplaced(ctx, req.GetPolicyId(), node.NodeGroupIDs)
	if err != nil {
		log.Printf("WARNING: ReportCompliance: failed to check whether policy %s is replaced on node %s: %v", req.GetPolicyId(), node.ID, err)
	}
	if replaced {
		return &pb.ReportComplianceResponse{Success: true}, nil
	}

	// Map protobuf ComplianceStatus to VARCHAR string.
	statusStr := complianceStatusToString(req.GetStatus(), req.GetCompliant())

	// Marshal per-item results to JSON (nil when no items reported, e.g. non-dconf policies).
	var itemsJSON []byte
	if items := req.GetItems(); len(items) > 0 {
		type itemJSON struct {
			SchemaID string `json:"schema_id"`
			Key      string `json:"key"`
			Status   string `json:"status"`
			Message  string `json:"message,omitempty"`
		}
		arr := make([]itemJSON, 0, len(items))
		for _, it := range items {
			arr = append(arr, itemJSON{
				SchemaID: it.GetSchemaId(),
				Key:      it.GetKey(),
				Status:   complianceStatusToString(it.GetStatus(), false),
				Message:  it.GetMessage(),
			})
		}
		if b, mErr := json.Marshal(arr); mErr == nil {
			itemsJSON = b
		}
	}

	previous, err := s.dconfRepo.UpsertComplianceResult(ctx, node.ID, req.GetPolicyId(), statusStr, req.GetMessage(), itemsJSON)
	if err != nil {
		log.Printf("WARNING: ReportCompliance: failed to persist result for node %s policy %s: %v", node.ID, req.GetPolicyId(), err)
		return nil, status.Errorf(codes.Internal, "failed to persist compliance result")
	}
	s.networkReported(ctx, node.ID, req.GetPolicyId(), statusStr, int(req.GetPolicyVersion()))
	if s.compliance != nil && s.compliance.HasComplianceListeners() {
		change := &ext.ComplianceChange{
			NodeID: node.ID, NodeName: node.Name, OSName: derefString(node.OSName), OSVersion: derefString(node.OSVersion),
			PolicyID: req.GetPolicyId(), PreviousStatus: previous, Status: statusStr, Message: req.GetMessage(),
			ReportedAt: time.Now().UTC(),
		}
		if p, perr := s.policySvc.GetPolicy(ctx, req.GetPolicyId()); perr == nil && p != nil {
			change.PolicyName, change.PolicyType = p.Name, p.Type
		}
		for _, it := range req.GetItems() {
			change.Items = append(change.Items, ext.ComplianceItem{
				SchemaID: it.GetSchemaId(), Key: it.GetKey(), Status: complianceStatusToString(it.GetStatus(), false), Message: it.GetMessage(),
			})
		}
		s.compliance.ComplianceReported(ctx, change)
	}

	return &pb.ReportComplianceResponse{Success: true}, nil
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// complianceStatusToString converts a pb.ComplianceStatus to its VARCHAR representation.
// Falls back to the legacy compliant bool when status is UNKNOWN (old agents).
func complianceStatusToString(s pb.ComplianceStatus, legacyCompliant bool) string {
	switch s {
	case pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT:
		return "compliant"
	case pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT:
		return "non_compliant"
	case pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE:
		return "inapplicable"
	case pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR:
		return "error"
	default:
		// UNKNOWN or proto zero value — honour the legacy bool field.
		if legacyCompliant {
			return "compliant"
		}
		return "non_compliant"
	}
}

// GetAgentConfig returns the agent configuration (notification settings, etc.).
func (s *PolicyServer) GetAgentConfig(ctx context.Context, _ *pb.GetAgentConfigRequest) (*pb.GetAgentConfigResponse, error) {
	settings, err := s.settingsSvc.GetAgentNotificationSettings(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to get agent config: %v", err)
	}

	return &pb.GetAgentConfigResponse{
		Config: &pb.AgentConfig{
			NotifyUsers:              settings.NotifyUsers,
			NotifyCooldownSeconds:    int32(settings.NotifyCooldown), //nolint:gosec // G115: value capped to int32 range at parse time
			NotifyMessage:            settings.NotifyMessage,
			NotifyMessageFirefox:     settings.NotifyMessageFirefox,
			NotifyMessageChrome:      settings.NotifyMessageChrome,
			NotifyMessageThunderbird: settings.NotifyMessageThunderbird,
			NotifyMessageEdge:        settings.NotifyMessageEdge,
			// Read-only LUKS inventory from nodes without a DiskEncryption
			// policy. Always on: the fleet view and `bor-agent luks adopt`
			// rely on the server knowing the volumes before a policy binds.
			DiskEncryptionInventory: true,
		},
	}, nil
}

// Heartbeat records a node heartbeat with updated metadata.
func (s *PolicyServer) Heartbeat(ctx context.Context, req *pb.HeartbeatRequest) (*pb.HeartbeatResponse, error) {
	clientID, err := requireClientIdentity(ctx, req.GetClientId())
	if err != nil {
		return nil, err
	}

	node, err := s.nodeSvc.GetNodeByName(ctx, clientID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to look up node: %v", err)
	}
	if node == nil {
		return nil, status.Errorf(codes.NotFound, "node not found for client_id: %s", clientID)
	}

	info := &models.NodeHeartbeatInfo{}
	if ni := req.GetInfo(); ni != nil {
		info.FQDN = ni.GetFqdn()
		info.IPAddress = ni.GetIpAddress()
		info.OSName = ni.GetOsName()
		info.OSVersion = ni.GetOsVersion()
		info.DesktopEnvs = ni.GetDesktopEnvs()
		info.AgentVersion = ni.GetAgentVersion()
		info.MachineID = ni.GetMachineId()
		info.LSM = ni.GetLsm()
		info.LSMMode = ni.GetLsmMode()
	}

	info.Connection = peerConnectionCrypto(ctx)

	if err := s.nodeSvc.ProcessHeartbeat(ctx, node.ID, info); err != nil {
		return nil, status.Errorf(codes.Internal, "failed to process heartbeat: %v", err)
	}

	if req.GetInfo() != nil {
		log.Printf("Heartbeat from %s: OS=%s %s, DE=%v, agent=%s",
			clientID, info.OSName, info.OSVersion, info.DesktopEnvs, info.AgentVersion)
	} else {
		log.Printf("Heartbeat from %s", clientID)
	}

	resp := &pb.HeartbeatResponse{Accepted: true}
	s.syncCATrust(ctx, node.ID, clientID, req.GetTrustBundleSha256(), req.GetSupportsMldsa(), resp)
	if s.moves != nil {
		order, moveErr := s.moves.OrderFor(ctx, node.ID, req.GetSupportsMove())
		if moveErr != nil {
			log.Printf("Move of %s: %v", clientID, moveErr)
		} else if order != nil {
			log.Printf("Move of %s to %s ordered", clientID, order.To)
			resp.Move = &pb.MoveOrder{MoveId: order.MoveID, Address: order.Endpoint.Address,
				EnrollmentPort: int32(order.Endpoint.EnrollmentPort), PolicyPort: int32(order.Endpoint.PolicyPort), //nolint:gosec // G115: port numbers
				CaBundlePem: order.Endpoint.CABundlePEM, Token: order.Token}
		}
	}
	return resp, nil
}

// nodeMoves is the part of moving nodes between servers that agents take
// part in.
type nodeMoves interface {
	OrderFor(ctx context.Context, nodeID string, canMove bool) (*ext.MoveOrder, error)
	Result(ctx context.Context, nodeID, moveID string, success bool, message string) error
	Confirm(ctx context.Context, nodeID, moveID string) error
}

// WithNodeMoves lets nodes move to and from other servers.
func (s *PolicyServer) WithNodeMoves(moves nodeMoves) *PolicyServer {
	s.moves = moves
	return s
}

// movingNode returns the node of the caller.
func (s *PolicyServer) movingNode(ctx context.Context) (*models.Node, error) {
	if s.moves == nil {
		return nil, status.Error(codes.Unimplemented, "this server does not move nodes")
	}
	clientID, err := requireClientIdentity(ctx, "")
	if err != nil {
		return nil, err
	}
	node, err := s.nodeSvc.GetNodeByName(ctx, clientID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to look up node: %v", err)
	}
	if node == nil {
		return nil, status.Errorf(codes.NotFound, "node not found for client_id: %s", clientID)
	}
	return node, nil
}

// ReportMoveResult records how the move of the calling node went.
func (s *PolicyServer) ReportMoveResult(ctx context.Context, req *pb.ReportMoveResultRequest) (*pb.ReportMoveResultResponse, error) {
	node, err := s.movingNode(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.moves.Result(ctx, node.ID, req.GetMoveId(), req.GetSuccess(), req.GetMessage()); err != nil {
		log.Printf("Move of %s: %v", node.Name, err)
		return nil, status.Error(codes.Internal, "failed to record the result")
	}
	log.Printf("Move of %s: success=%v %s", node.Name, req.GetSuccess(), req.GetMessage())
	return &pb.ReportMoveResultResponse{}, nil
}

// ConfirmMove records that the calling node, which came from another
// server, stays.
func (s *PolicyServer) ConfirmMove(ctx context.Context, req *pb.ConfirmMoveRequest) (*pb.ConfirmMoveResponse, error) {
	node, err := s.movingNode(ctx)
	if err != nil {
		return nil, err
	}
	switch err := s.moves.Confirm(ctx, node.ID, req.GetMoveId()); {
	case errors.Is(err, ext.ErrNoSuchMove):
		return nil, status.Error(codes.NotFound, "this node did not come by such a move")
	case err != nil:
		log.Printf("Move of %s: %v", node.Name, err)
		return nil, status.Error(codes.Internal, "failed to confirm the move")
	}
	log.Printf("Node %s moved here", node.Name)
	return &pb.ConfirmMoveResponse{}, nil
}

// tamperResourcePattern matches a non-file tamper resource, "<kind>:<name>"
// with a unit name after the colon.
var tamperResourcePattern = regexp.MustCompile(`^[a-z-]{1,32}:[A-Za-z0-9:_.\\@-]{1,255}$`)

// maxTamperDescription bounds the free-text account of a drift.
const maxTamperDescription = 1024

// ReportTamperEvent records an agent-reported tamper event in the audit
// log: a managed file that was changed by hand, or a managed resource that
// is not a file (a systemd unit stopped, started, enabled or disabled by
// hand), identified by resource.
func (s *PolicyServer) ReportTamperEvent(ctx context.Context, req *pb.ReportTamperEventRequest) (*pb.ReportTamperEventResponse, error) {
	clientID, err := requireClientIdentity(ctx, req.GetClientId())
	if err != nil {
		return nil, err
	}
	filePath, resource := req.GetFilePath(), req.GetResource()
	if filePath == "" && resource == "" {
		return nil, status.Errorf(codes.InvalidArgument, "file_path or resource is required")
	}
	if resource != "" && !tamperResourcePattern.MatchString(resource) {
		return nil, status.Errorf(codes.InvalidArgument, "resource is malformed")
	}
	resourceType, resourceID := "managed_file", filePath
	if filePath == "" {
		kind, name, _ := strings.Cut(resource, ":")
		resourceType, resourceID = "managed_"+kind, name
		if kind == "unit" {
			resourceType = "systemd_unit"
		}
	}
	description := req.GetDescription()
	if len(description) > maxTamperDescription {
		description = description[:maxTamperDescription]
	}

	// Extract caller IP from gRPC peer metadata.
	ipAddr := ""
	if p, ok := peer.FromContext(ctx); ok {
		ipAddr = p.Addr.String()
	}

	// Build typed proto processes for the TamperPayload.
	tamperProcs := make([]*auditpb.TamperProcess, 0, len(req.GetProcesses()))
	for _, p := range req.GetProcesses() {
		tamperProcs = append(tamperProcs, &auditpb.TamperProcess{
			Pid:  p.GetPid(),
			Comm: p.GetComm(),
			User: p.GetUser(),
		})
	}

	event := &auditpb.AuditEvent{
		OccurredAt: timestamppb.Now(),
		Actor:      &auditpb.Actor{Username: clientID},
		Action:     "tamper_detected",
		Resource: &auditpb.Resource{
			Type: resourceType,
			Id:   resourceID,
		},
		Outcome: auditpb.Outcome_OUTCOME_SUCCESS,
		SrcIp:   ipAddr,
		Payload: &auditpb.AuditEvent_Tamper{
			Tamper: &auditpb.TamperPayload{
				FilePath:    filePath,
				Processes:   tamperProcs,
				Resource:    resource,
				Description: description,
			},
		},
	}

	s.auditSvc.Emit(ctx, event)

	if filePath != "" {
		log.Printf("Tamper event recorded: node=%s file=%s processes=%d", clientID, filePath, len(tamperProcs))
	} else {
		log.Printf("Tamper event recorded: node=%s resource=%s actors=%d", clientID, resource, len(tamperProcs))
	}

	return &pb.ReportTamperEventResponse{Success: true}, nil
}

// RenewCertificate handles a certificate renewal request from an already-enrolled agent.
// The agent authenticates with its current (expiring) certificate, provides a new CSR,
// and receives a freshly signed certificate in return.
func (s *PolicyServer) RenewCertificate(ctx context.Context, req *pb.RenewCertificateRequest) (*pb.RenewCertificateResponse, error) {
	if len(req.GetCsrPem()) == 0 {
		return nil, status.Errorf(codes.InvalidArgument, "csr_pem is required")
	}

	// Extract node name from the verified client certificate CN.
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil, status.Errorf(codes.Internal, "failed to get peer info")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 {
		return nil, status.Errorf(codes.Unauthenticated, "no client certificate")
	}
	clientCert := tlsInfo.State.VerifiedChains[0][0]
	clientCN := clientCert.Subject.CommonName

	// Look up node by name (CN = node name set during enrollment).
	node, err := s.nodeSvc.GetNodeByName(ctx, clientCN)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to look up node: %v", err)
	}
	if node == nil {
		return nil, status.Errorf(codes.NotFound, "node not registered: %s", clientCN)
	}

	certPEM, issuer, err := s.enrollSvc.RenewCertificate(ctx, node.ID, node.Name, clientCert.SerialNumber.Text(16), req.GetCsrPem())
	if errors.Is(err, services.ErrStaleCertificate) {
		return nil, status.Errorf(codes.PermissionDenied, "this certificate has been replaced; it cannot be renewed")
	}
	if errors.Is(err, services.ErrKeyNotApproved) || errors.Is(err, services.ErrNoPostQuantumCA) {
		return nil, status.Errorf(codes.FailedPrecondition, "failed to renew certificate: %v", err)
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to renew certificate: %v", err)
	}

	if s.caTrust != nil && s.caTrustStore != nil {
		if issuerErr := s.caTrustStore.SetCertIssuer(ctx, node.ID, issuer); issuerErr != nil {
			log.Printf("CA trust: %v", issuerErr)
		}
	}

	log.Printf("Renewed certificate for node %s (%s)", node.Name, node.ID)
	return &pb.RenewCertificateResponse{SignedCertPem: certPEM}, nil
}

// modelToProto converts an internal Policy model to its protobuf representation.
func modelToProto(p *models.Policy) *pb.Policy {
	pol := &pb.Policy{
		Id:          p.ID,
		Name:        p.Name,
		Description: p.Description,
		Type:        p.Type,
		Content:     p.Content,
		Version:     int32(p.Version),  //nolint:gosec // version fits in int32
		Priority:    int32(p.Priority), //nolint:gosec // priority fits in int32
		CreatedAt:   timestamppb.New(p.CreatedAt),
		UpdatedAt:   timestamppb.New(p.UpdatedAt),
		Enabled:     p.State == models.PolicyStateReleased,
	}

	// Populate typed_content based on policy type.
	switch p.Type {
	case "Firefox":
		var fxPol pb.FirefoxPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &fxPol); err != nil {
			log.Printf("WARNING: failed to unmarshal Firefox typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_FirefoxPolicy{FirefoxPolicy: &fxPol}
		}
	case "Kconfig":
		var kcPol pb.KConfigPolicy
		if err := protojson.Unmarshal([]byte(p.Content), &kcPol); err != nil {
			log.Printf("WARNING: failed to unmarshal KConfig typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_KconfigPolicy{KconfigPolicy: &kcPol}
		}
	case "Chrome":
		var chrPol pb.ChromePolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &chrPol); err != nil {
			log.Printf("WARNING: failed to unmarshal Chrome typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_ChromePolicy{ChromePolicy: &chrPol}
		}
	case "Dconf":
		var dp pb.DConfPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &dp); err != nil {
			log.Printf("WARNING: failed to unmarshal DConf typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_DconfPolicy{DconfPolicy: &dp}
		}
	case "Polkit":
		var pkPol pb.PolkitPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &pkPol); err != nil {
			log.Printf("WARNING: failed to unmarshal Polkit typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_PolkitPolicy{PolkitPolicy: &pkPol}
		}
	case "Package":
		var pkgPol pb.PackagePolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &pkgPol); err != nil {
			log.Printf("WARNING: failed to unmarshal Package typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_PackagePolicy{PackagePolicy: &pkgPol}
		}
	case "Thunderbird":
		var tbPol pb.ThunderbirdPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &tbPol); err != nil {
			log.Printf("WARNING: failed to unmarshal Thunderbird typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_ThunderbirdPolicy{ThunderbirdPolicy: &tbPol}
		}
	case "Edge":
		var edgePol pb.EdgePolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &edgePol); err != nil {
			log.Printf("WARNING: failed to unmarshal Edge typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_EdgePolicy{EdgePolicy: &edgePol}
		}
	case "Firewalld":
		var fwPol pb.FirewalldPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &fwPol); err != nil {
			log.Printf("WARNING: failed to unmarshal Firewalld typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_FirewalldPolicy{FirewalldPolicy: &fwPol}
		}
	case "SessionAccess":
		var saPol pb.SessionAccessPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &saPol); err != nil {
			log.Printf("WARNING: failed to unmarshal SessionAccess typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_SessionAccessPolicy{SessionAccessPolicy: &saPol}
		}
	case "Flatpak":
		var fpPol pb.FlatpakPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &fpPol); err != nil {
			log.Printf("WARNING: failed to unmarshal Flatpak typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_FlatpakPolicy{FlatpakPolicy: &fpPol}
		}
	case "DiskEncryption":
		var dePol pb.DiskEncryptionPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &dePol); err != nil {
			log.Printf("WARNING: failed to unmarshal DiskEncryption typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_DiskEncryptionPolicy{DiskEncryptionPolicy: &dePol}
		}
	case "CryptoPolicy":
		var cpPol pb.CryptoPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &cpPol); err != nil {
			log.Printf("WARNING: failed to unmarshal CryptoPolicy typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_CryptoPolicy{CryptoPolicy: &cpPol}
		}
	case "SshServer":
		var sshPol pb.SshServerPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &sshPol); err != nil {
			log.Printf("WARNING: failed to unmarshal SshServer typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_SshServerPolicy{SshServerPolicy: &sshPol}
		}
	case "Network":
		var nwPol pb.NetworkPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &nwPol); err != nil {
			log.Printf("WARNING: failed to unmarshal Network typed_content for policy %s: %v", p.ID, err)
		} else if err := policysecret.OpenNetwork(&nwPol); err != nil {
			// Without its secrets the policy cannot be applied; the agent
			// reports the missing typed content.
			log.Printf("WARNING: failed to open the secrets of Network policy %s: %s", p.ID, policysecret.Reason(err))
		} else {
			pol.TypedContent = &pb.Policy_NetworkPolicy{NetworkPolicy: &nwPol}
		}
	case "Systemd":
		var sdPol pb.SystemdPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &sdPol); err != nil {
			log.Printf("WARNING: failed to unmarshal Systemd typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_SystemdPolicy{SystemdPolicy: &sdPol}
		}
	case "Selinux":
		var sePol pb.SelinuxPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &sePol); err != nil {
			log.Printf("WARNING: failed to unmarshal Selinux typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_SelinuxPolicy{SelinuxPolicy: &sePol}
		}
	case "Apparmor":
		var aaPol pb.ApparmorPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &aaPol); err != nil {
			log.Printf("WARNING: failed to unmarshal Apparmor typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_ApparmorPolicy{ApparmorPolicy: &aaPol}
		}
	case "Updates":
		var upPol pb.UpdatesPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &upPol); err != nil {
			log.Printf("WARNING: failed to unmarshal Updates typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_UpdatesPolicy{UpdatesPolicy: &upPol}
		}
	case "Portals":
		var poPol pb.PortalsPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &poPol); err != nil {
			log.Printf("WARNING: failed to unmarshal Portals typed_content for policy %s: %v", p.ID, err)
		} else {
			pol.TypedContent = &pb.Policy_PortalsPolicy{PortalsPolicy: &poPol}
		}
	}

	return pol
}
