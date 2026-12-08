// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/netenroll"
	"github.com/VuteTech/Bor/server/internal/policysecret"
	auditpb "github.com/VuteTech/Bor/server/pkg/grpc/audit"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// networkRepository is what the Network policy type keeps besides the
// policy content (database.NetworkRepository implements it).
type networkRepository interface {
	RegisterWireguardPeer(ctx context.Context, policyID, connection, nodeID, publicKey, pool4, pool6 string) ([]string, error)
	RecordCertificate(ctx context.Context, nodeID, policyID, name, issuer, subject, serial string, notAfter time.Time) error
	GetRollout(ctx context.Context, policyID string) (*database.NetworkRollout, error)
	ListRollouts(ctx context.Context, state string) ([]*database.NetworkRollout, error)
	StartRollout(ctx context.Context, policyID string, version, canaryPercent, waitMinutes, maxFailurePercent int) error
	DecideRollout(ctx context.Context, policyID string, version int, state, reason string) (bool, error)
	MarkDelivered(ctx context.Context, policyID, nodeID string, version int) error
	MarkReported(ctx context.Context, policyID, nodeID string, version int, failed bool) error
	BoundNodes(ctx context.Context, policyID string) (nodeIDs, groupIDs []string, err error)
}

// WithNetworkRepository enables WireGuard peer registration, device
// certificates and staged rollouts of Network policies.
func (s *PolicyServer) WithNetworkRepository(repo networkRepository) *PolicyServer {
	s.networkRepo = repo
	return s
}

const (
	// networkDefaultValidity is the lifetime of a device certificate
	// when the policy names none.
	networkDefaultValidity = 90 * 24 * time.Hour
	networkEnrollTimeout   = 60 * time.Second
)

// boundNetworkPolicy returns the Network policy policyID with its
// secrets opened, provided it is released and bound to the node.
func (s *PolicyServer) boundNetworkPolicy(ctx context.Context, node *models.Node, policyID string) (*pb.NetworkPolicy, error) {
	if policyID == "" {
		return nil, status.Errorf(codes.InvalidArgument, "policy_id is required")
	}
	if len(node.NodeGroupIDs) == 0 {
		return nil, status.Errorf(codes.PermissionDenied, "the policy is not assigned to this node")
	}
	policies, err := s.policySvc.ListPoliciesForNodeGroups(ctx, node.NodeGroupIDs)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to list the policies of the node")
	}
	for _, p := range policies {
		if p.ID != policyID {
			continue
		}
		if p.Type != "Network" {
			break
		}
		var pol pb.NetworkPolicy
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(p.Content), &pol); err != nil {
			return nil, status.Errorf(codes.Internal, "the policy cannot be read")
		}
		if err := policysecret.OpenNetwork(&pol); err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "the secrets of the policy cannot be opened")
		}
		if err := s.resolveNetworkSecrets(ctx, node, &pol); err != nil {
			log.Printf("WARNING: the secrets of Network policy %s cannot be resolved for node %s: %v", p.ID, node.ID, err)
			return nil, status.Errorf(codes.FailedPrecondition, "the secrets of the policy cannot be opened")
		}
		return &pol, nil
	}
	return nil, status.Errorf(codes.PermissionDenied, "the policy is not assigned to this node")
}

func (s *PolicyServer) networkAudit(ctx context.Context, actor, action, id, name string, ok bool) {
	if s.auditSvc == nil {
		return
	}
	outcome := auditpb.Outcome_OUTCOME_SUCCESS
	if !ok {
		outcome = auditpb.Outcome_OUTCOME_FAILURE
	}
	s.auditSvc.Emit(ctx, &auditpb.AuditEvent{
		OccurredAt: timestamppb.Now(),
		Actor:      &auditpb.Actor{Username: actor},
		Action:     action,
		Resource:   &auditpb.Resource{Type: "policy", Id: id, Name: name},
		Outcome:    outcome,
		SrcIp:      peerIP(ctx),
	})
}

// RegisterWireguardPeer records the public key a node made for a
// WireGuard connection and returns the addresses reserved for it.
func (s *PolicyServer) RegisterWireguardPeer(ctx context.Context, req *pb.RegisterWireguardPeerRequest) (*pb.RegisterWireguardPeerResponse, error) {
	node, err := s.resolveNode(ctx, req.GetClientId())
	if err != nil {
		return nil, err
	}
	if s.networkRepo == nil {
		return nil, status.Errorf(codes.Unimplemented, "WireGuard peers are not kept by this server")
	}
	pol, err := s.boundNetworkPolicy(ctx, node, req.GetPolicyId())
	if err != nil {
		return nil, err
	}
	if raw, derr := base64.StdEncoding.DecodeString(req.GetPublicKey()); derr != nil || len(raw) != 32 {
		return nil, status.Errorf(codes.InvalidArgument, "public_key is not a WireGuard key")
	}
	for _, c := range pol.GetConnections() {
		if !strings.EqualFold(c.GetName(), req.GetConnection()) || c.GetKind() != pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD {
			continue
		}
		w := c.GetWireguard()
		if w.GetKeySource() == pb.NetworkWireguardKeySource_NETWORK_WIREGUARD_KEY_SOURCE_POLICY {
			return nil, status.Errorf(codes.FailedPrecondition, "the key of this connection comes from the policy")
		}
		addrs, rerr := s.networkRepo.RegisterWireguardPeer(ctx, req.GetPolicyId(), strings.ToLower(c.GetName()), node.ID,
			req.GetPublicKey(), w.GetAddressPoolV4(), w.GetAddressPoolV6())
		if errors.Is(rerr, database.ErrPoolExhausted) {
			return nil, status.Errorf(codes.ResourceExhausted, "%v", rerr)
		}
		if rerr != nil {
			log.Printf("WARNING: RegisterWireguardPeer: node %s policy %s: %v", node.Name, req.GetPolicyId(), rerr)
			return nil, status.Errorf(codes.Internal, "failed to record the peer")
		}
		return &pb.RegisterWireguardPeerResponse{Addresses: addrs}, nil
	}
	return nil, status.Errorf(codes.NotFound, "the policy has no such WireGuard connection")
}

func networkDeviceCert(pol *pb.NetworkPolicy, name string) *pb.NetworkDeviceCertificate {
	for _, d := range pol.GetDeviceCertificates() {
		if strings.EqualFold(d.GetName(), name) {
			return d
		}
	}
	return nil
}

// networkRoots returns the pool made of the named CA certificates of
// the policy, nil (the system's authorities) when no name is given.
func networkRoots(pol *pb.NetworkPolicy, names []string) (*x509.CertPool, error) {
	if len(names) == 0 {
		return nil, nil
	}
	pool := x509.NewCertPool()
	for _, n := range names {
		found := false
		for _, a := range pol.GetTrustAnchors() {
			if strings.EqualFold(a.GetName(), n) && pool.AppendCertsFromPEM([]byte(a.GetPem())) {
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("CA certificate %q is not part of the policy", n)
		}
	}
	return pool, nil
}

// checkNetworkCSR parses a node's request and makes sure the names in
// it are the ones the policy gives this node.
func checkNetworkCSR(csrPEM []byte, def *pb.NetworkDeviceCertificate, node *models.Node) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("csr_pem is not a certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, errors.New("the certificate request is not valid")
	}
	known := map[string]string{"node_id": node.Name, "fqdn": derefString(node.FQDN), "machine_id": derefString(node.MachineID)}
	cnTemplate := def.GetCommonName()
	if cnTemplate == "" {
		cnTemplate = "${fqdn}"
	}
	if !netenroll.MatchTemplate(cnTemplate, csr.Subject.CommonName, known) {
		return nil, errors.New("the request asks for a name the policy does not give this node")
	}
	if len(csr.DNSNames) != len(def.GetDnsNames()) || len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) > 0 {
		return nil, errors.New("the request asks for names the policy does not give this node")
	}
	for i, n := range csr.DNSNames {
		if !netenroll.MatchTemplate(def.GetDnsNames()[i], n, known) {
			return nil, errors.New("the request asks for a name the policy does not give this node")
		}
	}
	return csr, nil
}

// IssueNetworkCertificate gives a node the device certificate a Network
// policy defines, signed by the server's CA or obtained from the
// organisation's EST service.
func (s *PolicyServer) IssueNetworkCertificate(ctx context.Context, req *pb.IssueNetworkCertificateRequest) (*pb.IssueNetworkCertificateResponse, error) {
	node, err := s.resolveNode(ctx, req.GetClientId())
	if err != nil {
		return nil, err
	}
	pol, err := s.boundNetworkPolicy(ctx, node, req.GetPolicyId())
	if err != nil {
		return nil, err
	}
	def := networkDeviceCert(pol, req.GetCertificate())
	if def == nil {
		return nil, status.Errorf(codes.NotFound, "the policy has no such device certificate")
	}
	csr, err := checkNetworkCSR(req.GetCsrPem(), def, node)
	if err != nil {
		s.networkAudit(ctx, node.Name, "network_certificate_refused", req.GetPolicyId(), def.GetName(), false)
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}

	var certPEM, chainPEM []byte
	var cert *x509.Certificate
	switch def.GetIssuer() {
	case pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_BOR:
		validity := networkDefaultValidity
		if d := def.GetValidityDays(); d > 0 {
			validity = time.Duration(d) * 24 * time.Hour
		}
		certPEM, chainPEM, cert, err = s.enrollSvc.IssueNetworkCertificate(req.GetCsrPem(), csr.Subject.CommonName, csr.DNSNames, validity)
		if err != nil {
			log.Printf("WARNING: IssueNetworkCertificate: node %s: %v", node.Name, err)
			return nil, status.Errorf(codes.InvalidArgument, "the request was not signed: %v", err)
		}
	case pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_EST:
		roots, rerr := networkRoots(pol, def.GetServerCaNames())
		if rerr != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "%v", rerr)
		}
		ectx, cancel := context.WithTimeout(ctx, networkEnrollTimeout)
		defer cancel()
		var chain []*x509.Certificate
		cert, chain, err = netenroll.ESTEnroll(ectx, def.GetEstUrl(), roots, def.GetEstUsername(), def.GetEstPassword(), csr.Raw)
		if errors.Is(err, netenroll.ErrPending) {
			return nil, status.Errorf(codes.Unavailable, "%v", err)
		}
		if err != nil {
			log.Printf("WARNING: IssueNetworkCertificate: EST for node %s: %v", node.Name, err)
			s.networkAudit(ctx, node.Name, "network_certificate_issued", req.GetPolicyId(), def.GetName(), false)
			return nil, status.Errorf(codes.Unavailable, "%v", err)
		}
		certPEM, chainPEM = netenroll.EncodeCerts(cert), netenroll.EncodeCerts(chain...)
	default:
		return nil, status.Errorf(codes.FailedPrecondition, "this certificate is not requested through the server")
	}
	s.recordNetworkCertificate(ctx, node, req.GetPolicyId(), def, cert)
	return &pb.IssueNetworkCertificateResponse{CertificatePem: certPEM, ChainPem: chainPEM}, nil
}

func (s *PolicyServer) recordNetworkCertificate(ctx context.Context, node *models.Node, policyID string, def *pb.NetworkDeviceCertificate, cert *x509.Certificate) {
	s.networkAudit(ctx, node.Name, "network_certificate_issued", policyID, def.GetName(), true)
	if s.networkRepo == nil || cert == nil {
		return
	}
	issuer := strings.TrimPrefix(def.GetIssuer().String(), "NETWORK_CERTIFICATE_ISSUER_")
	if err := s.networkRepo.RecordCertificate(ctx, node.ID, policyID, def.GetName(), issuer,
		cert.Subject.CommonName, cert.SerialNumber.Text(16), cert.NotAfter); err != nil {
		log.Printf("WARNING: network certificate of node %s: %v", node.Name, err)
	}
}

// RelayScep passes a SCEP message of a node to the service the policy
// names. The server never sends a node's message anywhere else.
func (s *PolicyServer) RelayScep(ctx context.Context, req *pb.RelayScepRequest) (*pb.RelayScepResponse, error) {
	node, err := s.resolveNode(ctx, req.GetClientId())
	if err != nil {
		return nil, err
	}
	pol, err := s.boundNetworkPolicy(ctx, node, req.GetPolicyId())
	if err != nil {
		return nil, err
	}
	def := networkDeviceCert(pol, req.GetCertificate())
	if def == nil || def.GetIssuer() != pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_SCEP {
		return nil, status.Errorf(codes.NotFound, "the policy has no such SCEP certificate")
	}
	roots, err := networkRoots(pol, def.GetServerCaNames())
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
	}
	rctx, cancel := context.WithTimeout(ctx, networkEnrollTimeout)
	defer cancel()
	body, contentType, err := netenroll.SCEPRelay(rctx, def.GetScepUrl(), roots, req.GetOperation(), req.GetMessage())
	enroll := req.GetOperation() == "PKIOperation"
	if err != nil {
		log.Printf("WARNING: RelayScep: node %s: %v", node.Name, err)
		if enroll {
			s.networkAudit(ctx, node.Name, "network_certificate_requested", req.GetPolicyId(), def.GetName(), false)
		}
		return nil, status.Errorf(codes.Unavailable, "%v", err)
	}
	if enroll {
		s.networkAudit(ctx, node.Name, "network_certificate_requested", req.GetPolicyId(), def.GetName(), true)
	}
	return &pb.RelayScepResponse{Body: body, ContentType: contentType}, nil
}

// networkCanary reports whether nodeID is among the first nodes of a
// staged rollout: the share of the bound nodes with the lowest hashes,
// at least one node.
func networkCanary(policyID, nodeID string, bound []string, percent int) bool {
	rank := func(id string) uint64 {
		sum := sha256.Sum256([]byte(policyID + "|" + id))
		return binary.BigEndian.Uint64(sum[:8])
	}
	ids := append([]string(nil), bound...)
	sort.Slice(ids, func(i, j int) bool {
		ri, rj := rank(ids[i]), rank(ids[j])
		if ri != rj {
			return ri < rj
		}
		return ids[i] < ids[j]
	})
	n := (len(ids)*percent + 99) / 100
	if n < 1 {
		n = 1
	}
	for i := 0; i < n && i < len(ids); i++ {
		if ids[i] == nodeID {
			return true
		}
	}
	return false
}

// networkForNode prepares a Network policy for one node: secrets only
// the server uses are taken out, and a node that has to wait for a
// staged rollout is told to hold what it has.
func (s *PolicyServer) networkForNode(ctx context.Context, node *models.Node, pol *pb.Policy) {
	nw := pol.GetNetworkPolicy()
	if nw == nil {
		return
	}
	for _, d := range nw.GetDeviceCertificates() {
		d.EstUsername, d.EstPassword = "", ""
	}
	ro := nw.GetRollout()
	if ro.GetCanaryPercent() == 0 || s.networkRepo == nil {
		return
	}
	version := int(pol.GetVersion())
	hold := func(err error) {
		// Without the rollout state the cautious answer is to wait.
		log.Printf("WARNING: staged rollout of policy %s: %v", pol.GetId(), err)
		nw.Hold = true
	}
	if err := s.networkRepo.StartRollout(ctx, pol.GetId(), version, int(ro.GetCanaryPercent()), int(ro.GetWaitMinutes()), int(ro.GetMaxFailurePercent())); err != nil {
		hold(err)
		return
	}
	state, err := s.networkRepo.GetRollout(ctx, pol.GetId())
	if err != nil || state == nil {
		hold(fmt.Errorf("no rollout state: %w", err))
		return
	}
	if state.State == database.RolloutReleased {
		return
	}
	bound, _, err := s.networkRepo.BoundNodes(ctx, pol.GetId())
	if err != nil {
		hold(err)
		return
	}
	if !networkCanary(pol.GetId(), node.ID, bound, state.CanaryPercent) {
		nw.Hold = true
		return
	}
	if state.State == database.RolloutCanary {
		if err := s.networkRepo.MarkDelivered(ctx, pol.GetId(), node.ID, version); err != nil {
			log.Printf("WARNING: staged rollout of policy %s: %v", pol.GetId(), err)
		}
	}
}

// networkReported feeds a compliance result into the staged rollout.
func (s *PolicyServer) networkReported(ctx context.Context, nodeID, policyID, statusStr string, version int) {
	if s.networkRepo == nil {
		return
	}
	failed := statusStr == "error" || statusStr == "non_compliant"
	if err := s.networkRepo.MarkReported(ctx, policyID, nodeID, version, failed); err != nil {
		log.Printf("WARNING: staged rollout of policy %s: %v", policyID, err)
	}
}

// RunNetworkRollouts decides staged rollouts until ctx ends: a rollout
// whose first nodes confirmed the change goes to all nodes, one with
// too many failures is halted.
func (s *PolicyServer) RunNetworkRollouts(ctx context.Context, every time.Duration) {
	if s.networkRepo == nil {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.evaluateNetworkRollouts(ctx, time.Now())
		}
	}
}

// networkRolloutVerdict returns the state a rollout moves to and why;
// an empty state leaves it as it is. Nodes that received the change
// and went silent count as failures once the waiting time is over:
// that is what a node that lost its network looks like.
func networkRolloutVerdict(ro *database.NetworkRollout, now time.Time) (state, reason string) {
	if ro.Delivered == 0 {
		return "", ""
	}
	over := now.Sub(ro.StartedAt) >= time.Duration(ro.WaitMinutes)*time.Minute
	failed := ro.Failed
	if over {
		failed = ro.Delivered - ro.Confirmed
	}
	if failed*100 > ro.MaxFailurePercent*ro.Delivered {
		return database.RolloutHalted, fmt.Sprintf("%d of the first %d nodes failed or did not confirm the change", failed, ro.Delivered)
	}
	if over {
		return database.RolloutReleased, fmt.Sprintf("%d of the first %d nodes confirmed the change", ro.Confirmed, ro.Delivered)
	}
	return "", ""
}

func (s *PolicyServer) evaluateNetworkRollouts(ctx context.Context, now time.Time) {
	rollouts, err := s.networkRepo.ListRollouts(ctx, database.RolloutCanary)
	if err != nil {
		log.Printf("WARNING: staged rollouts: %v", err)
		return
	}
	for _, ro := range rollouts {
		state, reason := networkRolloutVerdict(ro, now)
		if state == "" {
			continue
		}
		changed, derr := s.networkRepo.DecideRollout(ctx, ro.PolicyID, ro.Version, state, reason)
		if derr != nil || !changed {
			if derr != nil {
				log.Printf("WARNING: staged rollout of policy %s: %v", ro.PolicyID, derr)
			}
			continue
		}
		log.Printf("Staged rollout of policy %s version %d: %s (%s)", ro.PolicyID, ro.Version, state, reason)
		s.networkAudit(ctx, "system", "network_rollout_"+state, ro.PolicyID, reason, state == database.RolloutReleased)
		if state == database.RolloutReleased {
			s.ResyncNetworkPolicy(ctx, ro.PolicyID)
		}
	}
}

// ResyncNetworkPolicy makes the nodes of a policy fetch it again.
func (s *PolicyServer) ResyncNetworkPolicy(ctx context.Context, policyID string) {
	_, groups, err := s.networkRepo.BoundNodes(ctx, policyID)
	if err != nil {
		log.Printf("WARNING: staged rollout of policy %s: %v", policyID, err)
		return
	}
	if len(groups) > 0 {
		s.hub.PublishResync(groups...)
	}
}

// peerIP returns the address the call came from.
func peerIP(ctx context.Context) string {
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		return p.Addr.String()
	}
	return ""
}

const (
	maxNetworkEntries = 128
	maxNetworkField   = 128
)

// sanitizeNetworkInventory bounds and cleans what a node reports about
// its network before it is stored.
func sanitizeNetworkInventory(in *pb.NetworkInventory) *models.NetworkInventoryData {
	f := func(s string) string { return cleanString(s, maxNetworkField) }
	inv := &models.NetworkInventoryData{
		Available: in.GetAvailable(), Version: f(in.GetVersion()),
		UnmanagedProfiles: int(in.GetUnmanagedProfiles()), SuspendedUntil: f(in.GetSuspendedUntil()),
		VPNPlugins: []string{}, Devices: []models.NetworkDevice{}, Active: []models.NetworkActive{},
		Certificates: []models.NetworkCertificate{}, Wireguard: []models.NetworkWireguard{},
	}
	for i, p := range in.GetVpnPlugins() {
		if i >= maxNetworkEntries {
			break
		}
		inv.VPNPlugins = append(inv.VPNPlugins, f(p))
	}
	for i, d := range in.GetDevices() {
		if i >= maxNetworkEntries {
			break
		}
		inv.Devices = append(inv.Devices, models.NetworkDevice{
			Interface: f(d.GetInterface()), Type: f(d.GetType()), State: f(d.GetState()), Managed: d.GetManaged(),
		})
	}
	for i, a := range in.GetActive() {
		if i >= maxNetworkEntries {
			break
		}
		inv.Active = append(inv.Active, models.NetworkActive{
			Name: f(a.GetName()), Type: f(a.GetType()), Managed: a.GetManaged(),
			DefaultRoute: a.GetDefaultRoute(), VPN: a.GetVpn(),
		})
	}
	for i, c := range in.GetCertificates() {
		if i >= maxNetworkEntries {
			break
		}
		inv.Certificates = append(inv.Certificates, models.NetworkCertificate{
			Name: f(c.GetName()), Issuer: f(c.GetIssuer()), Subject: f(c.GetSubject()),
			Serial: f(c.GetSerial()), NotAfter: f(c.GetNotAfter()), Key: f(c.GetKey()),
		})
	}
	for i, w := range in.GetWireguard() {
		if i >= maxNetworkEntries {
			break
		}
		wg := models.NetworkWireguard{Connection: f(w.GetConnection()), PublicKey: f(w.GetPublicKey()), Addresses: []string{}}
		for j, a := range w.GetAddresses() {
			if j >= 8 {
				break
			}
			wg.Addresses = append(wg.Addresses, f(a))
		}
		inv.Wireguard = append(inv.Wireguard, wg)
	}
	return inv
}
