// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package grpc implements the gRPC server-side handlers for Bor's policy and enrollment services.
package grpc

import (
	"context"
	"crypto/subtle"
	"log"

	"github.com/VuteTech/Bor/server/internal/services"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/enrollment"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// EnrollmentServer implements the gRPC EnrollmentService.
type EnrollmentServer struct {
	pb.UnimplementedEnrollmentServiceServer
	enrollSvc  *services.EnrollmentService
	kerberosvc *services.KerberosService
	adminToken string
	// moves takes in nodes of other servers; nil without that.
	moves nodeArrivals
}

// nodeArrivals knows the nodes that are to come from other servers.
type nodeArrivals interface {
	Claim(ctx context.Context, token, nodeName string) (moveID string, groupIDs []string, ok bool, err error)
	Enrolled(ctx context.Context, moveID, nodeID string) error
	Returning(ctx context.Context, nodeName string) (nodeID string, ok bool, err error)
}

// createNode makes the record of an enrolling node. A node that comes back
// from another server gets the record it left.
func (s *EnrollmentServer) createNode(ctx context.Context, moveID, nodeName string, groupIDs []string) (string, error) {
	if moveID == "" {
		nodeID, err := s.enrollSvc.CreateNodeOnEnroll(ctx, nodeName, groupIDs[0])
		if err != nil {
			return "", status.Errorf(codes.Internal, "enrolled but failed to create node record: %v", err)
		}
		return nodeID, nil
	}
	nodeID, returning, err := s.moves.Returning(ctx, nodeName)
	if err != nil {
		return "", status.Errorf(codes.Internal, "enrolled but failed to look for the node record: %v", err)
	}
	if !returning {
		if nodeID, err = s.enrollSvc.CreateNodeOnEnroll(ctx, nodeName, ""); err != nil {
			return "", status.Errorf(codes.Internal, "enrolled but failed to create node record: %v", err)
		}
	}
	if err := s.enrollSvc.AddNodeToGroups(ctx, nodeID, groupIDs); err != nil {
		return "", status.Errorf(codes.Internal, "enrolled but failed to assign the node groups: %v", err)
	}
	if err := s.moves.Enrolled(ctx, moveID, nodeID); err != nil {
		return "", status.Errorf(codes.Internal, "enrolled but failed to record the move: %v", err)
	}
	return nodeID, nil
}

// WithNodeArrivals lets nodes of other servers enroll with the token of
// their move.
func (s *EnrollmentServer) WithNodeArrivals(moves nodeArrivals) { s.moves = moves }

// consumeToken uses up an enrollment token: one of a move, which is for
// one node and can put it into several node groups, or an ordinary one.
func (s *EnrollmentServer) consumeToken(ctx context.Context, token, nodeName string) (moveID string, groupIDs []string, err error) {
	if s.moves != nil {
		id, groups, ok, claimErr := s.moves.Claim(ctx, token, nodeName)
		if claimErr != nil {
			return "", nil, claimErr
		}
		if ok {
			return id, groups, nil
		}
	}
	groupID, err := s.enrollSvc.ConsumeToken(ctx, token)
	if err != nil {
		return "", nil, err
	}
	return "", []string{groupID}, nil
}

// NewEnrollmentServer creates a new EnrollmentServer.
func NewEnrollmentServer(enrollSvc *services.EnrollmentService, adminToken string) *EnrollmentServer {
	return &EnrollmentServer{
		enrollSvc:  enrollSvc,
		adminToken: adminToken,
	}
}

// WithKerberosService attaches a KerberosService, enabling the KerberosEnroll RPC.
func (s *EnrollmentServer) WithKerberosService(ksvc *services.KerberosService) {
	s.kerberosvc = ksvc
}

// CreateEnrollmentToken generates a short-lived enrollment token for a node group.
func (s *EnrollmentServer) CreateEnrollmentToken(ctx context.Context, req *pb.CreateEnrollmentTokenRequest) (*pb.CreateEnrollmentTokenResponse, error) {
	if err := s.checkAdminAuth(ctx); err != nil {
		return nil, err
	}

	if req.GetNodeGroupId() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "node_group_id is required")
	}

	token, err := s.enrollSvc.CreateToken(ctx, req.GetNodeGroupId())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to create enrollment token: %v", err)
	}

	log.Printf("Enrollment token created for node group %s (expires %s)", req.GetNodeGroupId(), token.ExpiresAt)

	return &pb.CreateEnrollmentTokenResponse{
		Token:     token.Token,
		ExpiresAt: timestamppb.New(token.ExpiresAt),
	}, nil
}

// Enroll registers a new agent using an enrollment token and CSR.
func (s *EnrollmentServer) Enroll(ctx context.Context, req *pb.EnrollRequest) (*pb.EnrollResponse, error) {
	if req.GetEnrollmentToken() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "enrollment_token is required")
	}
	if len(req.GetCsrPem()) == 0 {
		return nil, status.Errorf(codes.InvalidArgument, "csr_pem is required")
	}

	nodeName := req.GetNodeName()
	if nodeName == "" {
		nodeName = "unnamed-agent"
	}

	// The agent can try again with another key and the same token.
	if err := s.enrollSvc.CanSign(req.GetCsrPem()); err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}

	// A name that is taken is refused before the token is used up: the
	// administrator renames or removes the other node and the same token
	// still works. A node that moves here from another server may own the
	// name already; its token decides.
	if s.moves == nil {
		if err := s.enrollSvc.CheckNodeName(ctx, nodeName); err != nil {
			return nil, status.Error(codes.AlreadyExists, err.Error())
		}
	}

	moveID, groupIDs, err := s.consumeToken(ctx, req.GetEnrollmentToken(), nodeName)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "enrollment failed: %v", err)
	}
	nodeGroupID := ""
	if len(groupIDs) > 0 {
		nodeGroupID = groupIDs[0]
	}

	// The issued certificate's CN is forced to the server-assigned node name,
	// not the CN embedded in the CSR — see EnrollmentService.SignCSR.
	signedCert, serial, notAfter, err := s.enrollSvc.SignCSR(req.GetCsrPem(), nodeName)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "failed to sign CSR: %v", err)
	}

	caCertPEM := s.enrollSvc.GetCACertPEM()

	nodeID, err := s.createNode(ctx, moveID, nodeName, groupIDs)
	if err != nil {
		return nil, err
	}

	// Persist certificate tracking info for the new node.
	if err := s.enrollSvc.SetNodeCertificate(ctx, nodeID, serial, notAfter); err != nil {
		log.Printf("Warning: failed to store cert serial for node %s: %v", nodeID, err)
	}

	log.Printf("Agent enrolled: name=%s group=%s node_id=%s cert_serial=%s expires=%s",
		nodeName, nodeGroupID, nodeID, serial, notAfter.Format("2006-01-02"))

	return &pb.EnrollResponse{
		NodeId:            nodeID,
		SignedCertPem:     signedCert,
		CaCertPem:         caCertPEM,
		AssignedNodeGroup: nodeGroupID,
	}, nil
}

// KerberosEnroll registers a domain-joined agent using a Kerberos SPNEGO token.
// The agent authenticates with its machine keytab — no manually generated
// enrollment token is required.  The server validates the SPNEGO token and
// places the agent into the configured default node group.
func (s *EnrollmentServer) KerberosEnroll(ctx context.Context, req *pb.KerberosEnrollRequest) (*pb.EnrollResponse, error) {
	if s.kerberosvc == nil || !s.kerberosvc.IsEnabled() {
		return nil, status.Errorf(codes.Unimplemented, "Kerberos enrollment is not enabled on this server")
	}
	if len(req.GetSpnegoToken()) == 0 {
		return nil, status.Errorf(codes.InvalidArgument, "spnego_token is required")
	}
	if len(req.GetCsrPem()) == 0 {
		return nil, status.Errorf(codes.InvalidArgument, "csr_pem is required")
	}

	// Validate the SPNEGO token and extract the authenticated principal.
	principal, err := s.kerberosvc.ValidateToken(req.GetSpnegoToken())
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "Kerberos authentication failed: %v", err)
	}

	nodeGroupID := s.kerberosvc.DefaultNodeGroupID()
	if nodeGroupID == "" {
		return nil, status.Errorf(codes.FailedPrecondition,
			"kerberos_default_node_group not configured; cannot place agent into a node group")
	}

	// The node name is bound to the machine account that authenticated, so
	// one host's keytab cannot enroll under another host's name.
	nodeName, err := services.KerberosNodeName(principal, req.GetNodeName())
	if err != nil {
		log.Printf("Kerberos enrollment refused: %v", err)
		return nil, status.Errorf(codes.PermissionDenied, "%v", err)
	}

	// CN forced to the server-assigned node name — see EnrollmentService.SignCSR.
	signedCert, serial, notAfter, err := s.enrollSvc.SignCSR(req.GetCsrPem(), nodeName)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "failed to sign CSR: %v", err)
	}

	caCertPEM := s.enrollSvc.GetCACertPEM()

	nodeID, err := s.enrollSvc.CreateNodeOnEnroll(ctx, nodeName, nodeGroupID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "enrolled but failed to create node record: %v", err)
	}

	if err := s.enrollSvc.SetNodeCertificate(ctx, nodeID, serial, notAfter); err != nil {
		log.Printf("Warning: failed to store cert serial for Kerberos-enrolled node %s: %v", nodeID, err)
	}

	log.Printf("Kerberos agent enrolled: principal=%s name=%s group=%s node_id=%s cert_serial=%s expires=%s",
		principal, nodeName, nodeGroupID, nodeID, serial, notAfter.Format("2006-01-02"))

	return &pb.EnrollResponse{
		NodeId:            nodeID,
		SignedCertPem:     signedCert,
		CaCertPem:         caCertPEM,
		AssignedNodeGroup: nodeGroupID,
	}, nil
}

// checkAdminAuth validates the x-admin-token metadata header.
func (s *EnrollmentServer) checkAdminAuth(ctx context.Context) error {
	if s.adminToken == "" {
		return status.Errorf(codes.FailedPrecondition, "BOR_ADMIN_TOKEN not configured on server")
	}

	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Errorf(codes.Unauthenticated, "missing metadata")
	}

	tokens := md.Get("x-admin-token")
	if len(tokens) == 0 {
		return status.Errorf(codes.Unauthenticated, "x-admin-token header required")
	}

	if subtle.ConstantTimeCompare([]byte(tokens[0]), []byte(s.adminToken)) != 1 {
		return status.Errorf(codes.PermissionDenied, "invalid admin token")
	}

	return nil
}
