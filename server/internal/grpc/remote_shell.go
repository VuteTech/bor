// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"context"
	"errors"
	"io"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// maxRemoteShellOutput bounds one output frame of an agent.
const maxRemoteShellOutput = 64 * 1024

// remoteShellRelays hands out the relay of a session to the agent of its
// node (services.RemoteShellService implements it).
type remoteShellRelays interface {
	AttachAgent(sessionID, nodeName string) (*services.ShellRelay, error)
	AttachDesktopAgent(sessionID, nodeName string) (*services.DesktopRelay, error)
	Decision(ctx context.Context, nodeID, requestID string, decision pb.RemoteShellDecision, user string) (bool, error)
	NodeConnected(ctx context.Context, node *models.Node)
}

// WithRemoteShell enables the RemoteShell and RemoteDesktop streams.
func (s *PolicyServer) WithRemoteShell(relays remoteShellRelays) *PolicyServer {
	s.remoteShell = relays
	return s
}

// remoteShellCapability converts a node's reported capability for
// node_facts.
func remoteShellCapability(c *pb.RemoteShellCapability) models.RemoteShellCapability {
	maxSeconds := int(c.GetMaxDurationSeconds())
	if maxSeconds < 0 {
		maxSeconds = 0
	}
	return models.RemoteShellCapability{
		Enabled:            c.GetEnabled(),
		MinConsent:         services.RemoteShellConsentFromProto(c.GetMinConsent()),
		MaxDurationSeconds: maxSeconds,
	}
}

// RemoteShell relays one terminal session between the agent and the
// operator's browser. The agent names the session in its first frame; the
// session must have been requested for the node the client certificate
// belongs to.
func (s *PolicyServer) RemoteShell(stream pb.PolicyService_RemoteShellServer) error {
	if s.remoteShell == nil {
		return status.Errorf(codes.Unimplemented, "remote shell is not available")
	}
	ctx := stream.Context()
	nodeName, err := s.sessionNode(ctx)
	if err != nil {
		return err
	}
	first, err := stream.Recv()
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "expected a hello frame")
	}
	hello := first.GetHello()
	if hello == nil {
		return status.Errorf(codes.InvalidArgument, "expected a hello frame")
	}
	relay, err := s.remoteShell.AttachAgent(hello.GetSessionId(), nodeName)
	if err != nil {
		// Another server may relay it: an agent opens these streams on a
		// connection of their own, which can reach any of them.
		client, outCtx, perr := s.sessionServer(ctx, hello.GetSessionId(), nodeName)
		if perr != nil {
			return perr
		}
		return passOn(outCtx, stream, first, client.RemoteShell)
	}

	// The agent's frames are read here; the loop below writes to it.
	recvDone := make(chan struct{})
	go func() {
		defer close(recvDone)
		receiveRemoteShell(ctx, stream, relay)
	}()

	for {
		select {
		case frame := <-relay.ToAgent():
			if err := stream.Send(frame); err != nil {
				relay.End("agent_disconnected", "the connection to the agent was lost")
				return nil
			}
		case <-relay.Done():
			reason, _ := relay.EndInfo()
			// Tell the agent to stop the shell; it may already be gone.
			_ = stream.Send(&pb.RemoteShellServerFrame{Frame: &pb.RemoteShellServerFrame_Close{
				Close: &pb.RemoteShellClose{Reason: reason},
			}})
			return nil
		case <-recvDone:
			relay.End("agent_disconnected", "the connection to the agent was lost")
			return nil
		case <-ctx.Done():
			relay.End("agent_disconnected", "the connection to the agent was lost")
			return nil
		}
	}
}

// receiveRemoteShell reads the agent's frames until the stream or the
// session ends.
func receiveRemoteShell(ctx context.Context, stream pb.PolicyService_RemoteShellServer, relay *services.ShellRelay) {
	for {
		frame, err := stream.Recv()
		if err != nil {
			if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				relay.End("agent_disconnected", "the connection to the agent was lost")
			}
			return
		}
		switch f := frame.GetFrame().(type) {
		case *pb.RemoteShellAgentFrame_Started:
			relay.Started(ctx, cleanString(f.Started.GetShell(), 128),
				services.RemoteShellConsentFromProto(f.Started.GetConsent()))
		case *pb.RemoteShellAgentFrame_Output:
			if len(f.Output) > maxRemoteShellOutput {
				relay.End("protocol_error", "the agent sent an oversized frame")
				return
			}
			if !relay.Output(ctx, f.Output) {
				return
			}
		case *pb.RemoteShellAgentFrame_Refused:
			relay.End("refused:"+cleanString(f.Refused.GetCode(), 32), cleanString(f.Refused.GetMessage(), 300))
			return
		case *pb.RemoteShellAgentFrame_Exit:
			reason := cleanString(f.Exit.GetReason(), 32)
			if reason == "" {
				reason = "shell_exited"
			}
			relay.End(reason, "")
			return
		}
	}
}

// ReportRemoteShellDecision records what the user of a node answered to
// an access request, or why nobody could be asked yet.
func (s *PolicyServer) ReportRemoteShellDecision(ctx context.Context, req *pb.ReportRemoteShellDecisionRequest) (*pb.ReportRemoteShellDecisionResponse, error) {
	if s.remoteShell == nil {
		return nil, status.Errorf(codes.Unimplemented, "remote shell is not available")
	}
	node, err := s.resolveNode(ctx, req.GetClientId())
	if err != nil {
		return nil, err
	}
	requestID := req.GetRequestId()
	if len(requestID) != 32 {
		return nil, status.Errorf(codes.InvalidArgument, "request_id is malformed")
	}
	open, err := s.remoteShell.Decision(ctx, node.ID, requestID, req.GetDecision(), cleanString(req.GetUser(), 64))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to record the decision")
	}
	return &pb.ReportRemoteShellDecisionResponse{Open: open}, nil
}
