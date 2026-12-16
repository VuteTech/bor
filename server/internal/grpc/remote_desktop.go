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
	"google.golang.org/protobuf/proto"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// remoteDesktopCapability converts a node's reported capability for
// node_facts.
func remoteDesktopCapability(c *pb.RemoteDesktopCapability) models.RemoteDesktopCapability {
	return models.RemoteDesktopCapability{
		Enabled:   c.GetEnabled(),
		Available: c.GetAvailable(),
		Reason:    cleanString(c.GetReason(), 32),
		Control:   c.GetControl(),
	}
}

// RemoteDesktop relays one desktop session between the agent and the
// operator's browser. The agent names the session in its first frame;
// the session must have been requested for the node the client
// certificate belongs to.
func (s *PolicyServer) RemoteDesktop(stream pb.PolicyService_RemoteDesktopServer) error {
	if s.remoteShell == nil {
		return status.Errorf(codes.Unimplemented, "desktop assistance is not available")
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
	relay, err := s.remoteShell.AttachDesktopAgent(hello.GetSessionId(), nodeName)
	if err != nil {
		// Another server may relay it: an agent opens these streams on a
		// connection of their own, which can reach any of them.
		client, outCtx, perr := s.sessionServer(ctx, hello.GetSessionId(), nodeName)
		if perr != nil {
			return perr
		}
		return passOn(outCtx, stream, first, client.RemoteDesktop)
	}

	// The agent's frames are read here; the loop below writes to it.
	recvDone := make(chan struct{})
	go func() {
		defer close(recvDone)
		receiveRemoteDesktop(ctx, stream, relay)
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
			// Tell the agent to stop showing the screen; it may already
			// be gone.
			_ = stream.Send(&pb.RemoteDesktopServerFrame{Frame: &pb.RemoteDesktopServerFrame_Close{
				Close: &pb.RemoteDesktopClose{Reason: reason},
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

// receiveRemoteDesktop reads the agent's frames until the stream or the
// session ends.
func receiveRemoteDesktop(ctx context.Context, stream pb.PolicyService_RemoteDesktopServer, relay *services.DesktopRelay) {
	for {
		frame, err := stream.Recv()
		if err != nil {
			if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				relay.End("agent_disconnected", "the connection to the agent was lost")
			}
			return
		}
		switch f := frame.GetFrame().(type) {
		case *pb.RemoteDesktopAgentFrame_Started:
			relay.Started(ctx, int(f.Started.GetWidth()), int(f.Started.GetHeight()),
				cleanString(f.Started.GetDesktop(), 32), services.RemoteShellConsentFromProto(f.Started.GetConsent()), f.Started.GetControl())
		case *pb.RemoteDesktopAgentFrame_Picture:
			if proto.Size(f.Picture) > services.RemoteDesktopMaxFrameBytes+64<<10 {
				relay.End("protocol_error", "the agent sent an oversized frame")
				return
			}
			if !relay.Picture(ctx, f.Picture) {
				return
			}
		case *pb.RemoteDesktopAgentFrame_Refused:
			relay.End("refused:"+cleanString(f.Refused.GetCode(), 32), cleanString(f.Refused.GetMessage(), 300))
			return
		case *pb.RemoteDesktopAgentFrame_Exit:
			reason := cleanString(f.Exit.GetReason(), 32)
			if reason == "" {
				reason = "error"
			}
			relay.End(reason, cleanString(f.Exit.GetMessage(), 300))
			return
		}
	}
}
