// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"context"
	"errors"
	"io"
	"log"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// peerNodeHeader names the node whose stream a server passes on to
// another one, which has no client certificate to read it from.
const peerNodeHeader = "bor-node"

// SessionPeers finds the server that relays a remote access session.
type SessionPeers interface {
	// DialSession returns a connection to the server of a session, nil
	// when no other server relays it.
	DialSession(ctx context.Context, sessionID string) (grpc.ClientConnInterface, error)
}

// WithSessionPeers passes the remote access streams of agents on to the
// server that relays the session.
func (s *PolicyServer) WithSessionPeers(peers SessionPeers) *PolicyServer {
	s.sessionPeers = peers
	return s
}

type peerNodeKey struct{}

// sessionNode returns the name of the node a remote access stream belongs
// to.
func (s *PolicyServer) sessionNode(ctx context.Context) (string, error) {
	if name, ok := ctx.Value(peerNodeKey{}).(string); ok {
		return name, nil
	}
	node, err := s.resolveNode(ctx, "")
	if err != nil {
		return "", err
	}
	return node.Name, nil
}

// sessionServer returns a client of the server that relays a session and
// the context for the call to it.
func (s *PolicyServer) sessionServer(ctx context.Context, sessionID, nodeName string) (pb.PolicyServiceClient, context.Context, error) {
	notFound := status.Errorf(codes.NotFound, "no such session")
	if _, passedOn := ctx.Value(peerNodeKey{}).(string); passedOn || s.sessionPeers == nil {
		return nil, nil, notFound
	}
	conn, err := s.sessionPeers.DialSession(ctx, sessionID)
	if err != nil {
		log.Printf("remote access: session of %s on another server: %v", nodeName, err)
		return nil, nil, status.Errorf(codes.Unavailable, "the server of the session cannot be reached")
	}
	if conn == nil {
		return nil, nil, notFound
	}
	return pb.NewPolicyServiceClient(conn), metadata.AppendToOutgoingContext(ctx, peerNodeHeader, nodeName), nil
}

// passOn connects the stream of an agent, whose first frame was read
// already, with the same call to another server until either ends.
func passOn[Req, Res any](ctx context.Context, agent grpc.BidiStreamingServer[Req, Res], first *Req,
	call func(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[Req, Res], error),
) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	server, err := call(ctx)
	if err != nil {
		return err
	}
	if err := server.Send(first); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	go func() {
		for {
			frame, err := agent.Recv()
			if errors.Is(err, io.EOF) {
				_ = server.CloseSend()
				return
			}
			if err == nil {
				err = server.Send(frame)
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					cancel()
				}
				// With EOF the server has ended the call, and the loop
				// below gets the reason.
				return
			}
		}
	}()
	for {
		frame, err := server.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := agent.Send(frame); err != nil {
			return err
		}
	}
}

// peerServer offers the remote access streams, and nothing else, to the
// other servers.
type peerServer struct {
	pb.UnimplementedPolicyServiceServer
	policy *PolicyServer
}

// NewPeerServer returns the gRPC server for calls other servers pass on.
// It takes the name of the node from the caller, so only they may reach it.
func NewPeerServer(policy *PolicyServer, opts ...grpc.ServerOption) *grpc.Server {
	srv := grpc.NewServer(opts...)
	pb.RegisterPolicyServiceServer(srv, &peerServer{policy: policy})
	return srv
}

// peerStream is a stream that belongs to a named node.
type peerStream[Req, Res any] struct {
	grpc.BidiStreamingServer[Req, Res]
	ctx context.Context //nolint:containedctx // replaces the context of the stream
}

func (p *peerStream[Req, Res]) Context() context.Context { return p.ctx }

func fromPeer[Req, Res any](stream grpc.BidiStreamingServer[Req, Res]) (grpc.BidiStreamingServer[Req, Res], error) {
	names := metadata.ValueFromIncomingContext(stream.Context(), peerNodeHeader)
	if len(names) != 1 || names[0] == "" {
		return nil, status.Errorf(codes.InvalidArgument, "the node is not named")
	}
	return &peerStream[Req, Res]{stream, context.WithValue(stream.Context(), peerNodeKey{}, names[0])}, nil
}

func (p *peerServer) RemoteShell(stream pb.PolicyService_RemoteShellServer) error {
	named, err := fromPeer(stream)
	if err != nil {
		return err
	}
	return p.policy.RemoteShell(named)
}

func (p *peerServer) RemoteDesktop(stream pb.PolicyService_RemoteDesktopServer) error {
	named, err := fromPeer(stream)
	if err != nil {
		return err
	}
	return p.policy.RemoteDesktop(named)
}
