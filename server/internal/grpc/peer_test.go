// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// dialTest serves srv in memory and connects to it.
func dialTest(t *testing.T, srv *grpc.Server) *grpc.ClientConn {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///test",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// echoServer echoes output until "bye", and reports how calls ended.
type echoServer struct {
	pb.UnimplementedPolicyServiceServer
	node  chan string
	ended chan error
}

func (e *echoServer) RemoteShell(stream pb.PolicyService_RemoteShellServer) error {
	e.node <- metadata.ValueFromIncomingContext(stream.Context(), peerNodeHeader)[0]
	for {
		frame, err := stream.Recv()
		if err != nil {
			e.ended <- err
			return nil
		}
		if string(frame.GetOutput()) == "bye" {
			return status.Error(codes.Aborted, "goodbye")
		}
		if err := stream.Send(&pb.RemoteShellServerFrame{Frame: &pb.RemoteShellServerFrame_Input{
			Input: append([]byte(frame.GetHello().GetSessionId()), frame.GetOutput()...)}}); err != nil {
			return err
		}
	}
}

// frontServer is the server the agent reached.
type frontServer struct {
	pb.UnimplementedPolicyServiceServer
	policy *PolicyServer
}

func (f *frontServer) RemoteShell(stream pb.PolicyService_RemoteShellServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	client, ctx, err := f.policy.sessionServer(stream.Context(), first.GetHello().GetSessionId(), "node-1")
	if err != nil {
		return err
	}
	return passOn(ctx, stream, first, client.RemoteShell)
}

// peersAt finds the session "elsewhere" on conn.
type peersAt struct{ conn grpc.ClientConnInterface }

func (p peersAt) DialSession(_ context.Context, id string) (grpc.ClientConnInterface, error) {
	switch id {
	case "elsewhere":
		return p.conn, nil
	case "unreachable":
		return nil, errors.New("connection refused")
	}
	return nil, nil
}

func hello(id string) *pb.RemoteShellAgentFrame {
	return &pb.RemoteShellAgentFrame{Frame: &pb.RemoteShellAgentFrame_Hello{Hello: &pb.RemoteShellHello{SessionId: id}}}
}

func output(s string) *pb.RemoteShellAgentFrame {
	return &pb.RemoteShellAgentFrame{Frame: &pb.RemoteShellAgentFrame_Output{Output: []byte(s)}}
}

func TestSessionStreamsArePassedOn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	echo := &echoServer{node: make(chan string, 10), ended: make(chan error, 10)}
	back := grpc.NewServer()
	pb.RegisterPolicyServiceServer(back, echo)
	front := grpc.NewServer()
	pb.RegisterPolicyServiceServer(front, &frontServer{policy: (&PolicyServer{}).WithSessionPeers(peersAt{dialTest(t, back)})})
	agent := pb.NewPolicyServiceClient(dialTest(t, front))

	open := func(ctx context.Context, id string) pb.PolicyService_RemoteShellClient {
		t.Helper()
		stream, err := agent.RemoteShell(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := stream.Send(hello(id)); err != nil {
			t.Fatal(err)
		}
		return stream
	}
	expect := func(stream pb.PolicyService_RemoteShellClient, want string) {
		t.Helper()
		frame, err := stream.Recv()
		if err != nil || string(frame.GetInput()) != want {
			t.Fatalf("got %q, %v, want %q", frame.GetInput(), err, want)
		}
	}

	// Both directions, and the status the other server ends with.
	stream := open(ctx, "elsewhere")
	expect(stream, "elsewhere")
	if node := <-echo.node; node != "node-1" {
		t.Errorf("passed on for node %q", node)
	}
	for _, s := range []string{"a", "b"} {
		if err := stream.Send(output(s)); err != nil {
			t.Fatal(err)
		}
		expect(stream, s)
	}
	_ = stream.Send(output("bye"))
	if _, err := stream.Recv(); status.Code(err) != codes.Aborted {
		t.Errorf("ended with %v", err)
	}

	// The agent finishes, or is lost.
	stream = open(ctx, "elsewhere")
	expect(stream, "elsewhere")
	_ = stream.CloseSend()
	if err := <-echo.ended; !errors.Is(err, io.EOF) {
		t.Errorf("the other server saw %v", err)
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Errorf("the agent saw %v", err)
	}
	lostCtx, lose := context.WithCancel(ctx)
	stream = open(lostCtx, "elsewhere")
	expect(stream, "elsewhere")
	lose()
	if err := <-echo.ended; status.Code(err) != codes.Canceled {
		t.Errorf("the other server saw %v", err)
	}

	for id, want := range map[string]codes.Code{"unknown": codes.NotFound, "unreachable": codes.Unavailable} {
		if _, err := open(ctx, id).Recv(); status.Code(err) != want {
			t.Errorf("%s: %v, want %v", id, err, want)
		}
	}
}

// noRelays is a server without any session.
type noRelays struct{ asked chan string }

func (n noRelays) AttachAgent(_, node string) (*services.ShellRelay, error) {
	n.asked <- node
	return nil, errors.New("no such session")
}
func (n noRelays) AttachDesktopAgent(_, node string) (*services.DesktopRelay, error) {
	n.asked <- node
	return nil, errors.New("no such session")
}
func (noRelays) Decision(context.Context, string, string, pb.RemoteShellDecision, string) (bool, error) {
	return false, nil
}
func (noRelays) NodeConnected(context.Context, *models.Node) {}

func TestPeerServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	relays := noRelays{make(chan string, 1)}
	// It would find every session on yet another server.
	policy := (&PolicyServer{}).WithRemoteShell(relays).WithSessionPeers(peersAt{})
	client := pb.NewPolicyServiceClient(dialTest(t, NewPeerServer(policy)))

	shell := func(ctx context.Context) error {
		stream, err := client.RemoteShell(ctx)
		if err != nil {
			return err
		}
		_ = stream.Send(hello("unreachable"))
		_, err = stream.Recv()
		return err
	}
	if err := shell(ctx); status.Code(err) != codes.InvalidArgument {
		t.Errorf("without a node: %v", err)
	}
	if err := shell(metadata.AppendToOutgoingContext(ctx, peerNodeHeader, "node-1")); status.Code(err) != codes.NotFound {
		t.Errorf("a session that is not here was passed on again: %v", err)
	}
	if node := <-relays.asked; node != "node-1" {
		t.Errorf("asked for a session of %q", node)
	}
	if _, err := client.Heartbeat(ctx, &pb.HeartbeatRequest{}); status.Code(err) != codes.Unimplemented {
		t.Errorf("other calls are offered: %v", err)
	}
}
