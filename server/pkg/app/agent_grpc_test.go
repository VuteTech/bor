package app

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// The agent port has to close a connection that reached its maximum age,
// so that the agent connects again and its certificate is checked in a new
// TLS handshake. grpc-go does that only on its own transport: a server
// mounted in net/http through ServeHTTP keeps the connection for ever.
func TestAgentGRPCServerClosesAgedConnections(t *testing.T) {
	// Borrow a self-signed server certificate.
	donor := httptest.NewUnstartedServer(nil)
	donor.StartTLS()
	cert := donor.TLS.Certificates[0]
	donor.Close()

	const maxAge = 300 * time.Millisecond
	srv := newAgentGRPCServer(&tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}, maxAge)
	healthpb.RegisterHealthServer(srv, health.NewServer())

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(
		credentials.NewTLS(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}))) //nolint:gosec // test server with a throwaway certificate
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// A long-lived stream, like the policy stream of an agent.
	stream, err := healthpb.NewHealthClient(conn).Watch(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("first message: %v", err)
	}

	// The server announces the end of the connection once it is too old;
	// the stream may run on for the grace period (a minute), so the test
	// watches for the announcement on a new call instead of waiting.
	deadline := time.Now().Add(4 * time.Second)
	first := peerPort(ctx, t, conn)
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		if port := peerPort(ctx, t, conn); port != first {
			return // the client was moved to a new connection
		}
	}
	t.Fatalf("connection still in use %v after its maximum age of %v", 4*time.Second, maxAge)
}

// peerPort makes a call and returns the local address the client used for
// it, which changes when the client had to open a new connection.
func peerPort(ctx context.Context, t *testing.T, conn *grpc.ClientConn) string {
	t.Helper()
	var p peer.Peer
	_, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{}, grpc.WaitForReady(true), grpc.Peer(&p))
	if err != nil {
		if status.Code(err) == codes.Unavailable && strings.Contains(err.Error(), "max_age") {
			return "goaway"
		}
		t.Fatalf("health check: %v", err)
	}
	if p.LocalAddr == nil {
		t.Fatal("no local address for the call")
	}
	return p.LocalAddr.String()
}
