// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package ext

import (
	"context"
	"net/http"

	"google.golang.org/grpc"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Cluster connects this server to others that run on the same database.
// Without one the server expects to be alone. A module provides it through
// ClusterHost.Attach.
type Cluster interface {
	// ServerID identifies this server process among the others.
	ServerID() string
	// PublishResync announces a policy change of some node groups, or of
	// all without groups, to every server. Each of them, this one
	// included, takes it over with ClusterHost.ApplyResync.
	PublishResync(groupIDs []string)
	// ForwardToNode hands an update to the server an agent is connected
	// to; false when that is no other server, or the update is one whose
	// answer is awaited here (the request is passed on instead, see
	// ServerOfNode).
	ForwardToNode(nodeName string, update *pb.PolicyUpdate) bool
	// RequestMetadataElsewhere asks the agents of the other servers for a
	// heartbeat and returns their number.
	RequestMetadataElsewhere() int
	// NodeConnected records that a node opened its policy stream on this
	// server and keeps its online status; the returned function records
	// the end of the stream.
	NodeConnected(ctx context.Context, nodeID string) (disconnected func(), err error)
	// ServerOfNode returns the id of the server that holds the policy
	// stream of a node, "" when the node is not connected.
	ServerOfNode(ctx context.Context, nodeID string) (string, error)
	// ForwardHTTP has another server answer a request, WebSockets
	// included, through its ClusterHost.PeerHandler. It answers the
	// request itself when that server cannot be reached.
	ForwardHTTP(serverID string, w http.ResponseWriter, r *http.Request)
	// DialServer returns a connection for gRPC calls to the PeerHandler of
	// another server. The cluster owns the connection.
	DialServer(ctx context.Context, serverID string) (grpc.ClientConnInterface, error)
	// Leave is called when the server stops.
	Leave(ctx context.Context)
}

// ServerIdentity is what servers on one database have to share, and the
// version of this one.
type ServerIdentity struct {
	Version string
	// CAFingerprint is the CA the server issues from; PreviousCAs are the
	// ones it still accepts during a CA rotation.
	CAFingerprint string
	PreviousCAs   []string
	// PQCAFingerprint is the post-quantum CA, "" without one.
	PQCAFingerprint string
	// KEKID names the key-encryption key, "" without one.
	KEKID string
}

// ClusterHost is what the server offers to the module that connects it to
// others.
type ClusterHost interface {
	Identity() (ServerIdentity, error)
	// ReloadCATrust reads the CA rotation state again, which a rotation
	// step on another server may have changed.
	ReloadCATrust() error

	// Revision is the policy revision this server is at.
	Revision() int64
	// ApplyResync takes over a revision and signals the connected agents
	// of the groups, or all agents without groups.
	ApplyResync(revision int64, groupIDs []string)
	// DeliverLocal queues an update for an agent connected to this server.
	DeliverLocal(nodeName string, update *pb.PolicyUpdate) bool
	// RequestMetadataFromLocal asks the agents connected to this server
	// for a heartbeat and returns their number.
	RequestMetadataFromLocal() int

	// Listen calls receive for every PostgreSQL notification on channel,
	// in order, until ctx ends, and connected whenever the connection was
	// established again: notifications sent in between are lost. It
	// returns once the first connection listens.
	Listen(ctx context.Context, channel string, receive func(payload string), connected func()) error
	// EndLostSessions ends the remote access sessions relayed by servers
	// that are not in running, the ids of all servers that run. Sessions
	// younger than a minute are left for the next call.
	EndLostSessions(ctx context.Context, running []string)

	// PeerHandler serves what other servers pass on to this one: HTTP
	// requests and, over HTTP/2, gRPC calls. It believes what they say
	// about the client, so the module must let nobody else reach it.
	PeerHandler() http.Handler

	// Attach connects the server to c. Call it once, from Init.
	Attach(c Cluster) error
}
