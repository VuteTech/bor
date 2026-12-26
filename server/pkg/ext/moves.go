// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package ext

import (
	"context"
	"errors"
	"time"
)

// Moves lets a module move a node from one independent server to another.
// The module talks to both servers; each of them does its part here.
//
// The server the node comes from orders its agent to enroll at the other
// one. The agent keeps its identity until the new one works, and confirms
// to the new server once it uses it. Only then is the old identity ended.
type Moves interface {
	// Endpoint says where the agents of other servers reach this one.
	Endpoint() AgentEndpoint

	// Expect prepares this server for a node of another one and returns
	// the enrollment token for it, the same one when it is called again.
	// It returns ErrNodeNameTaken when a node has the name already.
	Expect(ctx context.Context, in *ExpectedNode) (token string, err error)

	// Order makes the agent of a node of this server move, as soon as it
	// is connected. Calling it again changes nothing. It returns
	// ErrNoSuchNode without such a node.
	Order(ctx context.Context, order *MoveOrder) error

	// State returns how far a move is on this server, or ErrNoSuchMove.
	State(ctx context.Context, moveID string) (MoveState, error)

	// Complete ends the identity of a node that moved away: its
	// certificates are revoked and it is marked as moved. done reports
	// whether this call did it.
	Complete(ctx context.Context, moveID string) (done bool, err error)

	// Forget gives a move up: the order is withdrawn, the token ends, and
	// a node that enrolled for it but never connected is deleted. A move
	// that was completed stays on record.
	Forget(ctx context.Context, moveID string) error

	// Open returns the IDs of the moves that are not completed.
	Open(ctx context.Context) ([]string, error)

	// ExportVolumes returns the encrypted volumes of a node whose move is
	// completed, with their recovery keys in plain text, and audits that.
	// The caller has to encrypt them for the other server, and wipe them.
	ExportVolumes(ctx context.Context, moveID string) ([]MovedVolume, error)

	// ImportVolumes takes the recovery keys of a node that arrived into
	// escrow and has its agent replace them, which also binds the volumes
	// to what the policies of this server ask for. A key the agent escrowed
	// here since the move began is newer and stays. Calling it again
	// changes nothing. It returns ErrNoEscrow when this server cannot keep
	// recovery keys.
	ImportVolumes(ctx context.Context, moveID string, volumes []MovedVolume) error
}

// MovedVolume is an encrypted volume of a node that moves.
type MovedVolume struct {
	LuksUUID      string
	MappingName   string
	Mountpoints   []string
	IsSystem      bool
	LuksVersion   int
	Cipher        string
	VolumeKeyBits int
	// EscrowID identifies the key, also in the header of the volume.
	EscrowID string
	// RecoveryKey opens Keyslot, which has the fingerprint.
	RecoveryKey        []byte
	Keyslot            int
	KeyslotFingerprint string
}

// AgentEndpoint is where agents reach a server.
type AgentEndpoint struct {
	// Address is empty when the server does not know its name.
	Address        string
	EnrollmentPort int
	PolicyPort     int
	// CABundlePEM are the CA certificates its agents trust.
	CABundlePEM []byte
}

// ExpectedNode is a node that is to come from another server.
type ExpectedNode struct {
	MoveID   string
	NodeName string
	// GroupIDs are the node groups it joins. Those that do not exist here
	// are left out.
	GroupIDs []string
	// From names the other server, for people.
	From    string
	Expires time.Time
}

// MoveOrder sends a node of this server to another one.
type MoveOrder struct {
	MoveID   string
	NodeName string
	Endpoint AgentEndpoint
	Token    string
	// To names the other server, for people.
	To      string
	Expires time.Time
}

// States of a move on one server.
const (
	// Where the node comes from.
	MoveStatePending   = "pending"   // the agent did not get the order yet
	MoveStateDelivered = "delivered" // the agent has the order
	MoveStateLeft      = "left"      // the agent uses the other server
	MoveStateFailed    = "failed"    // the agent stays; Message says why
	MoveStateDone      = "done"      // Complete was called

	// Where the node goes.
	MoveStateExpected = "expected" // the token was not used yet
	MoveStateEnrolled = "enrolled" // the agent enrolled
	MoveStateArrived  = "arrived"  // the agent confirmed that it stays
)

// MoveState is how far a move is on one server.
type MoveState struct {
	State   string
	Message string
	// NodeID is the node on this server, once there is one.
	NodeID string
}

// Errors of Moves.
var (
	ErrNoSuchNode    = errors.New("there is no node with this name")
	ErrNoSuchMove    = errors.New("there is no such move")
	ErrNodeNameTaken = errors.New("a node with this name exists already")
	ErrNoEscrow      = errors.New("recovery key escrow is not configured")
	// ErrInvalidVolume says that ImportVolumes got something that is no
	// volume with a recovery key.
	ErrInvalidVolume = errors.New("a volume or its recovery key is not valid")
)
