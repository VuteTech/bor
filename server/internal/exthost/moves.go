// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package exthost

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/VuteTech/Bor/server/pkg/ext"
)

const (
	moveOut = "out"
	moveIn  = "in"

	moveTokenBinding = "node-move-token"
	maxMoveMessage   = 500
)

// MoveDeps is what Moves needs of the server.
type MoveDeps struct {
	DB *sql.DB
	// Endpoint is where agents reach this server.
	Endpoint func() ext.AgentEndpoint
	// RevokeNode revokes the certificates of a node.
	RevokeNode func(ctx context.Context, nodeID, reason string) ([]string, error)
	// Nudge asks the agent of a node for a heartbeat, which delivers the
	// order to it.
	Nudge func(nodeName string)
	// Volumes has the recovery keys of encrypted volumes.
	Volumes MovedVolumes
	// SecretRoot and Keyring protect the tokens at rest, as in Deps.
	Secrets *Deps
}

// MovedVolumes hands the recovery keys of nodes over.
type MovedVolumes interface {
	// ExportVolumes returns the volumes of a node that have a recovery key.
	ExportVolumes(ctx context.Context, nodeID, to string) ([]ext.MovedVolume, error)
	// ImportVolumes takes them in for a node that arrived. Keys that were
	// escrowed after since stay.
	ImportVolumes(ctx context.Context, nodeID, from string, since time.Time, volumes []ext.MovedVolume) error
}

// Moves implements ext.Moves, and what the agent-facing services need for
// a move.
type Moves struct {
	deps  MoveDeps
	store ext.SecretStore
}

// NewMoves creates the part of the server that moves nodes to and from
// other servers.
func NewMoves(deps MoveDeps) *Moves {
	return &Moves{deps: deps, store: (&host{deps: deps.Secrets, name: "node-moves"}).SecretStore()}
}

func moveTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Endpoint implements ext.Moves.
func (m *Moves) Endpoint() ext.AgentEndpoint { return m.deps.Endpoint() }

// Expect implements ext.Moves.
func (m *Moves) Expect(ctx context.Context, in *ext.ExpectedNode) (string, error) {
	var sealed string
	err := m.deps.DB.QueryRowContext(ctx, `SELECT token_sealed FROM node_moves WHERE id = $1 AND direction = $2`, in.MoveID, moveIn).Scan(&sealed)
	if err == nil {
		if sealed == "" {
			return "", nil // used already
		}
		token, _, openErr := m.store.Unprotect(sealed, moveTokenBinding)
		return string(token), openErr
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("moves: read the expected node: %w", err)
	}
	var taken bool
	// The record of a node that moved away from here is free for it when
	// it comes back.
	if err = m.deps.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM nodes n WHERE n.name = $1 AND NOT EXISTS
			(SELECT 1 FROM node_moves v WHERE v.node_id = n.id AND v.direction = $3 AND v.state = $4))
		OR EXISTS (SELECT 1 FROM node_moves WHERE node_name = $1 AND direction = $2 AND state <> $5)`,
		in.NodeName, moveIn, moveOut, ext.MoveStateDone, ext.MoveStateArrived).Scan(&taken); err != nil {
		return "", fmt.Errorf("moves: look for the node name: %w", err)
	}
	if taken {
		return "", ext.ErrNodeNameTaken
	}
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	if sealed, err = m.store.Protect([]byte(token), moveTokenBinding); err != nil {
		return "", err
	}
	_, err = m.deps.DB.ExecContext(ctx, `INSERT INTO node_moves (id, direction, node_name, state, token_hash, token_sealed, other_server, group_ids, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7,
			ARRAY(SELECT id FROM node_groups WHERE id::text = ANY($8::text[])), $9)
		ON CONFLICT (id) DO NOTHING`,
		in.MoveID, moveIn, in.NodeName, ext.MoveStateExpected, moveTokenHash(token), sealed, in.From, pq.Array(in.GroupIDs), in.Expires)
	if err != nil {
		return "", fmt.Errorf("moves: expect a node: %w", err)
	}
	return token, nil
}

// Order implements ext.Moves.
func (m *Moves) Order(ctx context.Context, o *ext.MoveOrder) error {
	var nodeID string
	err := m.deps.DB.QueryRowContext(ctx, `SELECT id FROM nodes WHERE name = $1`, o.NodeName).Scan(&nodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return ext.ErrNoSuchNode
	}
	if err != nil {
		return fmt.Errorf("moves: find the node: %w", err)
	}
	sealed, err := m.store.Protect([]byte(o.Token), moveTokenBinding)
	if err != nil {
		return err
	}
	res, err := m.deps.DB.ExecContext(ctx, `INSERT INTO node_moves
		(id, direction, node_name, node_id, state, token_sealed, address, enrollment_port, policy_port, ca_bundle, other_server, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) ON CONFLICT (id) DO NOTHING`,
		o.MoveID, moveOut, o.NodeName, nodeID, ext.MoveStatePending, sealed, o.Endpoint.Address, o.Endpoint.EnrollmentPort,
		o.Endpoint.PolicyPort, o.Endpoint.CABundlePEM, o.To, o.Expires)
	if err != nil {
		return fmt.Errorf("moves: save the order: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 && m.deps.Nudge != nil {
		m.deps.Nudge(o.NodeName)
	}
	return nil
}

// State implements ext.Moves.
func (m *Moves) State(ctx context.Context, moveID string) (ext.MoveState, error) {
	var st ext.MoveState
	var nodeID sql.NullString
	err := m.deps.DB.QueryRowContext(ctx, `SELECT state, message, node_id FROM node_moves WHERE id = $1`, moveID).Scan(&st.State, &st.Message, &nodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return st, ext.ErrNoSuchMove
	}
	if err != nil {
		return st, fmt.Errorf("moves: read the state: %w", err)
	}
	st.NodeID = nodeID.String
	return st, nil
}

// Complete implements ext.Moves.
func (m *Moves) Complete(ctx context.Context, moveID string) (bool, error) {
	var nodeID, to, state string
	err := m.deps.DB.QueryRowContext(ctx, `SELECT node_id, other_server, state FROM node_moves WHERE id = $1 AND direction = $2`,
		moveID, moveOut).Scan(&nodeID, &to, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ext.ErrNoSuchMove
	}
	if err != nil {
		return false, fmt.Errorf("moves: complete: %w", err)
	}
	if state == ext.MoveStateDone {
		return false, nil
	}
	// Marked as done last, so that what fails is tried again.
	reason := "Moved to " + to
	if _, err = m.deps.RevokeNode(ctx, nodeID, reason); err != nil {
		return false, fmt.Errorf("moves: revoke the certificates of the node: %w", err)
	}
	if _, err = m.deps.DB.ExecContext(ctx, `UPDATE nodes SET status_cached = 'offline', status_reason = $2, updated_at = NOW() WHERE id = $1`, nodeID, reason); err != nil {
		return false, fmt.Errorf("moves: mark the node: %w", err)
	}
	if _, err = m.deps.DB.ExecContext(ctx, `UPDATE node_moves SET state = $2, token_sealed = '', updated_at = NOW() WHERE id = $1`,
		moveID, ext.MoveStateDone); err != nil {
		return false, fmt.Errorf("moves: complete: %w", err)
	}
	return true, nil
}

// Forget implements ext.Moves.
func (m *Moves) Forget(ctx context.Context, moveID string) error {
	// A node that enrolled for the move and never connected is nobody's.
	if _, err := m.deps.DB.ExecContext(ctx, `DELETE FROM nodes n USING node_moves v
		WHERE v.id = $1 AND v.direction = $2 AND v.state = $3 AND n.id = v.node_id AND n.last_seen IS NULL`,
		moveID, moveIn, ext.MoveStateEnrolled); err != nil {
		return fmt.Errorf("moves: delete the node that never came: %w", err)
	}
	if _, err := m.deps.DB.ExecContext(ctx, `DELETE FROM node_moves WHERE id = $1 AND NOT (direction = $2 AND state = $3)`,
		moveID, moveOut, ext.MoveStateDone); err != nil {
		return fmt.Errorf("moves: forget: %w", err)
	}
	return nil
}

// Open implements ext.Moves.
func (m *Moves) Open(ctx context.Context) ([]string, error) {
	rows, err := m.deps.DB.QueryContext(ctx, `SELECT id FROM node_moves WHERE state <> $1 ORDER BY id`, ext.MoveStateDone)
	if err != nil {
		return nil, fmt.Errorf("moves: list: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("moves: list: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ExportVolumes implements ext.Moves.
func (m *Moves) ExportVolumes(ctx context.Context, moveID string) ([]ext.MovedVolume, error) {
	var nodeID, to string
	err := m.deps.DB.QueryRowContext(ctx, `SELECT node_id, other_server FROM node_moves WHERE id = $1 AND direction = $2 AND state = $3`,
		moveID, moveOut, ext.MoveStateDone).Scan(&nodeID, &to)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ext.ErrNoSuchMove
	}
	if err != nil {
		return nil, fmt.Errorf("moves: find the node that left: %w", err)
	}
	return m.deps.Volumes.ExportVolumes(ctx, nodeID, to)
}

// ImportVolumes implements ext.Moves.
func (m *Moves) ImportVolumes(ctx context.Context, moveID string, volumes []ext.MovedVolume) error {
	var nodeID, from string
	var since time.Time
	err := m.deps.DB.QueryRowContext(ctx, `SELECT node_id, other_server, created_at FROM node_moves WHERE id = $1 AND direction = $2 AND state = $3`,
		moveID, moveIn, ext.MoveStateArrived).Scan(&nodeID, &from, &since)
	if errors.Is(err, sql.ErrNoRows) {
		return ext.ErrNoSuchMove
	}
	if err != nil {
		return fmt.Errorf("moves: find the node that arrived: %w", err)
	}
	return m.deps.Volumes.ImportVolumes(ctx, nodeID, from, since, volumes)
}

// ─── For the services the agents talk to ───────────────────────────────

// Claim uses up the enrollment token of an expected node. ok is false when
// token is none, has ended, or is for a node of another name.
func (m *Moves) Claim(ctx context.Context, token, nodeName string) (moveID string, groupIDs []string, ok bool, err error) {
	err = m.deps.DB.QueryRowContext(ctx, `UPDATE node_moves SET state = $1, token_hash = NULL, token_sealed = '', updated_at = NOW()
		WHERE token_hash = $2 AND direction = $3 AND state = $4 AND node_name = $5 AND expires_at > NOW()
		RETURNING id, group_ids::text[]`,
		ext.MoveStateEnrolled, moveTokenHash(token), moveIn, ext.MoveStateExpected, nodeName).Scan(&moveID, pq.Array(&groupIDs))
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, false, nil
	}
	if err != nil {
		return "", nil, false, fmt.Errorf("moves: use the token: %w", err)
	}
	return moveID, groupIDs, true, nil
}

// Returning gives a node that comes back to this server the record it left
// here. ok is false when there is none.
func (m *Moves) Returning(ctx context.Context, nodeName string) (nodeID string, ok bool, err error) {
	err = m.deps.DB.QueryRowContext(ctx, `DELETE FROM node_moves v USING nodes n
		WHERE n.name = $1 AND v.node_id = n.id AND v.direction = $2 AND v.state = $3 RETURNING n.id`,
		nodeName, moveOut, ext.MoveStateDone).Scan(&nodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("moves: find the record of the node: %w", err)
	}
	if _, err = m.deps.DB.ExecContext(ctx, `UPDATE nodes SET status_reason = '', updated_at = NOW() WHERE id = $1`, nodeID); err != nil {
		return "", false, fmt.Errorf("moves: take the record of the node again: %w", err)
	}
	return nodeID, true, nil
}

// Enrolled records the node that enrolled for a move.
func (m *Moves) Enrolled(ctx context.Context, moveID, nodeID string) error {
	if _, err := m.deps.DB.ExecContext(ctx, `UPDATE node_moves SET node_id = $2, updated_at = NOW() WHERE id = $1 AND direction = $3`, moveID, nodeID, moveIn); err != nil {
		return fmt.Errorf("moves: record the node: %w", err)
	}
	return nil
}

// OrderFor returns the order the agent of a node has to carry out, nil
// without one. An agent that cannot move makes the move fail.
func (m *Moves) OrderFor(ctx context.Context, nodeID string, canMove bool) (*ext.MoveOrder, error) {
	o := &ext.MoveOrder{}
	var sealed string
	err := m.deps.DB.QueryRowContext(ctx, `SELECT id, node_name, token_sealed, address, enrollment_port, policy_port, ca_bundle, other_server
		FROM node_moves WHERE node_id = $1 AND direction = $2 AND state IN ($3, $4) AND expires_at > NOW()
		ORDER BY created_at LIMIT 1`, nodeID, moveOut, ext.MoveStatePending, ext.MoveStateDelivered).
		Scan(&o.MoveID, &o.NodeName, &sealed, &o.Endpoint.Address, &o.Endpoint.EnrollmentPort, &o.Endpoint.PolicyPort, &o.Endpoint.CABundlePEM, &o.To)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("moves: read the order: %w", err)
	}
	if !canMove {
		return nil, m.Result(ctx, nodeID, o.MoveID, false, "the agent of the node is too old to move; update it first")
	}
	token, _, err := m.store.Unprotect(sealed, moveTokenBinding)
	if err != nil {
		return nil, fmt.Errorf("moves: open the token: %w", err)
	}
	o.Token = string(token)
	if _, err = m.deps.DB.ExecContext(ctx, `UPDATE node_moves SET state = $2, updated_at = NOW() WHERE id = $1 AND state = $3`,
		o.MoveID, ext.MoveStateDelivered, ext.MoveStatePending); err != nil {
		return nil, fmt.Errorf("moves: record the delivery: %w", err)
	}
	return o, nil
}

// Result records what the agent of a node says about its move.
func (m *Moves) Result(ctx context.Context, nodeID, moveID string, success bool, message string) error {
	state := ext.MoveStateFailed
	if success {
		state = ext.MoveStateLeft
	}
	if r := []rune(message); len(r) > maxMoveMessage {
		message = string(r[:maxMoveMessage])
	}
	if _, err := m.deps.DB.ExecContext(ctx, `UPDATE node_moves SET state = $3, message = $4, token_sealed = '', updated_at = NOW()
		WHERE id = $1 AND node_id = $2 AND direction = $5 AND state IN ($6, $7)`,
		moveID, nodeID, state, message, moveOut, ext.MoveStatePending, ext.MoveStateDelivered); err != nil {
		return fmt.Errorf("moves: record the result: %w", err)
	}
	return nil
}

// Confirm records that the agent of a node that came from another server
// stays. It returns ext.ErrNoSuchMove when the node did not come by this
// move.
func (m *Moves) Confirm(ctx context.Context, nodeID, moveID string) error {
	res, err := m.deps.DB.ExecContext(ctx, `UPDATE node_moves SET state = $3, updated_at = NOW()
		WHERE id = $1 AND node_id = $2 AND direction = $4 AND state IN ($5, $3)`,
		moveID, nodeID, ext.MoveStateArrived, moveIn, ext.MoveStateEnrolled)
	if err != nil {
		return fmt.Errorf("moves: confirm: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ext.ErrNoSuchMove
	}
	return nil
}

// noMoves is ext.Moves of a server that cannot move nodes (tests).
type noMoves struct{}

var errNoMoves = errors.New("ext: this server cannot move nodes")

func (noMoves) Endpoint() ext.AgentEndpoint                               { return ext.AgentEndpoint{} }
func (noMoves) Expect(context.Context, *ext.ExpectedNode) (string, error) { return "", errNoMoves }
func (noMoves) Order(context.Context, *ext.MoveOrder) error               { return errNoMoves }
func (noMoves) State(context.Context, string) (ext.MoveState, error) {
	return ext.MoveState{}, errNoMoves
}
func (noMoves) Complete(context.Context, string) (bool, error) { return false, errNoMoves }
func (noMoves) Forget(context.Context, string) error           { return errNoMoves }
func (noMoves) Open(context.Context) ([]string, error)         { return nil, nil }
func (noMoves) ExportVolumes(context.Context, string) ([]ext.MovedVolume, error) {
	return nil, errNoMoves
}
func (noMoves) ImportVolumes(context.Context, string, []ext.MovedVolume) error { return errNoMoves }

var _ ext.Moves = (*Moves)(nil)
