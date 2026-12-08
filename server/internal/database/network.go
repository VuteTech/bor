// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

// NetworkRepository stores what the server keeps for Network policies
// besides their content: WireGuard peers, issued device certificates
// and staged rollouts.
type NetworkRepository struct {
	db *DB
}

// NewNetworkRepository creates a NetworkRepository.
func NewNetworkRepository(db *DB) *NetworkRepository {
	return &NetworkRepository{db: db}
}

// WireguardPeer is a node's key and addresses for one connection.
type WireguardPeer struct {
	PolicyID   string    `json:"policy_id"`
	Connection string    `json:"connection"`
	NodeID     string    `json:"node_id"`
	NodeName   string    `json:"node_name"`
	PublicKey  string    `json:"public_key"`
	AddressV4  string    `json:"address_v4,omitempty"`
	AddressV6  string    `json:"address_v6,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// ErrPoolExhausted is returned when a pool has no free address left.
var ErrPoolExhausted = errors.New("the address pool has no free address left")

// networkPoolTries bounds the search for a free address in a pool.
const networkPoolTries = 1 << 16

// nextFreeAddress returns the first address of the pool that is not
// taken. The network address, the first host (kept for the gateway)
// and the IPv4 broadcast address are never given out.
func nextFreeAddress(pool string, taken map[string]bool) (string, error) {
	_, ipnet, err := net.ParseCIDR(pool)
	if err != nil {
		return "", fmt.Errorf("invalid address pool %q", pool)
	}
	ones, bits := ipnet.Mask.Size()
	base := new(big.Int).SetBytes(ipnet.IP)
	size := new(big.Int).Lsh(big.NewInt(1), uint(bits-ones)) //nolint:gosec // bits-ones is between 0 and 128
	last := new(big.Int).Sub(size, big.NewInt(1))
	if bits == 32 {
		last.Sub(last, big.NewInt(1)) // broadcast
	}
	for i := int64(2); i < networkPoolTries+2; i++ {
		off := big.NewInt(i)
		if off.Cmp(last) > 0 {
			break
		}
		raw := new(big.Int).Add(base, off).Bytes()
		ip := make(net.IP, bits/8)
		copy(ip[len(ip)-len(raw):], raw)
		if s := ip.String(); !taken[s] {
			return s, nil
		}
	}
	return "", ErrPoolExhausted
}

func addressInPool(addr, pool string) bool {
	if addr == "" || pool == "" {
		return false
	}
	_, ipnet, err := net.ParseCIDR(pool)
	ip := net.ParseIP(addr)
	return err == nil && ip != nil && ipnet.Contains(ip)
}

func withPrefix(addr, pool string) string {
	_, ipnet, err := net.ParseCIDR(pool)
	if err != nil || addr == "" {
		return ""
	}
	ones, _ := ipnet.Mask.Size()
	return fmt.Sprintf("%s/%d", addr, ones)
}

// RegisterWireguardPeer records the public key of a node for a
// connection and reserves one address per pool for it. A node keeps its
// addresses as long as they are inside the pools.
func (r *NetworkRepository) RegisterWireguardPeer(ctx context.Context, policyID, connection, nodeID, publicKey, pool4, pool6 string) ([]string, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("wireguard peer: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// One allocation at a time per connection.
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, policyID+"|"+connection); err != nil {
		return nil, fmt.Errorf("wireguard peer: lock: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT node_id, address_v4, address_v6 FROM network_wireguard_peers
		WHERE policy_id = $1 AND connection = $2`, policyID, connection)
	if err != nil {
		return nil, fmt.Errorf("wireguard peer: list: %w", err)
	}
	taken4, taken6 := map[string]bool{}, map[string]bool{}
	var mine4, mine6 string
	for rows.Next() {
		var id, a4, a6 string
		if err = rows.Scan(&id, &a4, &a6); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("wireguard peer: scan: %w", err)
		}
		if id == nodeID {
			mine4, mine6 = a4, a6
			continue
		}
		taken4[a4], taken6[a6] = true, true
	}
	if err = rows.Close(); err != nil {
		return nil, fmt.Errorf("wireguard peer: list: %w", err)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("wireguard peer: list: %w", err)
	}
	for _, f := range []struct {
		mine  *string
		pool  string
		taken map[string]bool
	}{{&mine4, pool4, taken4}, {&mine6, pool6, taken6}} {
		switch {
		case f.pool == "":
			*f.mine = ""
		case !addressInPool(*f.mine, f.pool) || f.taken[*f.mine]:
			if *f.mine, err = nextFreeAddress(f.pool, f.taken); err != nil {
				return nil, err
			}
		}
	}
	if _, err = tx.ExecContext(ctx, `
		INSERT INTO network_wireguard_peers (policy_id, connection, node_id, public_key, address_v4, address_v6, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, now())
		ON CONFLICT (policy_id, connection, node_id) DO UPDATE SET public_key = EXCLUDED.public_key,
		  address_v4 = EXCLUDED.address_v4, address_v6 = EXCLUDED.address_v6, updated_at = now()`,
		policyID, connection, nodeID, publicKey, mine4, mine6); err != nil {
		return nil, fmt.Errorf("wireguard peer: store: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return nil, fmt.Errorf("wireguard peer: %w", err)
	}
	var out []string
	for _, a := range []string{withPrefix(mine4, pool4), withPrefix(mine6, pool6)} {
		if a != "" {
			out = append(out, a)
		}
	}
	return out, nil
}

// ListWireguardPeers returns the peers of a policy, by connection and
// node name.
func (r *NetworkRepository) ListWireguardPeers(ctx context.Context, policyID string) ([]WireguardPeer, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT p.policy_id, p.connection, p.node_id, n.name, p.public_key, p.address_v4, p.address_v6, p.updated_at
		FROM network_wireguard_peers p JOIN nodes n ON n.id = p.node_id
		WHERE p.policy_id = $1 ORDER BY p.connection, n.name`, policyID)
	if err != nil {
		return nil, fmt.Errorf("wireguard peers: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []WireguardPeer{}
	for rows.Next() {
		var p WireguardPeer
		if err := rows.Scan(&p.PolicyID, &p.Connection, &p.NodeID, &p.NodeName, &p.PublicKey, &p.AddressV4, &p.AddressV6, &p.UpdatedAt); err != nil {
			return nil, fmt.Errorf("wireguard peers: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// RecordCertificate keeps a record of a device certificate that was
// issued for a node.
func (r *NetworkRepository) RecordCertificate(ctx context.Context, nodeID, policyID, name, issuer, subject, serial string, notAfter time.Time) error {
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO network_certificates (node_id, policy_id, name, issuer, subject, serial, not_after)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`, nodeID, policyID, name, issuer, subject, serial, notAfter); err != nil {
		return fmt.Errorf("network certificate: %w", err)
	}
	return nil
}

// Rollout states.
const (
	RolloutCanary   = "canary"
	RolloutReleased = "released"
	RolloutHalted   = "halted"
)

// NetworkRollout is the staged rollout of a policy version.
type NetworkRollout struct {
	PolicyID          string     `json:"policy_id"`
	Version           int        `json:"version"`
	State             string     `json:"state"`
	CanaryPercent     int        `json:"canary_percent"`
	WaitMinutes       int        `json:"wait_minutes"`
	MaxFailurePercent int        `json:"max_failure_percent"`
	StartedAt         time.Time  `json:"started_at"`
	DecidedAt         *time.Time `json:"decided_at,omitempty"`
	Reason            string     `json:"reason,omitempty"`
	// Delivered, Confirmed and Failed count the first nodes.
	Delivered int `json:"delivered"`
	Confirmed int `json:"confirmed"`
	Failed    int `json:"failed"`
}

const rolloutColumns = `r.policy_id, r.version, r.state, r.canary_percent, r.wait_minutes, r.max_failure_percent,
	r.started_at, r.decided_at, r.reason,
	(SELECT count(*) FROM network_rollout_nodes n WHERE n.policy_id = r.policy_id AND n.version = r.version),
	(SELECT count(*) FROM network_rollout_nodes n WHERE n.policy_id = r.policy_id AND n.version = r.version AND n.confirmed_at IS NOT NULL AND NOT n.failed),
	(SELECT count(*) FROM network_rollout_nodes n WHERE n.policy_id = r.policy_id AND n.version = r.version AND n.failed)`

func scanRollout(row interface{ Scan(...any) error }) (*NetworkRollout, error) {
	var ro NetworkRollout
	var decided sql.NullTime
	if err := row.Scan(&ro.PolicyID, &ro.Version, &ro.State, &ro.CanaryPercent, &ro.WaitMinutes, &ro.MaxFailurePercent,
		&ro.StartedAt, &decided, &ro.Reason, &ro.Delivered, &ro.Confirmed, &ro.Failed); err != nil {
		return nil, err
	}
	if decided.Valid {
		ro.DecidedAt = &decided.Time
	}
	return &ro, nil
}

// GetRollout returns the rollout of a policy, nil when there is none.
func (r *NetworkRepository) GetRollout(ctx context.Context, policyID string) (*NetworkRollout, error) {
	ro, err := scanRollout(r.db.QueryRowContext(ctx, `SELECT `+rolloutColumns+` FROM network_rollouts r WHERE r.policy_id = $1`, policyID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("network rollout: %w", err)
	}
	return ro, nil
}

// ListRollouts returns the rollouts in the given state.
func (r *NetworkRepository) ListRollouts(ctx context.Context, state string) ([]*NetworkRollout, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+rolloutColumns+` FROM network_rollouts r WHERE r.state = $1`, state)
	if err != nil {
		return nil, fmt.Errorf("network rollouts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*NetworkRollout
	for rows.Next() {
		ro, err := scanRollout(rows)
		if err != nil {
			return nil, fmt.Errorf("network rollouts: %w", err)
		}
		out = append(out, ro)
	}
	return out, rows.Err()
}

// StartRollout begins the rollout of a version, replacing the rollout
// of an earlier version. It does nothing when the version is already
// being rolled out or was decided.
func (r *NetworkRepository) StartRollout(ctx context.Context, policyID string, version, canaryPercent, waitMinutes, maxFailurePercent int) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("network rollout: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `
		INSERT INTO network_rollouts (policy_id, version, state, canary_percent, wait_minutes, max_failure_percent)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (policy_id) DO UPDATE SET version = EXCLUDED.version, state = EXCLUDED.state,
		  canary_percent = EXCLUDED.canary_percent, wait_minutes = EXCLUDED.wait_minutes,
		  max_failure_percent = EXCLUDED.max_failure_percent, started_at = now(), decided_at = NULL, reason = ''
		WHERE network_rollouts.version <> EXCLUDED.version`,
		policyID, version, RolloutCanary, canaryPercent, waitMinutes, maxFailurePercent)
	if err != nil {
		return fmt.Errorf("network rollout: start: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM network_rollout_nodes WHERE policy_id = $1 AND version <> $2`, policyID, version); err != nil {
			return fmt.Errorf("network rollout: start: %w", err)
		}
	}
	return tx.Commit()
}

// DeleteRollout forgets the rollout of a policy.
func (r *NetworkRepository) DeleteRollout(ctx context.Context, policyID string) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM network_rollout_nodes WHERE policy_id = $1`, policyID); err != nil {
		return fmt.Errorf("network rollout: %w", err)
	}
	if _, err := r.db.ExecContext(ctx, `DELETE FROM network_rollouts WHERE policy_id = $1`, policyID); err != nil {
		return fmt.Errorf("network rollout: %w", err)
	}
	return nil
}

// DecideRollout moves a rollout that is still trying the first nodes
// to its final state. It reports whether it changed anything.
func (r *NetworkRepository) DecideRollout(ctx context.Context, policyID string, version int, state, reason string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE network_rollouts SET state = $3, reason = $4, decided_at = now()
		WHERE policy_id = $1 AND version = $2 AND state <> $3`, policyID, version, state, reason)
	if err != nil {
		return false, fmt.Errorf("network rollout: decide: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// MarkDelivered records that a node received the version.
func (r *NetworkRepository) MarkDelivered(ctx context.Context, policyID, nodeID string, version int) error {
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO network_rollout_nodes (policy_id, node_id, version) VALUES ($1, $2, $3)
		ON CONFLICT (policy_id, node_id) DO UPDATE SET version = EXCLUDED.version, delivered_at = now(),
		  confirmed_at = NULL, failed = false
		WHERE network_rollout_nodes.version <> EXCLUDED.version`, policyID, nodeID, version); err != nil {
		return fmt.Errorf("network rollout: delivered: %w", err)
	}
	return nil
}

// MarkReported records the result a node reported for the version it
// received; a result about another version is ignored. An agent that
// does not state the version (version 0) is believed unless its report
// arrives within a few seconds of the delivery, when it is most likely
// about the version before.
func (r *NetworkRepository) MarkReported(ctx context.Context, policyID, nodeID string, version int, failed bool) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE network_rollout_nodes SET confirmed_at = now(), failed = $4
		WHERE policy_id = $1 AND node_id = $2
		  AND (($3 > 0 AND version = $3) OR ($3 = 0 AND delivered_at < now() - interval '2 seconds'))`, policyID, nodeID, version, failed); err != nil {
		return fmt.Errorf("network rollout: report: %w", err)
	}
	return nil
}

// BoundNodes returns the nodes a policy reaches through its enabled
// bindings, and the groups of those bindings.
func (r *NetworkRepository) BoundNodes(ctx context.Context, policyID string) (nodeIDs, groupIDs []string, err error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT m.node_id, b.group_id FROM policy_bindings b
		JOIN node_group_members m ON m.node_group_id = b.group_id
		WHERE b.policy_id = $1 AND b.state = 'enabled'`, policyID)
	if err != nil {
		return nil, nil, fmt.Errorf("network rollout: bound nodes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	seenN, seenG := map[string]bool{}, map[string]bool{}
	for rows.Next() {
		var n, g string
		if err := rows.Scan(&n, &g); err != nil {
			return nil, nil, fmt.Errorf("network rollout: bound nodes: %w", err)
		}
		if !seenN[n] {
			seenN[n] = true
			nodeIDs = append(nodeIDs, n)
		}
		if !seenG[g] {
			seenG[g] = true
			groupIDs = append(groupIDs, g)
		}
	}
	return nodeIDs, groupIDs, rows.Err()
}
