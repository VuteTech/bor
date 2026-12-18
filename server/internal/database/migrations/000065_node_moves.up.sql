-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 Vute Tech LTD

-- Nodes that move between this server and another one. A server extension
-- starts and ends moves; the server delivers the order to the agent and
-- takes the node in.
CREATE TABLE node_moves (
    id TEXT PRIMARY KEY,
    -- 'out': a node of this server goes to another one.
    -- 'in': a node of another server comes here.
    direction TEXT NOT NULL CHECK (direction IN ('out', 'in')),
    node_name TEXT NOT NULL,
    -- For 'in', set once the node enrolled.
    node_id UUID REFERENCES nodes(id) ON DELETE CASCADE,
    -- 'out': pending, delivered, left, failed, done.
    -- 'in': expected, enrolled, arrived.
    state TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    -- The enrollment token: its SHA-256 until it is used ('in'), and the
    -- token itself, encrypted.
    token_hash CHAR(64),
    token_sealed TEXT NOT NULL DEFAULT '',
    -- 'out': where the node goes.
    address TEXT NOT NULL DEFAULT '',
    enrollment_port INTEGER NOT NULL DEFAULT 0,
    policy_port INTEGER NOT NULL DEFAULT 0,
    ca_bundle BYTEA,
    -- The name of the other server, for people.
    other_server TEXT NOT NULL DEFAULT '',
    -- 'in': the node groups the node joins.
    group_ids UUID[] NOT NULL DEFAULT '{}',
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX idx_node_moves_token ON node_moves(token_hash);
CREATE INDEX idx_node_moves_node ON node_moves(node_id);
