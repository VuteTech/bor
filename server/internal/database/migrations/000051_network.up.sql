-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 Vute Tech LTD

-- The WireGuard public key each node made for a connection of a Network
-- policy, and the addresses the server reserved for the node out of the
-- pools of that connection.
CREATE TABLE network_wireguard_peers (
    policy_id UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    connection TEXT NOT NULL,
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    public_key TEXT NOT NULL,
    address_v4 TEXT NOT NULL DEFAULT '',
    address_v6 TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (policy_id, connection, node_id)
);

-- Device certificates issued for Network policies, by the server's own
-- CA or passed on from the organisation's CA.
CREATE TABLE network_certificates (
    id BIGSERIAL PRIMARY KEY,
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    policy_id UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    serial TEXT NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_network_certificates_node ON network_certificates(node_id);

-- The staged rollout of the current version of a Network policy:
-- 'canary' while the first nodes try it, then 'released' or 'halted'.
CREATE TABLE network_rollouts (
    policy_id UUID PRIMARY KEY REFERENCES policies(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    state TEXT NOT NULL,
    canary_percent INTEGER NOT NULL,
    wait_minutes INTEGER NOT NULL,
    max_failure_percent INTEGER NOT NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at TIMESTAMPTZ,
    reason TEXT NOT NULL DEFAULT ''
);

-- The nodes that received the version being rolled out, and whether
-- they confirmed it.
CREATE TABLE network_rollout_nodes (
    policy_id UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    delivered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    confirmed_at TIMESTAMPTZ,
    failed BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (policy_id, node_id)
);
