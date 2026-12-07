-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 Vute Tech LTD

-- What each node reported last, one row per kind of data (system,
-- hardware, mac, updates, disk_encryption, crypto). sha256 identifies the
-- body the agent sent, so an unchanged report needs no body. data holds
-- the body as JSON for kinds that have no table of their own; the others
-- (mac, updates, disk_encryption) keep their rows in their own tables and
-- leave data NULL.
CREATE TABLE node_facts (
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    sha256 TEXT NOT NULL DEFAULT '',
    data JSONB,
    reported_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (node_id, kind)
);
