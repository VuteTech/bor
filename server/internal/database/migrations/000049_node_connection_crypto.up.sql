-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 Vute Tech LTD

-- The cryptography of a node's latest policy port connection, recorded at
-- each heartbeat: TLS version, key exchange group and the key algorithm of
-- the node's client certificate. Empty until the node next sends a
-- heartbeat.
ALTER TABLE nodes
    ADD COLUMN tls_version TEXT NOT NULL DEFAULT '',
    ADD COLUMN tls_group TEXT NOT NULL DEFAULT '',
    ADD COLUMN cert_key_algorithm TEXT NOT NULL DEFAULT '';
