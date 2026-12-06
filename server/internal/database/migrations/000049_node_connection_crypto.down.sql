-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 Vute Tech LTD

ALTER TABLE nodes
    DROP COLUMN IF EXISTS tls_version,
    DROP COLUMN IF EXISTS tls_group,
    DROP COLUMN IF EXISTS cert_key_algorithm;
