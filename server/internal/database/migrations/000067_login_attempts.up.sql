-- SPDX-License-Identifier: AGPL-3.0-only
-- Wrong passwords and codes per account name, so an account can be closed
-- for a while after too many of them. One table for every server, because
-- the limit per client address does not stop guesses from many addresses.
-- The name is the one that was typed (lower case): an account that does not
-- exist is counted the same way, so the answer does not tell them apart.
CREATE TABLE login_attempts (
    account          TEXT PRIMARY KEY,
    failures         INTEGER NOT NULL DEFAULT 0,
    first_failure_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_until     TIMESTAMPTZ
);
