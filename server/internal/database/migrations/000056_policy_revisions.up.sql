-- A released policy can carry one pending revision: an edited copy of its
-- description and content that nodes do not get until it is published.
-- Publishing replaces the released content in one step, so the policy never
-- leaves the nodes while it is being changed.
CREATE TABLE policy_revisions (
    policy_id    UUID PRIMARY KEY REFERENCES policies(id) ON DELETE CASCADE,
    description  TEXT NOT NULL DEFAULT '',
    content      TEXT NOT NULL DEFAULT '',
    base_version INTEGER NOT NULL,
    created_by   TEXT NOT NULL DEFAULT '',
    updated_by   TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
