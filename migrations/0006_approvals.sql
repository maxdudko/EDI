CREATE TABLE approvals (
    id TEXT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('experiment', 'promotion')),
    run_id TEXT NOT NULL,
    candidate_digest TEXT NOT NULL CHECK (length(candidate_digest) = 64),
    report_digest TEXT NOT NULL CHECK (length(report_digest) = 64),
    protocol_digest TEXT NOT NULL CHECK (length(protocol_digest) = 64),
    permission_digest TEXT NOT NULL CHECK (length(permission_digest) = 64),
    actor TEXT NOT NULL CHECK (actor = 'operator'),
    expires_at TEXT NOT NULL,
    consumed_at TEXT
);

CREATE TABLE promotion_attempts (
    id TEXT PRIMARY KEY NOT NULL,
    skill_id TEXT NOT NULL REFERENCES skills (id),
    version_id TEXT NOT NULL REFERENCES skill_versions (id),
    digest TEXT NOT NULL CHECK (length(digest) = 64),
    approval_id TEXT NOT NULL REFERENCES approvals (id),
    state TEXT NOT NULL CHECK (state IN ('staged', 'committed', 'failed'))
);
