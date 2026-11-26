CREATE TABLE official_submissions (
    id TEXT PRIMARY KEY NOT NULL,
    run_id TEXT NOT NULL REFERENCES evolution_runs (id),
    protocol_digest TEXT NOT NULL CHECK (length(protocol_digest) = 64),
    candidate_digest TEXT NOT NULL CHECK (length(candidate_digest) = 64),
    report_digest TEXT NOT NULL CHECK (length(report_digest) = 64),
    UNIQUE (run_id, protocol_digest)
);

CREATE TABLE protocol_quarantine (
    protocol_digest TEXT PRIMARY KEY NOT NULL CHECK (length(protocol_digest) = 64),
    recorded_at TEXT NOT NULL
);
