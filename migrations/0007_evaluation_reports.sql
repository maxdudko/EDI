CREATE TABLE evaluation_reports (
    id TEXT PRIMARY KEY NOT NULL,
    edi_instance_id TEXT NOT NULL REFERENCES edi_instances (id),
    skill_id TEXT NOT NULL REFERENCES skills (id),
    version_id TEXT NOT NULL REFERENCES skill_versions (id),
    run_id TEXT NOT NULL,
    task_id TEXT REFERENCES tasks (id),
    candidate_digest TEXT NOT NULL CHECK (length(candidate_digest) = 64),
    report_digest TEXT NOT NULL UNIQUE CHECK (length(report_digest) = 64),
    protocol_digest TEXT NOT NULL CHECK (length(protocol_digest) = 64),
    verdict TEXT NOT NULL CHECK (verdict IN ('PASS', 'FAIL', 'INCONCLUSIVE')),
    official INTEGER NOT NULL CHECK (official IN (0, 1)),
    envelope_digest TEXT NOT NULL CHECK (length(envelope_digest) = 64),
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_evaluation_reports_version ON evaluation_reports (version_id);
