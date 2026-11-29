CREATE TABLE reuse_evidence (
    id TEXT PRIMARY KEY NOT NULL,
    edi_instance_id TEXT NOT NULL REFERENCES edi_instances (id),
    skill_digest TEXT NOT NULL CHECK (length(skill_digest) = 64),
    report_id TEXT NOT NULL REFERENCES evaluation_reports (id),
    approval_id TEXT NOT NULL REFERENCES approvals (id),
    source_task_id TEXT NOT NULL REFERENCES tasks (id),
    reuse_task_id TEXT NOT NULL REFERENCES tasks (id),
    input_digest TEXT NOT NULL CHECK (length(input_digest) = 64),
    source_ref TEXT NOT NULL CHECK (length(source_ref) > 0),
    oracle_digest TEXT NOT NULL CHECK (length(oracle_digest) = 64),
    outcome TEXT NOT NULL CHECK (outcome IN ('verified', 'incorrect')),
    created_at TEXT NOT NULL,
    UNIQUE (reuse_task_id)
);

CREATE TABLE capability_gains (
    id TEXT PRIMARY KEY NOT NULL,
    edi_instance_id TEXT NOT NULL REFERENCES edi_instances (id),
    capability_class TEXT NOT NULL CHECK (length(capability_class) > 0),
    skill_digest TEXT NOT NULL CHECK (length(skill_digest) = 64),
    protocol_digest TEXT NOT NULL CHECK (length(protocol_digest) = 64),
    kind TEXT NOT NULL CHECK (kind IN ('new_capability', 'verified_improvement')),
    evidence_id TEXT NOT NULL REFERENCES reuse_evidence (id),
    UNIQUE (capability_class, skill_digest, protocol_digest)
);
