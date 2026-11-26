CREATE TABLE evolution_runs (
    id TEXT PRIMARY KEY NOT NULL,
    edi_instance_id TEXT NOT NULL REFERENCES edi_instances (id),
    task_id TEXT NOT NULL REFERENCES tasks (id),
    classification TEXT NOT NULL CHECK (
        classification IN (
            'capability_gap',
            'skill_defect',
            'planning_failure',
            'environment_failure',
            'permission_denied',
            'unknown'
        )
    ),
    baseline TEXT NOT NULL,
    proposal_digest TEXT NOT NULL CHECK (length(proposal_digest) = 64),
    evidence_digest TEXT NOT NULL CHECK (length(evidence_digest) = 64),
    protocol_digest TEXT NOT NULL CHECK (length(protocol_digest) = 64),
    model_ref TEXT NOT NULL,
    workspace_grant_id TEXT NOT NULL REFERENCES permission_grants (id),
    permission_digest TEXT NOT NULL CHECK (length(permission_digest) = 64),
    proposal TEXT NOT NULL,
    budget TEXT NOT NULL,
    deadline TEXT NOT NULL,
    state TEXT NOT NULL CHECK (
        state IN (
            'proposed',
            'awaiting_experiment_approval',
            'generating',
            'candidate_ready',
            'evaluating',
            'failed',
            'inconclusive',
            'awaiting_promotion_approval',
            'promoted',
            'rejected',
            'expired',
            'cancelled'
        )
    ),
    created_at TEXT NOT NULL
);

CREATE TABLE experiment_approvals (
    id TEXT PRIMARY KEY NOT NULL,
    run_id TEXT NOT NULL UNIQUE REFERENCES evolution_runs (id),
    proposal_digest TEXT NOT NULL CHECK (length(proposal_digest) = 64),
    protocol_digest TEXT NOT NULL CHECK (length(protocol_digest) = 64),
    permission_digest TEXT NOT NULL CHECK (length(permission_digest) = 64),
    actor TEXT NOT NULL CHECK (actor = 'operator'),
    decision TEXT NOT NULL CHECK (decision IN ('APPROVED', 'REJECTED', 'EXPIRED')),
    expires_at TEXT NOT NULL,
    consumed_at TEXT
);
