CREATE TABLE candidate_seals (
    run_id TEXT PRIMARY KEY NOT NULL REFERENCES evolution_runs (id),
    candidate_digest TEXT NOT NULL CHECK (length(candidate_digest) = 64),
    proposal_digest TEXT NOT NULL CHECK (length(proposal_digest) = 64),
    baseline TEXT NOT NULL,
    model_ref TEXT NOT NULL,
    image_digest TEXT NOT NULL CHECK (length(image_digest) = 64),
    protocol_digest TEXT NOT NULL CHECK (length(protocol_digest) = 64),
    permission_digest TEXT NOT NULL CHECK (length(permission_digest) = 64),
    attempt_count INTEGER NOT NULL CHECK (attempt_count BETWEEN 1 AND 3),
    risk TEXT NOT NULL,
    sealed_at TEXT NOT NULL
);
