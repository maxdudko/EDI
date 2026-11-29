CREATE TABLE evolution_attempts_next (
    id TEXT PRIMARY KEY NOT NULL,
    run_id TEXT NOT NULL REFERENCES evolution_runs (id),
    attempt INTEGER NOT NULL CHECK (attempt BETWEEN 1 AND 3),
    reason TEXT NOT NULL CHECK (
        reason IN (
            'package_valid',
            'package_rejected',
            'model_output_invalid',
            'development_failed'
        )
    ),
    UNIQUE (run_id, attempt)
);

INSERT INTO evolution_attempts_next (id, run_id, attempt, reason)
SELECT id, run_id, attempt, reason FROM evolution_attempts;

DROP TABLE evolution_attempts;

ALTER TABLE evolution_attempts_next RENAME TO evolution_attempts;
