CREATE TABLE evolution_attempts (
    id TEXT PRIMARY KEY NOT NULL,
    run_id TEXT NOT NULL REFERENCES evolution_runs (id),
    attempt INTEGER NOT NULL CHECK (attempt BETWEEN 1 AND 3),
    reason TEXT NOT NULL CHECK (
        reason IN ('package_valid', 'package_rejected', 'model_output_invalid')
    ),
    UNIQUE (run_id, attempt)
);
