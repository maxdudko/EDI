ALTER TABLE skills ADD COLUMN purpose TEXT NOT NULL DEFAULT '';

ALTER TABLE skills ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0 CHECK (
    disabled IN (0, 1)
);

ALTER TABLE skill_versions ADD COLUMN input_schema_digest TEXT;

ALTER TABLE skill_versions ADD COLUMN output_schema_digest TEXT;

ALTER TABLE skill_versions ADD COLUMN created_at TEXT;

CREATE UNIQUE INDEX idx_skill_versions_skill_digest ON skill_versions (
    skill_id,
    digest
);
