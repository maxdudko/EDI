CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE skills (
    id TEXT PRIMARY KEY NOT NULL,
    active_version_id TEXT REFERENCES skill_versions (id)
);

CREATE TABLE skill_versions (
    id TEXT PRIMARY KEY NOT NULL,
    skill_id TEXT NOT NULL REFERENCES skills (id),
    digest TEXT NOT NULL,
    status TEXT NOT NULL
);
