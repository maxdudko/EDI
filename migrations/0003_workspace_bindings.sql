CREATE TABLE workspace_bindings (
    grant_id TEXT PRIMARY KEY NOT NULL REFERENCES permission_grants (id),
    actor TEXT NOT NULL CHECK (actor = 'operator'),
    root_dev INTEGER NOT NULL,
    root_ino INTEGER NOT NULL,
    root_hint TEXT NOT NULL,
    created_at TEXT NOT NULL
);
