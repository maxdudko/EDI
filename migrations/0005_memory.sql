CREATE TABLE memory_items (
    id TEXT PRIMARY KEY NOT NULL,
    edi_instance_id TEXT NOT NULL REFERENCES edi_instances (id),
    kind TEXT NOT NULL CHECK (kind IN ('fact', 'lesson', 'preference')),
    content TEXT NOT NULL CHECK (length(content) > 0),
    source TEXT NOT NULL CHECK (length(source) > 0),
    scope TEXT NOT NULL CHECK (length(scope) > 0),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT,
    deleted_at TEXT,
    supersedes_id TEXT REFERENCES memory_items (id)
);

CREATE INDEX idx_memory_scope ON memory_items (edi_instance_id, scope);
