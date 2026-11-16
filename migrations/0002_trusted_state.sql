CREATE TABLE edi_instances (
    id TEXT PRIMARY KEY NOT NULL,
    created_at TEXT NOT NULL,
    schema_version INTEGER NOT NULL CHECK (schema_version = 1),
    model_ref TEXT NOT NULL,
    lineage TEXT NOT NULL
);

CREATE TABLE permission_grants (
    id TEXT PRIMARY KEY NOT NULL,
    edi_instance_id TEXT NOT NULL REFERENCES edi_instances (id),
    subject TEXT NOT NULL,
    resource_scope TEXT NOT NULL,
    actions TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT
);

CREATE TABLE tasks (
    id TEXT PRIMARY KEY NOT NULL,
    edi_instance_id TEXT NOT NULL REFERENCES edi_instances (id),
    request TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN (
            'created',
            'running',
            'succeeded',
            'failed',
            'cancelled',
            'budget_exceeded',
            'interrupted'
        )
    ),
    workspace_grant_id TEXT NOT NULL REFERENCES permission_grants (id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE executions (
    id TEXT PRIMARY KEY NOT NULL,
    task_id TEXT NOT NULL REFERENCES tasks (id),
    step INTEGER NOT NULL CHECK (step >= 0),
    tool_digest TEXT CHECK (tool_digest IS NULL OR length(tool_digest) = 64),
    outcome TEXT NOT NULL,
    duration_ms INTEGER CHECK (duration_ms IS NULL OR duration_ms >= 0),
    cost_usd TEXT,
    UNIQUE (task_id, step)
);

CREATE TABLE audit_events (
    id TEXT PRIMARY KEY NOT NULL,
    edi_instance_id TEXT NOT NULL REFERENCES edi_instances (id),
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    event_time TEXT NOT NULL,
    task_id TEXT REFERENCES tasks (id),
    evidence TEXT NOT NULL
);

CREATE INDEX idx_tasks_instance ON tasks (edi_instance_id);
CREATE INDEX idx_executions_task ON executions (task_id);
CREATE INDEX idx_audit_instance ON audit_events (edi_instance_id);
CREATE INDEX idx_audit_task ON audit_events (task_id);
