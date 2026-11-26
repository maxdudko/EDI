# Migrations

`0001_activation.sql` is the P0-06 spike schema: migration tracking, skills, and skill versions. `0002_trusted_state.sql` adds instances, grants, tasks, executions, and audit. The instance row records the id from `identity.json`. `0003_workspace_bindings.sql` binds an operator grant to a directory inode. The path hint is not authority. `0004_skill_registry.sql` adds purpose, the disabled flag, and version contract digests. Empty purpose stays undiscoverable. `0005_memory.sql` adds explicit scoped memory. `0006_approvals.sql` stores experiment and promotion consent separately. `0007_evaluation_reports.sql` stores evaluator report envelopes (eval-plan 8.1). The body carries the sealed verdict report and no approval. `0008_evolution_runs.sql` stores a pinned evolution run and a separate experiment approval. The approval cannot move the active pointer.

The runner opens a disposable database, enables foreign keys and a busy timeout, and applies each SQL file once.
