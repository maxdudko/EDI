# P1 live task run

**Date:** 2026-11-25
**Status:** One redacted `edi task run` against the pinned provider. This is Phase 1 runtime evidence. It is not sandbox qualification and not an evaluation PASS.

Traces: [traces/task-run.txt](traces/task-run.txt) and [traces/task-show.json](traces/task-show.json).

## Setup

A disposable state and config directory under `/tmp` and a workspace holding a copy of [tests/fixtures/agent/records.jsonl](../../tests/fixtures/agent/records.jsonl). The key was copied once from a gitignored `.env` into `provider.secret` by `edi task run`. The temporary directory, including `provider.secret`, was deleted after the traces were copied. The instance id is masked in the transcript.

Command sequence, as in [README.md](../../README.md): `edi init`, `edi workspace grant workspace/logs --read --stage-input --commit-output`, `edi task run "Summarize the records" --grant GRANT_ID --file records.jsonl --output summary.json`, `edi task show`, `edi audit --json`, `edi identity`.

## Result

| Item | Observed |
|---|---|
| Provider and model | `openai/gpt-5.6-luna` (`edi identity`). A returned model id different from the pin fails the call as `model_mismatch`; this call succeeded. |
| Model sends | One `model.call` audit row, usage `measured` |
| Estimated spend | `0.0000914` USD for the task, under the $1 ordinary-task cap |
| Tool step | One `structured.summarize` step, decision `ok` |
| Output | `summary.json` = `{"records":2,"schema_version":1}`, committed through the grant with digest `437d4dab…40bf` |
| Verified output | The count is the host count of JSON objects in the staged file, not model text. The fixture has 2 objects. |
| Status | `succeeded`, exit 0, classification `none` |

The audit order is `task.created`, `task.status running`, `model.call`, `task.step`, `workspace.commit`, `task.status succeeded`, `task.outcome`.

## Checks

`detect-secrets scan spikes/p1-live` returned `"results": {}`. The provider payload contains the redacted request and the two tool names, not file bytes (see the README agent runtime section).
