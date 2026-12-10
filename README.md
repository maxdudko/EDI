# EDI v0.1

EDI v0.1 is a local research prototype of verified reusable Python skills for one structured-data family. It is not an AI OS and not a model-weight result. A host official PASS was not measured. The v0.1 tag was not created.

Gate 0 is confirmed in [`docs/gate-0.md`](docs/gate-0.md). ADR-0001…0008 accept that intent; their implementation profiles stay proposed. `edi doctor` prints `sandbox: unverified` unless `--qualification` names a report that the release gate accepts. It does not read the evaluator vault. The pinned provider is `gpt-5.6-luna` ([spikes/p0-07/REPORT.md](spikes/p0-07/REPORT.md)). Operator limits are in [`docs/threat-model.md`](docs/threat-model.md). Receipts are indexed in [`docs/evidence-index.md`](docs/evidence-index.md).

## Prerequisites

A Linux checkout with [uv](https://docs.astral.sh/uv/) and Python 3.12 or newer can run the offline checks in [`CONTRIBUTING.md`](CONTRIBUTING.md). Those checks do not need an API key. A live `edi task run` needs a local `provider.secret` after `edi init`. EDI has no persistent daemon.

## Data exposure

The request text and the tool names can be sent to the pinned BYOK provider. Staged file bytes are not sent. `provider.secret` stays on the machine and is omitted from `edi backup`. Details are in [`docs/threat-model.md`](docs/threat-model.md).

## Quickstart

```bash
uv sync
export EDI_STATE_DIR=/tmp/edi-state
export EDI_CONFIG_DIR=/tmp/edi-config
mkdir -p workspace/logs
cp tests/fixtures/agent/records.jsonl workspace/logs/records.jsonl

uv run edi init
uv run edi doctor
uv run edi workspace grant workspace/logs --read --stage-input
install -m 600 "$KEY_FILE" "$EDI_STATE_DIR/provider.secret"
uv run edi task run "Summarize the records" --grant GRANT_ID --file records.jsonl
uv run edi task show TASK_ID
uv run edi audit TASK_ID
uv run edi backup /tmp/edi-backup
uv run edi uninstall --delete-data
```

`uv sync`, `edi init`, `edi doctor`, and `edi workspace grant` do not need a provider key. `edi doctor` prints `sandbox: unverified` and `container_security: not assumed`. Copy a key into `provider.secret` only when you intend to call the provider. Replace `GRANT_ID` and `TASK_ID` with the ids the previous commands print. `edi backup` writes a directory that does not yet exist. `edi uninstall` deletes the state and config directories only when `--delete-data` is present.

## Skill lifecycle

- Experiment approval allows generation and does not install a skill.
- Promotion approval installs only the named digest.
- Reuse is a later distinct task. A score is not approval, and approval is not reuse.
- Rollback changes the skill pointer and does not restore user files.

## Operational limits

- EDI has no persistent daemon.
- The skill runner is Firecracker. The sandbox stays unverified until a host qualification report allows release. A missing `/dev/kvm`, an unpinned binary, or a digest mismatch refuses the job.
- W1 is the only official-evolution code path. W2 and W3 are manual oracles.
- A host W1 official PASS was not measured. This is not a model-weight improvement. The tag was not created.

## Read order

1. [`docs/gate-0.md`](docs/gate-0.md) — accepted G0-01…G0-08 record, narrowings, and what confirmation does not close.
2. [`docs/architecture.md`](docs/architecture.md) — proposed v0.1 design, flows, trust model, persistence, execution and evaluation.
3. [`docs/eval-plan.md`](docs/eval-plan.md) — frozen `edi-skill-eval/v1` protocol, fixtures, numerical gates, budget caps, VRCG evidence, and readiness requirements.
4. [`docs/plan.md`](docs/plan.md) — Plan Phase 0…4 implementation roadmap, work packages, dependencies, milestones and release gates.
5. [`docs/adr`](docs/adr/) — eight decisions with context, options, rationale, consequences, and tests.
6. [`docs/spec.md`](docs/spec.md) and [`docs/vision.md`](docs/vision.md) — normative MVP scope and long-term direction. Vision remains a draft and does not override the MVP contract.

## CLI

`edi` is the local command in [`src/edi/cli/main.py`](src/edi/cli/main.py). Handlers call application services. They do not choose a task transition, a grant, or a tool, and they do not call a provider. The command sequence is in Quickstart. Setup and the engineering checks are in [`CONTRIBUTING.md`](CONTRIBUTING.md).

`EDI_STATE_DIR` and `EDI_CONFIG_DIR` select the instance directories. The defaults are `$XDG_DATA_HOME/edi` (or `~/.local/share/edi`) and `$XDG_CONFIG_HOME/edi` (or `~/.config/edi`). Every command also accepts `--state-dir` and `--config-dir`. `--json` prints canonical JSON of the public view. Text is the default. Errors go to stderr and exit 1. A secret stored in `provider.secret` is masked in that output and is never accepted as an argument.

| Command | What it does |
|---|---|
| `edi init` | Create the local instance and print `edi_instance_id`. |
| `edi config` | Print the instance id, provider, model id, and permission refs. Missing files print `missing configuration: run edi init` and create nothing. |
| `edi doctor [--qualification FILE]` | Report Python, SQLite, provider, model, secret status, the grant count, `sandbox: unverified`, and `container_security: not assumed`. `--qualification` recomputes the release gate for that file. A stored true flag does not override a failed confinement control. Without the file, doctor does not read the evaluator vault. A missing instance exits 0 and names `edi init`. |
| `edi backup DEST` | Copy SQLite, config, and artifacts into a new directory. `provider.secret` is omitted. |
| `edi restore BACKUP` | Restore that backup into empty state and config directories. |
| `edi uninstall --delete-data` | Delete the state and config directories. Without the flag, nothing is deleted. |
| `edi identity` | Print the instance id and whether `provider.secret` is present, absent, or unreadable. |
| `edi workspace grant PATH --read [--stage-input] [--commit-output] [--disclose] [--expires-at TIMESTAMP]` | Grant the typed relative directory. The scope is that path. `TIMESTAMP` is timezone-aware. An expiry at or before the command is refused and no grant row is written. |
| `edi workspace list` | Print each grant id, scope, actions, and `active`, `revoked`, or `expired`. A grant with an expiry also prints `expires_at`. |
| `edi workspace revoke GRANT_ID` | Revoke one grant. Grant and revoke each append an operator audit event. |
| `edi task run REQUEST --grant GRANT_ID --file RELATIVE [--output RELATIVE]` | List the grant, then summarize that relative file. `--output` commits a host-written JSON count through the output protocol and requires `commit-output`. |
| `edi task run … --cancel` | Stop before any tool runs. Status is `cancelled` and `records` is `none`. |
| `edi task show TASK_ID` | Print status, classification, denial, usage, and the redacted request. `denial` names a workspace refusal or, failing that, the reason a send was refused (`over_cap`, `missing_transport`, `unknown_price`, `unknown_usage`). |
| `edi task list` | Print task history. |
| `edi task cancel TASK_ID` | Cancel a task that is `created` or `running`. A running task stops at its next host check. An interrupted or finished task keeps its status. |
| `edi audit TASK_ID` | Print redacted audit decisions. `--json` emits `action` and `decision` for each event. |
| `edi memory create --kind KIND --content TEXT --source SOURCE --scope PATH` | Store one explicit fact, lesson, or preference. The content stays out of the audit. |
| `edi memory list --scope PATH` | List live rows for that scope. Content stays on `edi memory show`. |
| `edi memory show MEMORY_ID` | Inspect one row, including a deleted row. |
| `edi memory delete MEMORY_ID` | Mark one row deleted. A later list omits it. |

A grant path is relative to the working directory. An absolute path, a `..` path, or a symlink directory is refused and no grant row is written. There is no shell grant. `task run` needs a grant that includes `read` and `stage-input` when the file must be staged. On success the text includes `status: succeeded` and `records:` set to the number of JSON objects in the file. With `--output`, that text also includes the relative path and the digest of the committed file, whose body is the host count and `schema_version` 1. `succeeded` and `cancelled` exit 0. `failed` and `budget_exceeded` exit 1. With no model receipt the usage line is `usage: none`. Otherwise it totals every send, retries included, and reports `unknown` if any send had unknown usage. `workspace`, `task`, `audit`, and `memory` before `edi init` print `missing instance: run edi init` and do not create state. `edi doctor` reports the missing setup and exits 0. `edi identity` creates the instance.

## Agent runtime

The bounded loop is [`src/edi/agent/loop.py`](src/edi/agent/loop.py). Tool dispatch is [`src/edi/agent/tools.py`](src/edi/agent/tools.py). Failure classes are [`src/edi/agent/classify.py`](src/edi/agent/classify.py). [`src/edi/application/runtime.py`](src/edi/application/runtime.py) stores the task, each step, and the outcome.

A proposal is JSON naming a tool and its arguments. The host decides whether to run it. `edi task run` asks the injected gateway for each proposal. The request text is redacted and sent with the two tool names and the `--file` path. File bytes are not. The proposal schema allows only `workspace.list` and `structured.summarize`. A present `provider.secret` sends to the pinned `gpt-5.6-luna` model. The key is copied once from the environment or `.env` into that file. `structured.summarize` stages only the `--file` path.

Before each proposal, and again after the proposal returns, the host checks the operator cancel flag, the task row, the step ceiling, and the wall-clock ceiling in [`src/edi/model_gateway/budget.py`](src/edi/model_gateway/budget.py). A stop after the proposal returns does not run the tool. Each gateway retry reads the clock again before it sends. List and stage read that clock at the moment of I/O. Cancel ends as `cancelled`. Either ceiling ends as `budget_exceeded`. A task row that is already `cancelled` stays `cancelled`. Those stops are recorded with `authorizes_skill` false.

The registered tools are `workspace.list` and `structured.summarize`. A successful list keeps the task running. A successful summary reports the count of JSON objects in the staged file. With `--output`, the host commits that count through the workspace output protocol before the task can become `succeeded`. A missing `commit-output` action fails before a provider send. Without `--output`, the summary ends the task as `succeeded`. `shell`, `bash`, `sh`, `subprocess`, and the argument names `command`, `shell`, and `argv` are refused before a process starts. Any other unregistered name is refused the same way. `structured.convert` is recorded as a capability gap and is not executed.

The observation code selects the failure class. A denial is `permission_denied` and does not authorize a skill. Bad arguments are `planning_failure`. A missing or unreadable file is `environment_failure`. A gap is `capability_gap` and a staged defect observation is `skill_defect`; those two set `authorizes_skill`. This runtime does not create a skill or an evolution row. Model prose that only names a class is `unknown` and does not authorize a skill.

A run holds an exclusive lease file under `leases/` in the state directory from insert to outcome. Opening state, for example with `edi task show` during a run, leaves a leased task alone. A task left `running` or `created` without a live lease, such as after the process was killed, becomes `interrupted` the next time state is opened. The task id, grant, execution row, and audit rows remain. `edi task show` then prints `interrupted`. If the row stops being `running` during a run, the loop stops at its next host check and does not commit output.

Every provider send is a `model.call` audit row, including retried 429s and timeouts and a transport exception (`transport_error`, usage `unknown`). A refused send is a `model.stopped` row with its reason. An exception that escapes the loop still records `failed` with `environment_failure`.

[`record_model_step`](src/edi/application/model_gateway.py) records one injected model call on a running task. The task path uses the same gateway. A budget stop becomes `budget_exceeded`. A disclosure denial becomes `failed` with `permission_denied`. A schema, partial, malformed, empty, or model-mismatch result becomes `failed` with `environment_failure`. An ok result, including unknown token usage, leaves the task `running` until the host stops. A missing price or the refusing transport stops before a send. Unknown usage stays `unknown` and blocks the next call.

## ADR index

| ADR | Subject |
|---|---|
| [0001](docs/adr/0001-architecture-and-orchestration.md) | Python modular monolith, CLI, bounded agent loop |
| [0002](docs/adr/0002-local-persistence.md) | SQLite and immutable artifact storage |
| [0003](docs/adr/0003-sandbox-and-network-isolation.md) | Restricted sandbox and offline skills |
| [0004](docs/adr/0004-skills-and-artifact-lifecycle.md) | Typed skill packages, digests, activation and rollback |
| [0005](docs/adr/0005-independent-evaluation-and-promotion.md) | Protected holdout, frozen gates, explicit approval |
| [0006](docs/adr/0006-model-gateway-and-budgets.md) | Single BYOK adapter, quotas, cost provenance |
| [0007](docs/adr/0007-identity-and-environment-boundaries.md) | Stable instance ID and narrow Linux adapter |
| [0008](docs/adr/0008-research-first-workflow-and-release-sequencing.md) | v0.1 research and v0.2 OS-agent boundary |

## Still open after Gate 0

- Sandbox engine qualification on the real Linux host (`QUALIFIED` from [spikes/p0-qualification/run-qualify.sh](spikes/p0-qualification/run-qualify.sh)); ADR-0003 stays proposed until then.
- Evaluation Readiness vault assembly after that report ([spikes/p0-qualification/finalize_vault.py](spikes/p0-qualification/finalize_vault.py)); the private W1 v2 corpus is at `~/.local/share/edi-evaluator/corpus`.
- The in-repository fixture inventory stays disclosed. Official W1 material stays in the evaluator vault.

Numerical promotion thresholds, benchmark composition, the multiple-run policy, and VRCG accounting are baselined in `docs/eval-plan.md`. They are not open product decisions. A material change requires a new protocol version. Eval-plan §12.2 (`v2` inventory revision for the first official W1 contract) is the recorded path for the disclosed in-repo fixtures.
