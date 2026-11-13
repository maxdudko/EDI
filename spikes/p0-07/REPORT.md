# P0-07 Select and qualify one BYOK model

**Date:** 2026-11-13
**Status:** `gpt-5.6-luna` is pinned for strict JSON schema. This is not sandbox qualification and not an evaluation PASS.
**ADR:** [ADR-0006](../../docs/adr/0006-model-gateway-and-budgets.md) stays proposed. This note does not change its status and does not propose a protocol change.

Code: [src/edi/model_gateway/smoke.py](../../src/edi/model_gateway/smoke.py), [src/edi/model_gateway/budget.py](../../src/edi/model_gateway/budget.py), [spikes/p0-07/probe.py](probe.py). Prompts: [spikes/p0-07/prompts/](prompts/). Trace: [spikes/p0-07/traces/openai-smoke.txt](traces/openai-smoke.txt). Price snapshot: [tests/fixtures/provider/gpt_5_6_luna.json](../../tests/fixtures/provider/gpt_5_6_luna.json).

P0-04 left rootless execution and user-namespace remapping **blocking**. See [spikes/p0-04/REPORT.md](../p0-04/REPORT.md). This spike does not run a container or generated code, and it does not qualify the host. The CLI does not call a provider. Domain models stay free of vendor types.

## Candidate

The candidate is OpenAI `gpt-5.6-luna` through Chat Completions. The price snapshot is the model page on 2026-11-13: [gpt-5.6-luna](https://developers.openai.com/api/docs/models/gpt-5.6-luna), text rates $0.20 per 1M input tokens and $1.20 per 1M output tokens. Those rates are the fixture. They are not a new gate. The $1 ordinary-task and $5 EvolutionRun caps stay the ones in [eval-plan.md](../../docs/eval-plan.md) §7.

`fit=yes` in the trace: reserving each frozen token ceiling once at that snapshot stays under those dollar caps. The offline tests use a separate simulation price to cross the $1 and $5 caps. A missing price or a missing token ceiling stops the call. Unknown usage after a call keeps the reservation and blocks every later call.

## Probe

`uv run python spikes/p0-07/probe.py` read `OPENAI_API_KEY` from the host environment. The value was supplied from the gitignored `.env` for this run. The trace records `selection=pinned`, `reason=strict_json_schema`, and `key_absent=yes`. It has no key and no Authorization header. The 30 second client timeout is the probe setting, not an eval-plan change. None of the calls used it, and none retried.

| Call | HTTP | Latency | Input / output tokens | Class | Returned model |
|---|---:|---:|---:|---|---|
| generation | 200 | 1988 ms | 13 / 4 | `generation_ok` | `gpt-5.6-luna` |
| structured | 200 | 1680 ms | 57 / 18 | `structured_ok` | `gpt-5.6-luna` |
| tool | 200 | 1753 ms | 126 / 17 | `tool_ok` | `gpt-5.6-luna` |

Each response had measured usage. The structured call returned `{"schema_version":1,"status":"ready"}`. The tool call returned `{"status":"ready"}` through `record_status`. The published snapshot fits the frozen caps. Those are the pin conditions, so `gpt-5.6-luna` and strict JSON schema are the selected interface. ADR-0006 stays proposed.

## Checks

From the repository root: `ruff format --check`, `ruff check`, and `mypy` passed. `pytest` passed 93 tests. `detect-secrets scan`, excluding the dummy secret fixture, returned `"results": {}`. The trace was included in that scan.
