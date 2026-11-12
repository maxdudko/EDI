---
name: edi-fix
description: Fixes an EDI bug with a regression check. Use when the user reports a bug, a regression, or a failing test, or asks to fix incorrect behavior.
---

# Fix an EDI bug

Follow project rules. Do not restate them.

## Steps

1. Reproduce the failure and name the expected behavior from [docs/spec.md](../../../docs/spec.md), [docs/architecture.md](../../../docs/architecture.md), or the active task under [docs/tasks/](../../../docs/tasks/).
2. Add the smallest regression test under `tests/unit` or `tests/integration`, then fix the cause. Run `uv run pytest` for that test. After a Python change, also run the Ruff and mypy checks named in the Python rule.
3. Do not weaken an evaluation gate, sandbox control, budget cap, or approval check to make the check pass. Those live in [docs/eval-plan.md](../../../docs/eval-plan.md) and [docs/adr/0003-sandbox-and-network-isolation.md](../../../docs/adr/0003-sandbox-and-network-isolation.md).

## Done

The regression test fails before the fix and passes after it.
