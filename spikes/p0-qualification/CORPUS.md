# Private W1 v2 corpus

**Date:** 2026-11-25  
**Location:** `~/.local/share/edi-evaluator/corpus` (mode `0700`)  
**Status:** Loaded by `edi.evaluation.revision.load_revision`. Not an official PASS.

The fixtures under `tests/evaluation_protocol` remain the disclosed v1 design inventory ([docs/eval-plan.md](../../docs/eval-plan.md) §12.2). This corpus is a new 12-case development set and 24-case holdout (8/8/8, ≥6 critical) with vault-prefixed template and source ids. Expected answers are produced by the deterministic W1 oracle.

Rebuild (refuses an existing directory):

```bash
uv run python spikes/p0-qualification/build_corpus.py
```

`OFFICIAL_CORPUS_ISOLATED` stays false in the repository module until Evaluation Readiness is assembled from vault receipts after a QUALIFIED host report.
