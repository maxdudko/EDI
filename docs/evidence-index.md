# Evidence index

Review claims from these receipts. Do not open private gold answers or `provider.secret`. Numerical gates stay in [eval-plan.md](eval-plan.md). This index does not change them.

An offline judge `PASS` is not promotion approval. Approval is not reuse. A host official PASS was not measured. [host_w1_cycle.json](../tests/fixtures/evaluation/host_w1_cycle.json) records `host_holdout` `not_run`. [firecracker_qualification.txt](../tests/fixtures/evaluation/firecracker_qualification.txt) is the same summary as the container receipt and is not a Firecracker pass. The container receipt remains a historical confinement `FAIL`.

## Score, approval, and reuse

| Receipt | What it shows |
|---|---|
| [p4_reproduction_report.json](../tests/fixtures/evaluation/p4_reproduction_report.json) | The same synthetic vector scored twice. The difference is zero. The host row is `not_run`. |
| [p4_research_summary.json](../tests/fixtures/evaluation/p4_research_summary.json) | The bounded claim: offline rules were checked, and no host official holdout was reproduced. |
| [phase3_demonstration.txt](../tests/fixtures/evaluation/phase3_demonstration.txt) | W1 is the official-evolution code path. W2 and W3 are manual oracles. The named tests separate the score, the approval, and later reuse. |
| [p4_demonstration_walkthrough.json](../tests/fixtures/evaluation/p4_demonstration_walkthrough.json) | The same split, with `host_official_pass` false for W1, W2, and W3. |

## Redacted demonstrations

Inputs live under `tests/fixtures/demos/`. The traces below store counts and error reasons, not expected answer bodies.

| Workflow | Trace |
|---|---|
| W1 log normalization | [p4_w1_evidence.json](../tests/fixtures/evaluation/p4_w1_evidence.json) |
| W2 tabular conversion | [p4_w2_trace.json](../tests/fixtures/evaluation/p4_w2_trace.json) |
| W3 extraction summary | [p4_w3_evidence.json](../tests/fixtures/evaluation/p4_w3_evidence.json) |

## Other checked receipts

| Topic | File |
|---|---|
| Contract and application matrix | [p4_regression_matrix.json](../tests/fixtures/evaluation/p4_regression_matrix.json) |
| Fault injection | [p4_fault_matrix.json](../tests/fixtures/evaluation/p4_fault_matrix.json) |
| Restore outcome | [p4_restore_log.json](../tests/fixtures/evaluation/p4_restore_log.json) |
| Interruption and cleanup | [p4_interruption_log.json](../tests/fixtures/evaluation/p4_interruption_log.json) |
| Version pins | [p4_reproducibility_manifest.json](../tests/fixtures/evaluation/p4_reproducibility_manifest.json) |
| Host security report | [release-security.json](../spikes/p0-qualification/traces/release-security.json) |
| Install notes | [install.txt](../tests/fixtures/operator/install.txt) |
| Operator transcript | [operator_transcript.txt](../tests/fixtures/operator/operator_transcript.txt) |
| Backup and deletion | [lifecycle.txt](../tests/fixtures/operator/lifecycle.txt) |

Container limits and the BYOK disclosure are in [threat-model.md](threat-model.md).
