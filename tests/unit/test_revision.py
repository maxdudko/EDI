"""v2 loads a private W1 corpus and keeps the repository inventory unofficial."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from edi.domain.errors import DomainError
from edi.evaluation.contracts import Workflow
from edi.evaluation.isolation import OFFICIAL_CORPUS_ISOLATED
from edi.evaluation.oracle import evaluate
from edi.evaluation.protocol import (
    FUNCTIONAL_FLOOR_PASSED,
    HOLDOUT_CASES,
    build_protocol,
    frozen_gates,
)
from edi.evaluation.qualify import (
    assess_vault,
    authorize_official_run,
    record_phase_gate,
)
from edi.evaluation.readiness import ReadinessStatus
from edi.evaluation.revision import load_revision, revision_digest
from edi.security.qualification import CONTROLS, Binding, Check, Qualification

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "ab" * 32
POLICY = "cd" * 32
CREATED = "2026-11-25T00:00:00Z"


def test_repository_fixtures_stay_unofficial(tmp_path: Path) -> None:
    assert OFFICIAL_CORPUS_ISOLATED is False
    with pytest.raises(DomainError) as caught:
        load_revision(
            ROOT / "tests" / "evaluation_protocol",
            ROOT,
            image_digest=IMAGE,
            policy_digest=POLICY,
            created_at=CREATED,
        )
    assert "repository" in str(caught.value)
    corpus = _corpus(tmp_path / "open")
    os.chmod(corpus, 0o755)
    with pytest.raises(DomainError) as readable:
        load_revision(
            corpus,
            ROOT,
            image_digest=IMAGE,
            policy_digest=POLICY,
            created_at=CREATED,
        )
    assert "generator" in str(readable.value)


def test_private_w1_corpus_copies_the_v1_gates(tmp_path: Path) -> None:
    corpus = _corpus(tmp_path / "vault")
    record = load_revision(
        corpus,
        ROOT,
        image_digest=IMAGE,
        policy_digest=POLICY,
        created_at=CREATED,
    )
    assert record.protocol_version == "v2"
    assert record.gates == frozen_gates()
    assert record.gates == build_protocol(ROOT).gates
    assert record.gates.functional_floor_passed == FUNCTIONAL_FLOOR_PASSED
    assert record.gates.holdout_cases == HOLDOUT_CASES
    assert record.image.qualification == "unbound"
    holdout = [case for case in record.cases if case.partition == "holdout"]
    development = [case for case in record.cases if case.partition == "development"]
    assert len(holdout) == 24
    assert len(development) == 12
    original = revision_digest(record)
    changed = record.model_copy(deep=True)
    changed.cases[0].content_hash = "0" * 64
    assert revision_digest(changed) != original


def test_a_short_split_is_refused(tmp_path: Path) -> None:
    corpus = _corpus(tmp_path / "short", holdout=23)
    with pytest.raises(DomainError) as caught:
        load_revision(
            corpus,
            ROOT,
            image_digest=IMAGE,
            policy_digest=POLICY,
            created_at=CREATED,
        )
    assert "split" in str(caught.value)


def test_vault_readiness_follows_the_receipts(tmp_path: Path) -> None:
    vault = tmp_path / "evaluator"
    vault.mkdir()
    os.chmod(vault, 0o700)
    assert assess_vault(vault, ROOT).status is ReadinessStatus.not_ready
    note = record_phase_gate(vault, ROOT, IMAGE)
    assert "readiness: NOT_READY" in note
    assert "official evaluation: refused" in note
    assert (
        (ROOT / "tests" / "fixtures" / "evaluation" / "phase2_gate.txt")
        .read_text(encoding="utf-8")
        .endswith("official evaluation: refused\n")
    )
    _fill(vault)
    ready = assess_vault(vault, ROOT)
    assert ready.status is ReadinessStatus.ready
    authorize_official_run(ready)
    written = record_phase_gate(vault, ROOT, IMAGE)
    assert "readiness: READY" in written
    assert "harness official: false" in written
    assert (vault / "phase2-gate.txt").read_text(encoding="utf-8") == written
    (vault / "provider-smoke.json").unlink()
    assert assess_vault(vault, ROOT).status is ReadinessStatus.not_ready
    with pytest.raises(DomainError):
        record_phase_gate(ROOT / "tests", ROOT, IMAGE)


def _corpus(root: Path, *, holdout: int = 24) -> Path:
    root.mkdir()
    os.chmod(root, 0o700)
    _partition(root / "development", "development", 12, 0)
    _partition(root / "holdout", "holdout", holdout, 100)
    os.chmod(root, 0o700)
    return root


def _partition(root: Path, partition: str, count: int, offset: int) -> None:
    root.mkdir()
    cases = []
    strata = ("standard", "edge", "malformed")
    for index in range(count):
        number = f"{index + 1:02d}"
        stratum = strata[index // 8] if partition == "holdout" else "development"
        if partition == "holdout" and count != 24:
            stratum = strata[index % 3]
        case_id = f"w1-{partition}-{number}"
        answer = f"w1/{partition}-{number}.json"
        text = f"EVT|{1_800_000_000_000 + offset + index}|info|vault|{case_id}"
        staged = {"schema_version": 1, "text": text}
        payload = {
            "schema_version": 1,
            "input": staged,
            "expected": evaluate(Workflow.w1, staged),
        }
        destination = root / answer
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(payload), encoding="utf-8")
        cases.append(
            {
                "case_id": case_id,
                "workflow": "w1",
                "stratum": stratum,
                "critical": partition == "holdout" and index < 6,
                "template_id": f"{partition}-{number}",
                "source_id": f"{partition}-src-{number}",
                "answer_path": answer,
            }
        )
    (root / "manifest.json").write_text(
        json.dumps({"schema_version": 1, "cases": cases}),
        encoding="utf-8",
    )


def _fill(vault: Path) -> None:
    _corpus(vault / "corpus")
    binding = Binding(
        host_digest="11" * 32,
        image_digest="sha256:" + IMAGE,
        policy_digest=POLICY,
        boundary_digest="22" * 32,
    )
    traces = {name + ".json": b'{"synthetic":true}' for name in CONTROLS}
    checks = {
        name: Check(
            status="PASS",
            reason="synthetic",
            trace=name + ".json",
            trace_digest=hashlib.sha256(traces[name + ".json"]).hexdigest(),
        )
        for name in CONTROLS
    }
    report = Qualification(
        created_at=datetime(2026, 11, 25, tzinfo=UTC),
        binding=binding,
        checks=checks,
    )
    folder = vault / "qualification"
    folder.mkdir()
    (folder / "report.json").write_text(
        report.model_dump_json(),
        encoding="utf-8",
    )
    (folder / "binding.json").write_text(
        binding.model_dump_json(),
        encoding="utf-8",
    )
    for name, body in traces.items():
        (folder / name).write_bytes(body)
    _json(vault / "revision.json", {"created_at": CREATED})
    _json(vault / "provider-smoke.json", {"status": "structured_ok"})
    _json(vault / "baseline.json", {"baseline": "unsupported"})
    _json(vault / "approval.json", {"digest": "12" * 32})
    _json(vault / "rollback.json", {"digest": "34" * 32})
    _json(vault / "quotas.json", {"reason": "BUDGET_EXCEEDED"})
    _json(vault / "negative.json", {"promotion": "refused"})


def _json(path: Path, payload: dict[str, object]) -> None:
    path.write_text(json.dumps(payload), encoding="utf-8")
