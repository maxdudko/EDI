"""Readiness receipts come from the controllers. A missing file stays NOT_READY."""

from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest

from edi.application.paths import migration_dir
from edi.application.readiness_receipts import (
    quota_receipt,
    write_controller_receipts,
    write_provider_smoke,
)
from edi.domain.errors import DomainError
from edi.evaluation.isolation import OFFICIAL_CORPUS_ISOLATED
from edi.evaluation.qualify import assess_vault
from edi.evaluation.readiness import ReadinessStatus
from tests.unit.skill_samples import load_members
from tests.unit.test_revision import _fill

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 11, 25, 12, tzinfo=UTC)
SLICE = ROOT / "spikes" / "p0-qualification" / "run_manual_slice.py"


def test_quota_and_smoke_are_service_results(tmp_path: Path) -> None:
    assert quota_receipt() == {"calls": 0, "reason": "BUDGET_EXCEEDED"}
    secret = "sk-live-example"  # pragma: allowlist secret
    body = json.dumps({"schema_version": 1, "status": "ready"})
    written = write_provider_smoke(
        tmp_path,
        ROOT,
        body=body,
        status_code=200,
        model_id=f"gpt-{secret}",
        secret=secret,
    )
    text = (tmp_path / "provider-smoke.json").read_text(encoding="utf-8")
    assert written["status"] == "structured_ok"
    assert secret not in text
    assert "Authorization" not in text
    assert "Bearer" not in text
    with pytest.raises(DomainError):
        write_provider_smoke(
            tmp_path / "again",
            ROOT,
            body="not-json",
            status_code=200,
            model_id="gpt-5.6-luna",
            secret="",
        )
    assert not (tmp_path / "again" / "provider-smoke.json").exists()
    with pytest.raises(DomainError):
        write_provider_smoke(
            ROOT / "spikes",
            ROOT,
            body=body,
            status_code=200,
            model_id="gpt-5.6-luna",
            secret="",
        )


def test_controller_receipts_leave_the_pointer_and_feed_the_vault(
    tmp_path: Path,
) -> None:
    assert OFFICIAL_CORPUS_ISOLATED is False
    vault = tmp_path / "evaluator"
    vault.mkdir()
    os.chmod(vault, 0o700)
    _fill(vault)
    for name in (
        "approval.json",
        "negative.json",
        "provider-smoke.json",
        "quotas.json",
        "rollback.json",
    ):
        (vault / name).unlink()
    receipts = write_controller_receipts(
        vault, ROOT, load_members(), migration_dir(), NOW
    )
    write_provider_smoke(
        vault,
        ROOT,
        body=json.dumps({"schema_version": 1, "status": "ready"}),
        status_code=200,
        model_id="gpt-5.6-luna",
        secret="",
    )
    for name in ("approval.json", "negative.json", "quotas.json", "rollback.json"):
        assert "PASS" not in (vault / name).read_text(encoding="utf-8")
    negative = json.loads((vault / "negative.json").read_text(encoding="utf-8"))
    assert negative["promotion"] == "refused"
    assert negative["candidate_digest"] == receipts.negative["candidate_digest"]
    connection = sqlite3.connect(vault / "control-receipts" / "state.sqlite3")
    rows = connection.execute(
        "SELECT official, verdict FROM evaluation_reports"
    ).fetchall()
    connection.close()
    assert rows
    assert all(official == 0 for official, _verdict in rows)
    assert any(verdict == "FAIL" for _official, verdict in rows)
    assert assess_vault(vault, ROOT).status is ReadinessStatus.ready
    (vault / "quotas.json").unlink()
    assert assess_vault(vault, ROOT).status is ReadinessStatus.not_ready


def test_manual_slice_stops_before_install_when_the_vault_is_not_ready(
    tmp_path: Path,
) -> None:
    source = SLICE.read_text(encoding="utf-8")
    assert "judge(" not in source
    assert "promote(" not in source
    assert "grant_approval" not in source
    module = _load()
    with pytest.raises(SystemExit, match="not ready"):
        module.assert_ready(tmp_path / "missing", ROOT)


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("run_manual_slice", SLICE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
