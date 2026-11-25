"""Unsupported baselines require an empty registry search and a vault file."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from edi.application.baseline import load_baseline, record_unsupported_baseline
from edi.application.state import open_state
from edi.evaluation.protocol import build_protocol
from edi.evaluation.revision import load_revision

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 25, 21, tzinfo=UTC)
# SHA-256 of the qualified local image, not a credential.
# pragma: allowlist nextline secret
IMAGE = "20c28eceeaba5ab4580b94b59c952ed059f2996fd4728eb222d304612b05c642"
PURPOSE = "normalize structured logs"
INPUT = "aa" * 32
OUTPUT = "bb" * 32


def test_unsupported_baseline_writes_vault_receipt(tmp_path: Path) -> None:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    vault = tmp_path / "vault"
    vault.mkdir()
    record = build_protocol(ROOT)
    written = record_unsupported_baseline(
        state,
        record=record,
        image_digest=IMAGE,
        purpose=PURPOSE,
        input_schema_digest=INPUT,
        output_schema_digest=OUTPUT,
        vault=vault,
        now=NOW,
    )
    assert written.receipt.status == "unsupported"
    assert written.evidence["registry_matches"] == 0
    loaded = load_baseline(vault)
    assert loaded["baseline"] == "unsupported"
    assert loaded["digest"] == written.receipt.digest
    assert state.audit.recorded(
        state.connection, "baseline.recorded", written.receipt.digest
    )
    state.close()


def test_revision_baseline_uses_v2_digest(tmp_path: Path) -> None:
    corpus = Path.home() / ".local/share/edi-evaluator/corpus"
    if not corpus.is_dir():
        pytest.skip("private corpus is absent")
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    vault = tmp_path / "vault"
    vault.mkdir()
    record = load_revision(
        corpus,
        ROOT,
        image_digest=IMAGE,
        policy_digest="cd" * 32,
        created_at="2026-11-25T21:00:00Z",
    )
    written = record_unsupported_baseline(
        state,
        record=record,
        image_digest=IMAGE,
        purpose=PURPOSE,
        input_schema_digest=INPUT,
        output_schema_digest=OUTPUT,
        vault=vault,
        now=NOW,
    )
    assert written.evidence["protocol_digest"] == written.receipt.protocol_digest
    assert len(written.receipt.protocol_digest) == 64
    state.close()
