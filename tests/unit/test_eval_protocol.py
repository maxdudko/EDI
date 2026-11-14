"""Round-trip and digest checks for the recorded edi-skill-eval/v1 body."""

from __future__ import annotations

import json
from pathlib import Path

from edi.domain.canonical import seal
from edi.evaluation.protocol import (
    EVOLUTION_WALL_CLOCK_SECONDS,
    FUNCTIONAL_FLOOR_PASSED,
    build_protocol,
    fits_evolution_lifetime,
    protocol_digest,
)
from edi.model_gateway.budget import EVOLUTION_CAPS

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests" / "fixtures" / "evaluation" / "edi-skill-eval-v1.json"
PROVENANCE = ROOT / "spikes" / "p0-09" / "provenance.json"


def test_committed_body_round_trips_to_the_same_digest() -> None:
    raw = json.loads(FIXTURE.read_text(encoding="utf-8"))
    record = build_protocol(ROOT)
    assert record.model_dump() == raw
    assert protocol_digest(record) == seal(raw)[1]
    assert record.gates.functional_floor_passed == FUNCTIONAL_FLOOR_PASSED
    assert record.image.image_digest == ""
    assert record.image.qualification == "unbound"


def test_material_change_invalidates_the_digest() -> None:
    body = build_protocol(ROOT).model_dump()
    original = seal(body)[1]
    changed_hash = json.loads(json.dumps(body))
    changed_hash["cases"][0]["content_hash"] = "0" * 64
    changed_floor = json.loads(json.dumps(body))
    changed_floor["gates"]["functional_floor_passed"] = FUNCTIONAL_FLOOR_PASSED - 1
    assert seal(changed_hash)[1] != original
    assert seal(changed_floor)[1] != original


def test_correctness_bound_uses_the_recorded_lifetime() -> None:
    per_call_ms = 2_000
    job_total_ms = 24_000
    assert fits_evolution_lifetime(job_total_ms, per_call_ms)
    assert not fits_evolution_lifetime(EVOLUTION_WALL_CLOCK_SECONDS * 1000, per_call_ms)
    assert EVOLUTION_CAPS.calls == 20


def test_provenance_maps_the_record_to_its_sources() -> None:
    payload = json.loads(PROVENANCE.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    fields = payload["fields"]
    assert isinstance(fields, dict)
    assert fields["gates"] == "docs/eval-plan.md §6"
    assert fields["budgets"].startswith("src/edi/model_gateway/budget.py")
    assert fields["fixtures"] == "tests/evaluation_protocol/manifest.json"
    assert fields["oracle"] == "src/edi/evaluation/oracle.py"
    assert fields["model"] == "tests/fixtures/provider/gpt_5_6_luna.json"
    assert fields["image"] == "spikes/p0-04/REPORT.md"
    assert fields["owner"] == "spikes/p0-08/ownership.json"
