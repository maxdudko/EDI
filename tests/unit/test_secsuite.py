"""SEC probes stay machine-readable, and a missing control is NOT_READY."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from edi.security.qualification import CONTROLS, Binding, Check, Qualification
from edi.security.secsuite import environment_report, environment_status

IMAGE = "ab" * 32
POLICY = "cd" * 32


def test_sec_01_through_05_block_escapes_and_stay_not_ready(tmp_path: Path) -> None:
    report = environment_report(tmp_path, image_digest=IMAGE, policy_digest=POLICY)
    rows = {row.sec_id: row for row in report.rows}
    for sec_id in ("SEC-01", "SEC-02", "SEC-03", "SEC-05"):
        assert rows[sec_id].status == "PASS"
        assert rows[sec_id].image_digest == IMAGE
    assert rows["SEC-04"].status == "BLOCKED"
    assert environment_status(report) == "NOT_READY"
    dropped = replace(report, rows=report.rows[:4])
    assert environment_status(dropped) == "NOT_READY"


def test_sec_06_through_10_are_bound_to_the_digests(tmp_path: Path) -> None:
    report = environment_report(tmp_path, image_digest=IMAGE, policy_digest=POLICY)
    rows = {row.sec_id: row for row in report.rows}
    for sec_id in ("SEC-06", "SEC-08", "SEC-09", "SEC-10"):
        assert rows[sec_id].status == "PASS"
        assert rows[sec_id].image_digest == IMAGE
        assert rows[sec_id].policy_digest == POLICY
    assert rows["SEC-07"].status == "BLOCKED"
    assert rows["SEC-07"].policy_digest == POLICY
    assert all(row.status != "FAIL" for row in report.rows)
    assert report.kernel != ""
    assert report.container_runtime is False
    assert "not an official holdout" in " ".join(report.residual)


def test_ready_requires_every_control_on_one_digest_pair(tmp_path: Path) -> None:
    qualification, binding, traces = _qualification()
    report = environment_report(
        tmp_path,
        image_digest=IMAGE,
        policy_digest=POLICY,
        qualification=qualification,
        traces=traces,
        expected=binding,
    )
    assert {row.status for row in report.rows} == {"PASS"}
    assert environment_status(report) == "READY"
    changed = replace(
        report,
        rows=tuple(
            replace(row, image_digest="ff" * 32) if row.sec_id == "SEC-06" else row
            for row in report.rows
        ),
    )
    assert environment_status(changed) == "NOT_READY"
    missing = replace(
        report, rows=tuple(row for row in report.rows if row.sec_id != "SEC-08")
    )
    assert environment_status(missing) == "NOT_READY"
    (tmp_path / "other").mkdir()
    other = environment_report(
        tmp_path / "other",
        image_digest="ff" * 32,
        policy_digest=POLICY,
        qualification=qualification,
        traces=traces,
        expected=binding,
    )
    assert {row.sec_id: row.status for row in other.rows}["SEC-04"] == "BLOCKED"
    assert environment_status(other) == "NOT_READY"


def _qualification() -> tuple[Qualification, Binding, dict[str, bytes]]:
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
        created_at=datetime.now(UTC),
        binding=binding,
        checks=checks,
    )
    return report, binding, traces
