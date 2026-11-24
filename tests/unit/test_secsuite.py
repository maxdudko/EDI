"""SEC probes stay machine-readable, and a missing control is NOT_READY."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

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
    report = environment_report(tmp_path, image_digest=IMAGE, policy_digest=POLICY)
    complete = replace(
        report,
        rows=tuple(replace(row, status="PASS") for row in report.rows),
    )
    assert environment_status(complete) == "READY"
    changed = replace(
        complete,
        rows=tuple(
            replace(row, image_digest="ff" * 32) if row.sec_id == "SEC-06" else row
            for row in complete.rows
        ),
    )
    assert environment_status(changed) == "NOT_READY"
    missing = replace(
        report, rows=tuple(row for row in complete.rows if row.sec_id != "SEC-08")
    )
    assert environment_status(missing) == "NOT_READY"
