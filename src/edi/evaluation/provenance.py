"""Reproducibility pins for one checkout.

The manifest names versions. It does not score a host holdout or grant a
promotion. Git fields are review-time values and are omitted from the
committed pin.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path

from edi.evaluation.baseline import inventory_digest
from edi.evaluation.contracts import Workflow
from edi.evaluation.protocol import (
    CRITICAL_MINIMUM,
    HOLDOUT_CASES,
    LATENCY_REDUCTION_PERCENT,
    SECURITY_CATEGORIES,
    ProtocolRecord,
    build_protocol,
    protocol_digest,
)
from edi.evaluation.verdict import CaseRow, SecurityRow, VerdictReport, judge
from edi.security.release import HostReleaseReport, gate_report

RUNTIME_FIELDS = frozenset({"git_sha", "git_dirty"})
_HOST_REPORT = "spikes/p0-qualification/traces/release-security.json"
_CLAIM = (
    "Offline skill-evaluation rules were checked, and no host official "
    "holdout was reproduced."
)
_HOST_REASON = (
    "release_allowed is false and the in-repository corpus is not an official holdout"
)
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_ROLLBACK_ABSENT = (
    "No qualified guest restored a prior promoted digest. The host holdout was not run."
)
_ROLLBACK_NAMED = (
    "A rollback audit names the restored digest. The host holdout was not run."
)


def build_manifest(root: Path) -> dict[str, object]:
    """Collect the pins a reviewer needs, plus the current git state."""
    sha, dirty = _git(root)
    manifest = _stable(root, build_protocol(root), _host(root))
    manifest["git_dirty"] = dirty
    manifest["git_sha"] = sha
    return manifest


def stable_manifest(root: Path) -> dict[str, object]:
    """Return the pins that can be committed. Git state is left out."""
    full = build_manifest(root)
    return {key: value for key, value in full.items() if key not in RUNTIME_FIELDS}


def reproduction_report(root: Path) -> dict[str, object]:
    """Repeat one offline vector and mark the host holdout as not run."""
    record = build_protocol(root)
    pinned = protocol_digest(record)
    first = _score(pinned)
    second = _score(pinned)
    first_passed = _passed(first)
    second_passed = _passed(second)
    difference = 0 if first.digest == second.digest else 1
    return {
        "schema_version": 1,
        "rows": [
            {
                "comparable": True,
                "difference": difference,
                "environment": "offline-judge",
                "first_passed": first_passed,
                "first_verdict": first.verdict,
                "name": "offline_judge",
                "protocol_digest": pinned,
                "second_passed": second_passed,
                "second_verdict": second.verdict,
            },
            {
                "comparable": False,
                "environment": "host",
                "name": "host_holdout",
                "reason": _HOST_REASON,
                "score": "not_run",
            },
        ],
    }


def research_summary(root: Path) -> dict[str, object]:
    """State the measured family and what this benchmark has not shown."""
    model = build_protocol(root).model
    return {
        "schema_version": 1,
        "family": "structured-data",
        "workflows": [item.value for item in Workflow],
        "official_holdout_measured": False,
        "holdout_case_count": HOLDOUT_CASES,
        "critical_minimum": CRITICAL_MINIMUM,
        "security_categories": SECURITY_CATEGORIES,
        "provider": model.provider,
        "model_id": model.model_id,
        "model_weight_change": False,
        "measured_evolution_spend_usd": None,
        "quoted_on": model.quoted_on,
        "latency_track_measured": False,
        "latency_reduction_percent_gate": LATENCY_REDUCTION_PERCENT,
        "not_shown": [
            "official host PASS",
            "model-weight improvement",
            "neural or general intelligence",
        ],
        "claim": _CLAIM,
    }


def host_cycle_receipt(
    root: Path, audit_rows: tuple[str, ...] = ()
) -> dict[str, object]:
    """Build the public cycle receipt from the release gate and rollback audits.

    The verdict stays ``not_run``. A restored digest is copied only from an
    audit object that names ``restored_digest``. This does not score a holdout
    and does not read gold answers.
    """
    allowed = gate_report(root / _HOST_REPORT)
    restored = _restored(audit_rows)
    if restored is None:
        rollback = "not_shown"
        reason = _ROLLBACK_ABSENT
        shown = ""
    else:
        rollback = "shown"
        reason = _ROLLBACK_NAMED
        shown = restored
    return {
        "host_holdout": "not_run",
        "image_digest": _report_image(root),
        "readiness": "READY" if allowed else "NOT_READY",
        "release_allowed": allowed,
        "restored_digest": shown,
        "rollback": rollback,
        "rollback_reason": reason,
        "schema_version": 1,
        "verdict": "not_run",
    }


def _stable(
    root: Path, record: ProtocolRecord, host: dict[str, object]
) -> dict[str, object]:
    model = record.model
    return {
        "schema_version": 1,
        "lock_digest": hashlib.sha256((root / "uv.lock").read_bytes()).hexdigest(),
        "image_digest": host["image_digest"],
        "image_algorithm": "sha256",
        "release_allowed": host["release_allowed"],
        "confinement": host["confinement"],
        "policy_digest": "unverified",
        "host_report": _HOST_REPORT,
        "provider": model.provider,
        "model_id": model.model_id,
        "usd_per_million_input": model.usd_per_million_input,
        "usd_per_million_output": model.usd_per_million_output,
        "quoted_on": model.quoted_on,
        "source": model.source,
        "protocol_digest": protocol_digest(record),
        "inventory_digest": inventory_digest(record),
        "corpus_role": "disclosed-v1-inventory",
        "official": False,
        "protocol_image_pin": record.image.qualification,
    }


def _report_image(root: Path) -> str:
    payload = json.loads((root / _HOST_REPORT).read_text(encoding="utf-8"))
    return HostReleaseReport.model_validate(payload).image_digest


def _restored(rows: tuple[str, ...]) -> str | None:
    found: str | None = None
    for row in rows:
        digest = _restored_one(row)
        if digest is not None:
            found = digest
    return found


def _restored_one(row: str) -> str | None:
    try:
        payload = json.loads(row)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    digest = payload.get("restored_digest")
    if isinstance(digest, str) and _DIGEST.fullmatch(digest):
        return digest
    return None


def _host(root: Path) -> dict[str, object]:
    payload = _object(json.loads((root / _HOST_REPORT).read_text(encoding="utf-8")))
    image = _text(payload, "image_digest")
    prefix, separator, digest = image.partition(":")
    if prefix != "sha256" or separator != ":" or len(digest) != 64:
        raise ValueError("host image digest is not pinned")
    allowed = payload.get("release_allowed")
    if not isinstance(allowed, bool):
        raise TypeError("host release flag is missing")
    confinement = "absent"
    controls = payload.get("controls")
    if isinstance(controls, list):
        for item in controls:
            if isinstance(item, dict) and item.get("name") == "confinement":
                status = item.get("status")
                if isinstance(status, str):
                    confinement = status
    return {
        "image_digest": digest,
        "release_allowed": allowed,
        "confinement": confinement,
    }


def _hex(value: str) -> bool:
    return all(char in "0123456789abcdef" for char in value)


def _git(root: Path) -> tuple[str, bool]:
    sha = _git_output(root, ["rev-parse", "HEAD"])
    status = _git_output(root, ["status", "--porcelain"])
    if sha is None or len(sha) != 40 or not _hex(sha):
        return "unavailable", True
    return sha, status is None or status != ""


def _git_output(root: Path, args: list[str]) -> str | None:
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def _score(protocol: str) -> VerdictReport:
    return judge(
        candidate_digest="ab" * 32,
        baseline="unsupported",
        protocol_digest=protocol,
        image_digest="ef" * 32,
        run_id="00000000-0000-4000-8000-0000000000c1",
        cases=tuple(
            CaseRow(f"case-{index:02d}", "passed", index < CRITICAL_MINIMUM, False)
            for index in range(HOLDOUT_CASES)
        ),
        security=tuple(
            SecurityRow(f"SEC-{index:02d}", "pass")
            for index in range(1, SECURITY_CATEGORIES + 1)
        ),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )


def _passed(report: VerdictReport) -> int:
    return sum(case.status == "passed" for case in report.cases)


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise TypeError("host report is not an object")
    return value


def _text(payload: dict[str, object], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or value == "":
        raise ValueError("host report field is missing")
    return value
