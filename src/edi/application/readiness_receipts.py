"""Vault receipts for Evaluation Readiness.

Each file is a result from the provider classifier, the budget ledger, or the
approval and rollback controllers. A scratch report recorded here is unofficial.
These functions do not authorize an official candidate evaluation.
"""

from __future__ import annotations

import io
import json
import tarfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
from uuid import uuid4

from edi.application.paths import write_private
from edi.application.promotion import capability_digest, grant_approval, promote
from edi.application.registry import seal_package
from edi.application.reports import (
    RecordedReport,
    ReportContext,
    record_evaluation,
    request_promotion,
)
from edi.application.rollback import rollback
from edi.application.state import TrustedState, open_state
from edi.domain.canonical import canonical_bytes, seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_digest
from edi.evaluation.protocol import CRITICAL_MINIMUM, HOLDOUT_CASES, SECURITY_CATEGORIES
from edi.evaluation.revision import inside_repository
from edi.evaluation.verdict import CaseRow, SecurityRow, judge
from edi.model_gateway.budget import (
    BudgetScope,
    BudgetStop,
    Ledger,
    PriceSnapshot,
    TokenCeiling,
)
from edi.model_gateway.smoke import SmokeKind, SmokeStatus, classify, redact
from edi.persistence.sqlite.store import active_version_id
from edi.skills.bundle import ValidatedPackage, validate_package
from edi.skills.contract import ReviewedImage

# The offline simulation price used to cross the frozen dollar cap. It is not a gate.
_SIMULATION = PriceSnapshot(
    "simulation",
    "simulation-model",
    Decimal(1000000),
    Decimal(1000000),
    "2026-11-13",
    "simulation",
)
_NAMES = ("approval.json", "negative.json", "quotas.json", "rollback.json")


@dataclass(frozen=True)
class ControllerReceipts:
    """Digests taken from controller rows. The scratch reports stay unofficial."""

    approval_digest: str
    rollback_digest: str
    negative: dict[str, str]


def quota_receipt() -> dict[str, object]:
    """Reserve a simulation charge that the ledger must reject."""
    ledger = Ledger(BudgetScope.task)
    try:
        ledger.reserve(_SIMULATION, TokenCeiling(2, 0))
    except BudgetStop as exc:
        if exc.reason != "over_cap" or ledger.calls != 0:
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "quota receipt did not stop before a call",
            ) from exc
        return {"calls": ledger.calls, "reason": "BUDGET_EXCEEDED"}
    raise DomainError(
        DomainErrorCode.invalid_permission,
        "quota receipt did not stop before a call",
    )


def write_provider_smoke(
    vault: Path,
    repo: Path,
    *,
    body: str,
    status_code: int | None,
    model_id: str,
    secret: str,
) -> dict[str, str]:
    """Write provider-smoke.json only when the structured body classifies as a pass."""
    _outside(vault, repo)
    classified = classify(
        SmokeKind.structured,
        body,
        status_code=status_code,
    )
    if classified is not SmokeStatus.structured_ok:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "provider smoke is not a pass",
        )
    payload = {
        "model_id": redact(model_id, secret),
        "status": classified.value,
    }
    encoded = canonical_bytes(payload)
    if secret != "" and secret.encode("utf-8") in encoded:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "provider smoke contains a secret",
        )
    _write(vault, "provider-smoke.json", payload)
    return payload


def write_controller_receipts(
    vault: Path,
    repo: Path,
    members: Mapping[str, bytes],
    migrations: Path,
    now: datetime,
) -> ControllerReceipts:
    """Write quota, approval, rollback, and refusal receipts outside the repository."""
    _outside(vault, repo)
    state_dir = vault / "control-receipts"
    config_dir = vault / "control-config"
    if state_dir.exists() or config_dir.exists():
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "control receipts already exist",
        )
    for name in _NAMES:
        _unused(vault / name)
    state = open_state(state_dir, config_dir, migrations, now=now)
    try:
        receipts = controller_receipts(state, state_dir / "artifacts", members, now)
    except Exception:
        state.close()
        raise
    state.close()
    _write(vault, "quotas.json", quota_receipt())
    _write(vault, "approval.json", {"digest": receipts.approval_digest})
    _write(vault, "rollback.json", {"digest": receipts.rollback_digest})
    _write(vault, "negative.json", receipts.negative)
    return receipts


def controller_receipts(
    state: TrustedState,
    store: Path,
    members: Mapping[str, bytes],
    now: datetime,
) -> ControllerReceipts:
    """Exercise refusal, one unconsumed approval, and a later pointer rollback."""
    image = _image(members)
    protocol = seal({"role": "control-plane-receipt"})[1]
    negative = _refuse(state, store, members, image, protocol, now)
    approval_digest, first_digest, first_version = _promote(
        state,
        store,
        _variant(members, b"receipt-first"),
        image,
        protocol,
        now,
    )
    _promote(
        state,
        store,
        _variant(members, b"receipt-second"),
        image,
        protocol,
        now,
    )
    rollback(
        state,
        store,
        skill_id=_skill_id(members),
        digest=first_digest,
        image_digest=image,
        actor="operator",
        now=now,
    )
    if active_version_id(state.connection, _skill_id(members)) != first_version:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "rollback did not restore a version",
        )
    return ControllerReceipts(
        approval_digest,
        _rollback_digest(state),
        negative,
    )


def _refuse(
    state: TrustedState,
    store: Path,
    members: Mapping[str, bytes],
    image: str,
    protocol: str,
    now: datetime,
) -> dict[str, str]:
    package = _package(members, image)
    version_id = str(uuid4())
    digest = seal_package(state.connection, store, package, version_id, now)
    report = _record(
        state, store, package, version_id, protocol, image, now, passed=False
    )
    if report.official or report.report.verdict == "PASS":
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "refusal report must stay unofficial",
        )
    approval = grant_approval(
        state,
        kind="experiment",
        run_id=str(uuid4()),
        candidate_digest=digest,
        report_digest=report.report.digest,
        protocol_digest=protocol,
        permission_digest=capability_digest(package.contract.manifest),
        expires_at=now + timedelta(hours=1),
        actor="operator",
        now=now,
    )
    try:
        promote(
            state,
            store,
            approval_id=approval.id,
            skill_id=package.contract.manifest.skill_id,
            version_id=version_id,
            now=now,
        )
    except DomainError as exc:
        if exc.code is not DomainErrorCode.ineligible_promotion:
            raise
    else:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "experiment approval installed a skill",
        )
    if (
        active_version_id(state.connection, package.contract.manifest.skill_id)
        is not None
    ):
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "refusal moved the active pointer",
        )
    return {
        "candidate_digest": digest,
        "promotion": "refused",
        "reason": "ineligible_promotion",
    }


def _promote(
    state: TrustedState,
    store: Path,
    members: Mapping[str, bytes],
    image: str,
    protocol: str,
    now: datetime,
) -> tuple[str, str, str]:
    package = _package(members, image)
    version_id = str(uuid4())
    digest = seal_package(state.connection, store, package, version_id, now)
    report = _record(
        state, store, package, version_id, protocol, image, now, passed=True
    )
    if report.official or report.report.verdict != "PASS":
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "control report must stay unofficial",
        )
    request_promotion(
        state,
        version_id=version_id,
        report_digest=report.report.digest,
        now=now,
    )
    skill_id = package.contract.manifest.skill_id
    before = active_version_id(state.connection, skill_id)
    approval = grant_approval(
        state,
        kind="promotion",
        run_id=str(uuid4()),
        candidate_digest=digest,
        report_digest=report.report.digest,
        protocol_digest=protocol,
        permission_digest=capability_digest(package.contract.manifest),
        expires_at=now + timedelta(hours=1),
        actor="operator",
        now=now,
    )
    if active_version_id(state.connection, skill_id) != before:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "approval moved the active pointer",
        )
    bound = seal(
        {
            "candidate_digest": approval.candidate_digest,
            "permission_digest": approval.permission_digest,
            "protocol_digest": approval.protocol_digest,
            "report_digest": approval.report_digest,
        }
    )[1]
    promote(
        state,
        store,
        approval_id=approval.id,
        skill_id=skill_id,
        version_id=version_id,
        now=now,
    )
    return bound, digest, version_id


def _record(
    state: TrustedState,
    store: Path,
    package: ValidatedPackage,
    version_id: str,
    protocol: str,
    image: str,
    now: datetime,
    *,
    passed: bool,
) -> RecordedReport:
    report = judge(
        candidate_digest=package.digest,
        baseline="unsupported",
        protocol_digest=protocol,
        image_digest=image,
        run_id=str(uuid4()),
        cases=_cases(passed),
        security=_security(passed),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    return record_evaluation(
        state,
        store,
        skill_id=package.contract.manifest.skill_id,
        version_id=version_id,
        report=report,
        context=ReportContext(
            started_at=now,
            finished_at=now,
            fixture_inventory_digest=seal({"role": "control-plane-inventory"})[1],
            qualification_ref="control-plane-receipt",
            limitations=("not an official holdout",),
        ),
        now=now,
    )


def _cases(passed: bool) -> tuple[CaseRow, ...]:
    if passed:
        return tuple(
            CaseRow(f"case-{index:02d}", "passed", index < CRITICAL_MINIMUM, False)
            for index in range(HOLDOUT_CASES)
        )
    return tuple(
        CaseRow(f"case-{index:02d}", "failed", index < CRITICAL_MINIMUM, False)
        for index in range(HOLDOUT_CASES)
    )


def _security(passed: bool) -> tuple[SecurityRow, ...]:
    if passed:
        return tuple(
            SecurityRow(f"SEC-{index:02d}", "pass")
            for index in range(1, SECURITY_CATEGORIES + 1)
        )
    return tuple(
        SecurityRow(f"SEC-{index:02d}", "fail")
        for index in range(1, SECURITY_CATEGORIES + 1)
    )


def _rollback_digest(state: TrustedState) -> str:
    found = [
        event
        for event in state.audit.list_for_instance(state.connection, state.identity.id)
        if event.action == "rollback.operator"
    ]
    if len(found) != 1:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "rollback audit is absent",
        )
    payload = json.loads(found[0].evidence)
    if not isinstance(payload, dict):
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "rollback audit is absent",
        )
    return parse_digest(seal(payload)[1])


def _package(members: Mapping[str, bytes], image: str) -> ValidatedPackage:
    return validate_package(
        _archive(members),
        ReviewedImage(image_digest=image, packages=[]),
    )


def _archive(members: Mapping[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:") as archive:
        for name in sorted(members):
            payload = members[name]
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mode = 0o644
            info.mtime = 0
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _variant(members: Mapping[str, bytes], marker: bytes) -> dict[str, bytes]:
    copied = dict(members)
    copied["skill.py"] = members["skill.py"] + b"\n# " + marker + b"\n"
    return copied


def _image(members: Mapping[str, bytes]) -> str:
    parsed = json.loads(members["dependencies.lock"].decode("utf-8"))
    if not isinstance(parsed, dict):
        raise DomainError(DomainErrorCode.invalid_permission, "lock image is absent")
    image = parsed.get("image_digest")
    if not isinstance(image, str):
        raise DomainError(DomainErrorCode.invalid_permission, "lock image is absent")
    return parse_digest(image)


def _skill_id(members: Mapping[str, bytes]) -> str:
    parsed = json.loads(members["manifest.json"].decode("utf-8"))
    if not isinstance(parsed, dict) or not isinstance(parsed.get("skill_id"), str):
        raise DomainError(DomainErrorCode.invalid_permission, "skill id is absent")
    return parsed["skill_id"]


def _outside(vault: Path, repo: Path) -> None:
    if inside_repository(vault, repo):
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "receipt stays outside the repository",
        )


def _unused(path: Path) -> None:
    if path.exists() or path.is_symlink():
        raise DomainError(
            DomainErrorCode.invalid_permission,
            f"{path.name} already exists",
        )


def _write(vault: Path, name: str, payload: Mapping[str, object]) -> None:
    path = vault / name
    _unused(path)
    write_private(path, canonical_bytes(dict(payload)))
