"""Host failure classes. Model prose does not choose the class."""

from __future__ import annotations

from dataclasses import dataclass

from edi.domain.models import FailureClassification

_SKILL = frozenset(
    {
        FailureClassification.capability_gap,
        FailureClassification.skill_defect,
    }
)


@dataclass(frozen=True)
class Classified:
    """A host classification. Only a gap or a defect may authorize a skill."""

    classification: FailureClassification
    authorizes_skill: bool


def classify_observation(code: str) -> Classified:
    """Map an observation code. A named class string from the model stays unknown."""
    classification = _CODE.get(code, FailureClassification.unknown)
    return Classified(classification, classification in _SKILL)


_CODE = {
    "denied": FailureClassification.permission_denied,
    "bad_arguments": FailureClassification.planning_failure,
    "missing_file": FailureClassification.environment_failure,
    "unreadable": FailureClassification.environment_failure,
    "gap": FailureClassification.capability_gap,
    "defect": FailureClassification.skill_defect,
    "asserted": FailureClassification.unknown,
}
