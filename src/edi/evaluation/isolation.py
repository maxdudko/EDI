"""Holdout access boundary for official evaluation.

The gold answers under ``tests/evaluation_protocol`` were created in this
repository and were visible to development tools. A declared owner does not
hide them. Those cases are not independent for an official evaluation.
``OFFICIAL_CORPUS_ISOLATED`` stays false until the host keeps the gold store
outside the generator's readable tree. Evaluation Readiness stays ``NOT_READY``.
"""

OFFICIAL_CORPUS_ISOLATED = False
