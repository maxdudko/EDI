"""Host-owned SQLite connection for the activation spike.

Pointer changes go through ``activate``. That function checks a passing report
and a separate unconsumed approval, then requires the version to belong to the
skill. It does not store or consume the approval. That remains the promotion
controller. ``assign_pointer`` is not a public operation.
"""
