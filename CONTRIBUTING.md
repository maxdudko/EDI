# Developing EDI

Plan Phase 0 is not complete. These commands cover package setup and the P0-02 engineering checks. Sandbox qualification, provider selection, and evaluation readiness are later work.

The package supports Python 3.12 or newer. This repository pins the development interpreter to 3.14 in `.python-version`. `uv.lock` is the dependency lock. The runtime dependency is Pydantic, used for the domain contracts. Ruff, mypy, pytest, and detect-secrets are in the `dev` group.

No API key, config file, or model-provider call is required for these checks.

## Setup

From a clean checkout, with [uv](https://docs.astral.sh/uv/) installed:

```bash
uv sync
uv run edi --help
```

`uv sync` creates `.venv` from the lock, installs the package in editable mode, and installs the dev group. A second clean directory that runs `uv sync` against the same lock resolves the same versions.

`config/edi.example.toml` is a nonsecret example. The `edi` command does not read it.

## Checks

```bash
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
uv lock --check
uv run detect-secrets scan --exclude-files 'tests/fixtures/secret_scan/dummy_secret\.txt' --exclude-lines '"(?:content_hash|[A-Za-z0-9_]*digest)"\s*:\s*"[0-9a-fA-F]{64}"'
```

`uv run pytest` collects `tests/unit` and `tests/integration`. A failing test exits non-zero. CI runs the same commands from a frozen lock.

## Exclusion policy

Ruff and mypy check `src/` and `tests/`. Ruff does not check `.venv`, `dist`, `build`, `migrations`, `fixtures`, or `docs`. Pytest does not collect `tests/evaluation_protocol`. That directory is the protected holdout location.

The repository secret scan excludes only `tests/fixtures/secret_scan/dummy_secret.txt`, the synthetic canary, and lines whose value is a 64-character hex `content_hash` or `*digest`. Those are recorded digests, not credentials. There is no baseline file.

`.gitignore` covers accidental local databases, repository-root runtime outputs (`artifacts/`, `experiments/`, `reports/`, `backups/`), and credential files. User data still belongs under `~/.local/share/edi/`.
