# Developing EDI

Plan Phase 0 is not complete. These commands cover the P0-01 package bootstrap only. Lint, a type checker, pytest, secret scanning, and CI are a later slice.

The package supports Python 3.12 or newer. This repository pins the development interpreter to 3.14 in `.python-version`. `uv.lock` is the dependency lock. The Phase 0 package has no third-party runtime dependencies.

No API key, config file, or network call is required for the smoke test.

## Setup

From a clean checkout, with [uv](https://docs.astral.sh/uv/) installed:

```bash
uv sync
uv run edi --help
uv run python -m unittest discover -s tests/unit -t .
```

`uv sync` creates `.venv` from the lock and installs the package in editable mode. A second clean directory that runs `uv sync` against the same lock resolves the same versions. `tests/unit` is a package so unittest can discover it from the repository root.

`config/edi.example.toml` is a nonsecret example. The `edi` command does not read it.
