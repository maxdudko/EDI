# Developing EDI

These commands cover package setup and the P0-02 engineering checks. Plan Phase 0 code, contracts, and spikes are in this repository. Host sandbox qualification and the official holdout are not closed.

The package supports Python 3.12 or newer. This repository pins the development interpreter to 3.14 in `.python-version`. `uv.lock` is the dependency lock. The runtime dependency is Pydantic, used for the domain contracts. Ruff, mypy, pytest, and detect-secrets are in the `dev` group.

No API key, config file, or model-provider call is required for these checks.

## Setup

From a clean checkout, with [uv](https://docs.astral.sh/uv/) installed:

```bash
uv sync
uv run edi --help
```

`uv sync` creates `.venv` from the lock, installs the package in editable mode, and installs the dev group. A second clean directory that runs `uv sync` against the same lock resolves the same versions.

`config/edi.example.toml` is a nonsecret example. `edi --help` does not read it. `edi identity` writes a separate `config.json`.

## Local instance

`edi identity` creates the local instance. The default state directory is `$XDG_DATA_HOME/edi`, or `~/.local/share/edi` when `XDG_DATA_HOME` is unset. The default config directory is `$XDG_CONFIG_HOME/edi`, or `~/.config/edi`. `EDI_STATE_DIR` and `EDI_CONFIG_DIR` select those two directories.

The instance id is written once. A later change to the model provider or model id keeps that id.

Checks still need no API key. A local BYOK value belongs in `provider.secret` inside the state directory, mode `0600`:

```bash
install -m 600 "$KEY_FILE" "${EDI_STATE_DIR:-$HOME/.local/share/edi}/provider.secret"
```

`edi identity` prints `secret: present`, `secret: absent`, or `secret: unreadable`. It does not accept the value as an argument and it does not print the file. Installing the file does not qualify a provider. A sandbox child receives `PATH` only, and only when that value does not carry a provider credential.

## Checks

```bash
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
uv lock --check
uv run detect-secrets scan --exclude-files 'tests/fixtures/secret_scan/dummy_secret\.txt' --exclude-lines '"(?:content_hash|[A-Za-z0-9_]*digest)"\s*:\s*"[0-9a-fA-F]{64}"' --exclude-lines '^(?:active_digest|digest|manual digest reused) = "[0-9a-fA-F]{64}"$' --exclude-lines '^secret(?:: | = ")(?:absent|present|unreadable)"?$' --exclude-lines '"decision":"[0-9a-fA-F]{64}"'
```

`uv run pytest` collects `tests/unit` and `tests/integration`. A failing test exits non-zero. CI runs the same commands from a frozen lock, including the secret scan.

## Exclusion policy

Ruff and mypy check `src/` and `tests/`. Ruff does not check `.venv`, `dist`, `build`, `migrations`, `fixtures`, or `docs`. Pytest does not collect `tests/evaluation_protocol`. That directory is the protected holdout location.

The repository secret scan excludes only `tests/fixtures/secret_scan/dummy_secret.txt`, the synthetic canary, lines whose value is a 64-character hex `content_hash`, `*digest`, `active_digest`, `digest`, or `manual digest reused`, a 64-character hex `decision` in an audit record, and the status lines `secret: absent`, `secret: present`, and `secret: unreadable`. Those are recorded digests and setup statuses, not credentials. There is no baseline file.

`.gitignore` covers accidental local databases, repository-root runtime outputs (`artifacts/`, `experiments/`, `reports/`, `backups/`), and credential files. User data still belongs under `~/.local/share/edi/`.
