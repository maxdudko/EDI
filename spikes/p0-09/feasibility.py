"""Dry-run timings for 24 short sandbox jobs and one optional model call.

Pytest does not collect this file. The jobs echo a word. They are not a
candidate evaluation, and the image id is a measurement label.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from edi.evaluation.protocol import (
    EVOLUTION_WALL_CLOCK_SECONDS,
    build_protocol,
    fits_evolution_lifetime,
    protocol_digest,
)
from edi.evaluation.readiness import assess, host_evidence
from edi.model_gateway.budget import EVOLUTION_CAPS
from edi.model_gateway.smoke import SmokeKind, build_chat_request, redact

ROOT = Path(__file__).resolve().parents[2]
TRACE_PATH = ROOT / "spikes" / "p0-09" / "traces" / "feasibility.txt"
PRIOR_TRACE = ROOT / "spikes" / "p0-07" / "traces" / "openai-smoke.txt"
ENDPOINT = "https://api.openai.com/v1/chat/completions"
CLIENT_TIMEOUT_SECONDS = 30
JOBS = 24
IMAGE = "busybox:latest"
LAUNCH = (
    "--rm",
    "--network",
    "none",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--pids-limit",
    "64",
    "--memory",
    "512m",
    "--memory-swap",
    "512m",
    "--cpus",
    "2",
    "--tmpfs",
    "/input:ro,nosuid,nodev,noexec,size=64m",
    "--tmpfs",
    "/scratch:rw,nosuid,nodev,noexec,size=128m",
    "--log-driver",
    "json-file",
    "--log-opt",
    "max-size=1m",
    "--log-opt",
    "max-file=1",
)


def main() -> int:
    key = _api_key()
    try:
        text = run(key)
    except (OSError, ValueError, TypeError) as exc:
        text = f"status=error\ndetail={redact(str(exc), key)}\n"
    text = redact(text, key)
    if key and key in text:
        text = "status=blocked\nreason=redaction_failed\nkey_absent=yes\n"
    TRACE_PATH.parent.mkdir(parents=True, exist_ok=True)
    TRACE_PATH.write_text(text, encoding="utf-8")
    for line in text.splitlines():
        if line.startswith(("correctness_fits=", "protocol_change=", "status=")):
            print(line)
    return 0


def run(key: str) -> str:
    record = build_protocol(ROOT)
    digest = protocol_digest(record)
    readiness = assess(host_evidence(digest))
    image_id, job_ms, job_status = _jobs()
    prior = _prior_latencies()
    new_status, new_ms = _model_call(key, record.model.model_id)
    observed = list(prior)
    if new_ms is not None:
        observed.append(new_ms)
    per_call = round(sum(observed) / len(observed)) if observed else 0
    job_total = sum(job_ms)
    fits = (
        job_status == "measured"
        and bool(observed)
        and fits_evolution_lifetime(job_total, per_call)
    )
    # The bound adds measured echo-job time to the mean of a few model calls,
    # then multiplies that mean by the call ceiling. It omits generation,
    # packaging, validation, skill execution, retries, reporting, and cleanup.
    change = "no" if fits else "unmeasured" if job_status != "measured" else "proposed"
    lines = [
        "status=recorded",
        f"protocol_digest={digest}",
        f"readiness={readiness.status.value}",
        "readiness_reasons=" + ",".join(readiness.reasons),
        f"jobs={JOBS}",
        f"job_status={job_status}",
        f"job_completed={len(job_ms)}",
        f"job_total_ms={job_total}",
        f"image_id={image_id}",
        "image_qualified=no",
        "p007_latency_ms=" + ",".join(str(item) for item in prior),
        f"new_call={new_status}",
        f"new_call_latency_ms={'' if new_ms is None else new_ms}",
        f"per_call_ms={per_call}",
        f"evolution_calls={EVOLUTION_CAPS.calls}",
        f"lifetime_ms={EVOLUTION_WALL_CLOCK_SECONDS * 1000}",
        f"correctness_bound_ms={job_total + per_call * EVOLUTION_CAPS.calls}",
        f"correctness_fits={'yes' if fits else 'no'}",
        f"protocol_change={change}",
        "key_absent=yes",
        "",
    ]
    lines.extend(f"job_ms={item}" for item in job_ms)
    if job_ms:
        lines.append("")
    return "\n".join(lines) + "\n"


def _jobs() -> tuple[str, list[int], str]:
    if subprocess.run(
        ["docker", "version"], check=False, capture_output=True
    ).returncode:
        return "", [], "docker_absent"
    inspected = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", IMAGE],
        check=False,
        capture_output=True,
        text=True,
    )
    image_id = inspected.stdout.strip() if inspected.returncode == 0 else ""
    timings: list[int] = []
    for index in range(1, JOBS + 1):
        name = f"edi-p0-09-{index:02d}"
        subprocess.run(["docker", "rm", "-f", name], check=False, capture_output=True)
        started = time.perf_counter()
        completed = subprocess.run(
            [
                "timeout",
                "-k",
                "5",
                "20",
                "docker",
                "run",
                *LAUNCH,
                "--name",
                name,
                IMAGE,
                "echo",
                "ready",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        elapsed = int((time.perf_counter() - started) * 1000)
        if completed.returncode != 0 or completed.stdout.strip() != "ready":
            return image_id, timings, "job_failed"
        timings.append(elapsed)
    return image_id, timings, "measured"


def _model_call(key: str, model_id: str) -> tuple[str, int | None]:
    if key == "":
        return "not_sent", None
    payload = build_chat_request(
        SmokeKind.generation,
        "Reply with the single word ready.",
        model_id,
        reasoning_effort="none",
    )
    request = urllib.request.Request(
        ENDPOINT,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(
            request, timeout=CLIENT_TIMEOUT_SECONDS
        ) as response:
            response.read()
            if int(response.status) != 200:
                return "failed", None
    except TimeoutError:
        return "timeout", None
    except urllib.error.HTTPError:
        return "failed", None
    except urllib.error.URLError:
        return "failed", None
    return "measured", int((time.perf_counter() - started) * 1000)


def _prior_latencies() -> list[int]:
    values: list[int] = []
    for line in PRIOR_TRACE.read_text(encoding="utf-8").splitlines():
        if (
            line.startswith("latency_ms=")
            and line.removeprefix("latency_ms=").isdigit()
        ):
            values.append(int(line.removeprefix("latency_ms=")))
    return values


def _api_key() -> str:
    existing = os.environ.get("OPENAI_API_KEY", "")
    if existing != "":
        return existing
    path = ROOT / ".env"
    if not path.is_file():
        return ""
    for line in path.read_text(encoding="utf-8").splitlines():
        raw = line.strip().removeprefix("export ")
        if not raw.startswith("OPENAI_API_KEY="):
            continue
        value = raw.split("=", 1)[1].strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            return value[1:-1]
        return value
    return ""


if __name__ == "__main__":
    raise SystemExit(main())
