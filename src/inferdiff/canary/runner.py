"""Doctor probe orchestrator, wire health grading, and terminal renderer."""

from __future__ import annotations

import datetime
import json
import math
from pathlib import Path
from typing import List, Mapping, Optional, Sequence, Tuple

from .. import __version__
from .._urls import gemini_request_url, validate_socket_timeout
from ..anthropic import ANTHROPIC_VERSION
from ..recorder import validate_and_merge_headers
from ..redact import extract_header_secret_values, extract_url_secret_values, scrub_report_data
from ..schema import EXIT_OK, EXIT_SEMANTIC_REGRESSION, EXIT_SILENT_PROTOCOL_BREACH, EXIT_USAGE_OR_IO_ERROR
from .discovery import (
    _doctor_headers,
    _gemini_headers,
    _get_json,
    _pick_preferred_model,
    _report_url,
    _resolve_anthropic_urls,
    _resolve_gemini_target,
    resolve_api_key,
    resolve_endpoints_and_model,
    select_doctor_probes,
)
from .models import DoctorReport, ProbeResult, _clean_display
from .probes_contracts import _run_c1, _run_c2, _run_c3, _run_c4, _run_c5
from .probes_streaming import _run_c6, _run_c7, _run_c8
from .probes_vendor import _run_c9, _run_c10

_PROBE_RUNNERS = {
    "C1": _run_c1,
    "C2": _run_c2,
    "C3": _run_c3,
    "C4": _run_c4,
    "C5": _run_c5,
    "C6": _run_c6,
    "C7": _run_c7,
    "C8": _run_c8,
}


def compute_wire_grade(results: List[ProbeResult], *, strict: bool = False) -> Tuple[str, int, int, int, int]:
    """Return (grade, exit_code, p0_count, warning_count, error_count)."""
    p0_fails = [r for r in results if r.status == "FAIL"]
    errors = [r for r in results if r.status == "ERROR"]
    p1_warns = [r for r in results if r.status == "WARN" and r.severity == "P1"]
    p2_warns = [r for r in results if r.status == "WARN" and r.severity == "P2"]
    skips = [r for r in results if r.status == "SKIP"]
    warn_total = len(p1_warns) + len(p2_warns)

    if p0_fails:
        return "F", EXIT_SILENT_PROTOCOL_BREACH, len(p0_fails), warn_total, len(errors)
    if errors:
        return "F", EXIT_USAGE_OR_IO_ERROR, 0, warn_total, len(errors)
    if len(p1_warns) >= 2:
        grade = "C"
    elif len(p1_warns) == 1:
        grade = "B"
    elif len(p2_warns) >= 1 or len(skips) >= 1:
        # Inconclusive/skipped checks or P2 advisory warnings cannot earn A+
        grade = "A"
    else:
        grade = "A+"

    rc = EXIT_SEMANTIC_REGRESSION if (strict and len(p1_warns) >= 1) else EXIT_OK
    return grade, rc, 0, warn_total, 0


def run_doctor(
    *,
    base_url: str,
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    headers: Optional[Mapping[str, str]] = None,
    profile: str = "quick",
    timeout: float = 60.0,
    save_dir: Optional[str] = None,
    strict: bool = False,
    only: Optional[Sequence[str]] = None,
    protocol: Optional[str] = None,
    anthropic_version: Optional[str] = None,
) -> DoctorReport:
    """Execute selected live canaries across the requested streaming protocols."""
    probes = select_doctor_probes(profile, only, protocol=protocol, anthropic_version=anthropic_version)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("--timeout must be a finite number greater than zero.")
    validate_socket_timeout(timeout)
    extra_headers = validate_and_merge_headers({}, headers)
    key = resolve_api_key(api_key)
    url_secrets = extract_url_secret_values(base_url)
    request_base_url = base_url
    all_secrets = url_secrets + extract_header_secret_values(extra_headers, min_length=1)
    if key:
        all_secrets.append(key)
    if "C10" in probes:
        request_base_url, query_key = gemini_request_url(base_url)
        gemini_headers = _gemini_headers(extra_headers, key, query_key)
        all_secrets.extend(extract_header_secret_values(gemini_headers, min_length=1))
        gemini_url, gemini_model = _resolve_gemini_target(request_base_url, model, gemini_headers, timeout)
    if "C9" in probes:
        messages_url, models_url = _resolve_anthropic_urls(request_base_url)
        messages_headers = _doctor_headers(extra_headers, key, anthropic=True)
        if anthropic_version is not None or not any(name.lower() == "anthropic-version" for name in messages_headers):
            messages_headers = validate_and_merge_headers(messages_headers, {
                "anthropic-version": anthropic_version.strip() if anthropic_version else ANTHROPIC_VERSION,
            })
        messages_secrets = extract_header_secret_values(messages_headers, min_length=1) + url_secrets
        all_secrets.extend(messages_secrets)

    if any(pid in _PROBE_RUNNERS for pid in probes):
        req_headers = _doctor_headers(extra_headers, key)
        all_secrets.extend(extract_header_secret_values(req_headers, min_length=1))
        chat_url, responses_url, dialect, resolved_model = resolve_endpoints_and_model(
            request_base_url, model=model, headers=req_headers, timeout=timeout,
            known_secrets=extract_header_secret_values(req_headers),
        )
        messages_model = (model or "").strip() or resolved_model
    elif "C9" in probes:
        chat_url, dialect = messages_url, "anthropic-messages"
        messages_model = (model or "").strip()
        if not messages_model:
            _, models = _get_json(models_url, messages_headers, min(timeout, 15.0))
            data = models.get("data") if models else None
            ids = [entry["id"] for entry in data if isinstance(entry, dict)
                   and isinstance(entry.get("id"), str) and entry["id"]] if isinstance(data, list) else []
            # Some relays don't expose model discovery. Send the probe so an absent Messages route still skips.
            messages_model = _pick_preferred_model(ids) or "inferdiff-probe"
        resolved_model = messages_model
    else:
        chat_url, dialect, resolved_model = gemini_url, "gemini-sse", gemini_model

    if save_dir == "":
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_dir: Optional[Path] = Path(".inferdiff-doctor") / ts
    elif save_dir is None:
        out_dir = None
    else:
        out_dir = Path(save_dir)

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)

    results: List[ProbeResult] = []
    for pid in probes:
        if pid == "C9":
            res = _run_c9(messages_url, messages_model, messages_headers, timeout, out_dir, messages_secrets)
        elif pid == "C10":
            res = _run_c10(gemini_url, gemini_headers, timeout, out_dir, all_secrets)
        else:
            runner = _PROBE_RUNNERS[pid]
            res = runner(chat_url, responses_url, dialect, resolved_model, req_headers, timeout, out_dir, profile, all_secrets)
        results.append(res)

    grade, rc, p0_count, warn_count, err_count = compute_wire_grade(results, strict=strict)
    known_toks = [r.tokens_used for r in results if r.tokens_used is not None]
    total_tokens = sum(known_toks) if known_toks else None

    report = DoctorReport(
        target_url=_report_url(base_url, all_secrets),
        chat_url=_report_url(chat_url, all_secrets),
        dialect=dialect,
        model=_clean_display(resolved_model, all_secrets, 128),
        profile=profile,
        grade=grade,
        exit_code=rc,
        p0_count=p0_count,
        warning_count=warn_count,
        error_count=err_count,
        total_tokens=total_tokens,
        save_dir=str(out_dir) if out_dir is not None else None,
        results=results,
    )
    if out_dir is not None:
        (out_dir / "doctor_summary.json").write_text(
            json.dumps(scrub_report_data(report.to_dict(), all_secrets), ensure_ascii=True, indent=2,
                       allow_nan=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    return report


def render_doctor_terminal(report: DoctorReport, *, no_color: bool = False) -> str:
    """Render the compact terminal Wire Health Scorecard."""
    import sys

    use_color = False
    if not no_color:
        try:
            use_color = sys.stdout.isatty()
        except Exception:
            use_color = False

    def _c(txt: str, code: str) -> str:
        return f"\033[{code}m{txt}\033[0m" if use_color else txt

    sep = "-" * 102
    lines = [
        _c(
            f"inferdiff doctor v{__version__} | target: {_clean_display(report.target_url)} | model: {_clean_display(report.model)} | profile: {report.profile}",
            "1",
        ),
        sep,
    ]
    badge_color = {"PASS": "32", "WARN": "33", "FAIL": "31", "ERROR": "31", "SKIP": "36"}
    for r in report.results:
        b = _c(f"[{r.status}]", badge_color.get(r.status, "0"))
        label = f"{r.probe_id} {r.code}".ljust(34)
        lines.append(f"{b} {label} {_clean_display(r.summary)} ({r.duration_ms:.0f} ms)")
    lines.append(sep)

    tok_str = f"{report.total_tokens:,} tokens" if report.total_tokens is not None else "unknown tokens"
    grade_col = "31" if report.grade == "F" else ("33" if report.warning_count > 0 else "32")
    lines.append(
        _c(
            f"Wire Health Grade: {report.grade} ({report.p0_count} P0 Breaches, {report.error_count} Errors, {report.warning_count} P1/P2 Warnings) | Cost: {tok_str} | Exit: {report.exit_code}",
            grade_col,
        )
    )
    if report.save_dir:
        saved_count = sum(len(r.trace_paths) for r in report.results)
        lines.append(
            f"Saved {saved_count} sanitized traces to {report.save_dir} (run `inferdiff export <trace>` for <=25-line Issue)"
        )
    return "\n".join(lines) + "\n"
