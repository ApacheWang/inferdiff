"""Provider-specific streaming canary probes for Anthropic Messages (C9) and Gemini SSE (C10)."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Dict, Optional, Sequence

from ..anthropic import inspect_anthropic_stream, record_anthropic_stream
from ..gemini import inspect_gemini_stream, record_gemini_stream
from ..recorder import RecorderError, RecorderHTTPError
from .models import C9_MAX_TOKENS, C10_MAX_OUTPUT_TOKENS, PROBE_CATALOG, ProbeResult, _clean_display
from .wire import _doc_tokens, _save_path

def _run_c9(
    url: str,
    model: str,
    headers: Dict[str, str],
    timeout: float,
    save_dir: Optional[Path],
    secrets_list: Sequence[str],
) -> ProbeResult:
    code, severity, reference = PROBE_CATALOG["C9"]
    count_prompt = "List the integers from 1 to 1000 in order, one per line. Start immediately with 1."
    body = {
        "model": model,
        "max_tokens": C9_MAX_TOKENS,
        "stream": True,
        "messages": [{"role": "user", "content": count_prompt}],
    }
    tool_body = dict(
        body,
        messages=[{"role": "user", "content": "Call record_numbers with every integer from 1 to 1000 in order."}],
        tools=[{
            "name": "record_numbers",
            "description": "Record an ordered list of numbers.",
            "eager_input_streaming": True,
            "input_schema": {
                "type": "object",
                "properties": {"numbers": {"type": "array", "items": {"type": "integer"}}},
                "required": ["numbers"],
            },
        }],
        tool_choice={"type": "tool", "name": "record_numbers"},
    )
    path = _save_path(save_dir, "c9_anthropic_stream_contract.trace.jsonl")
    started = time.monotonic()
    try:
        try:
            doc = record_anthropic_stream(url=url, request_body=tool_body, out_path=path, headers=headers,
                                          label="doctor-C9", timeout=timeout)
        except RecorderHTTPError as exc:
            if exc.status_code not in (400, 422):
                raise
            doc = record_anthropic_stream(url=url, request_body=body, out_path=path, headers=headers,
                                          label="doctor-C9", timeout=timeout)
    except RecorderError as exc:
        duration = (time.monotonic() - started) * 1000
        if isinstance(exc, RecorderHTTPError) and exc.status_code in (404, 405):
            return ProbeResult("C9", code, severity, "SKIP", f"/v1/messages is unsupported (HTTP {exc.status_code})",
                               duration, 0, None, reference)
        return ProbeResult("C9", code, severity, "ERROR", _clean_display(f"transport/HTTP error: {exc}", secrets_list),
                           duration, 0, None, reference)

    contract = inspect_anthropic_stream(doc, max_tokens=C9_MAX_TOKENS)
    if contract.violations:
        status, summary = "FAIL", _clean_display(contract.violations[0], secrets_list)
    elif contract.stop_reason != "max_tokens":
        status, summary = "SKIP", "Inconclusive: the stream stopped before there was evidence of a max_tokens cutoff."
    elif not contract.delta_types:
        status, summary = "SKIP", "Inconclusive: the stream reported max_tokens without content block deltas."
    else:
        status, summary = "PASS", "Matched message and content block lifecycle, honest max_tokens stop, and valid output usage."
    return ProbeResult(
        "C9", code, severity, status, summary,
        doc.summary.timing.get("total_ms") or (time.monotonic() - started) * 1000,
        doc.summary.total_frames, _doc_tokens(doc), reference,
        trace_paths=[str(path)] if path else [], traces=[doc],
        details={
            "stop_reason": _clean_display(contract.stop_reason, secrets_list) if contract.stop_reason else None,
            "output_tokens": contract.output_tokens,
            "max_tokens": C9_MAX_TOKENS,
            "delta_types": [_clean_display(kind, secrets_list) for kind in contract.delta_types],
            "incomplete_tool_indices": list(contract.incomplete_tool_indices),
            "violations": [_clean_display(message, secrets_list) for message in contract.violations],
        },
    )


def _run_c10(
    url: str,
    headers: Dict[str, str],
    timeout: float,
    save_dir: Optional[Path],
    secrets_list: Sequence[str],
) -> ProbeResult:
    code, severity, reference = PROBE_CATALOG["C10"]
    prompt = (
        'Write a JSON array alternating the literal strings "北" and "🌐" 1000 times. '
        "Start the array immediately. Write the literal characters and include every entry."
    )
    body = {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {"maxOutputTokens": C10_MAX_OUTPUT_TOKENS},
    }
    path = _save_path(save_dir, "c10_gemini_stream_contract.trace.jsonl")
    started = time.monotonic()
    try:
        doc = record_gemini_stream(url=url, request_body=body, out_path=path, headers=headers,
                                   label="doctor-C10", timeout=timeout, known_secrets=secrets_list)
    except RecorderError as exc:
        duration = (time.monotonic() - started) * 1000
        if isinstance(exc, RecorderHTTPError) and exc.status_code in (404, 405, 501):
            return ProbeResult("C10", code, severity, "SKIP",
                               f"Gemini streamGenerateContent is unsupported (HTTP {exc.status_code})",
                               duration, 0, None, reference)
        return ProbeResult("C10", code, severity, "ERROR", _clean_display(f"transport/HTTP error: {exc}", secrets_list),
                           duration, 0, None, reference)

    contract = inspect_gemini_stream(doc, max_tokens=C10_MAX_OUTPUT_TOKENS)
    status = "FAIL" if contract.violations else "PASS"
    summary = (contract.violations[0] if contract.violations else
               "Honest MAX_TOKENS finish, valid usage, and intact UTF-8.")
    return ProbeResult(
        "C10", code, severity, status, _clean_display(summary, secrets_list),
        doc.summary.timing.get("total_ms") or (time.monotonic() - started) * 1000,
        doc.summary.total_frames, contract.total_tokens, reference,
        trace_paths=[str(path)] if path else [], traces=[doc],
        details={
            "finish_reason": _clean_display(contract.finish_reason, secrets_list) if contract.finish_reason else None,
            "max_output_tokens": C10_MAX_OUTPUT_TOKENS,
            "prompt_tokens": contract.prompt_tokens,
            "candidate_tokens": contract.candidate_tokens,
            "thoughts_tokens": contract.thoughts_tokens,
            "total_tokens": contract.total_tokens,
            "thought_frames": contract.thought_frames,
            "violations": [_clean_display(message, secrets_list) for message in contract.violations],
        },
    )
