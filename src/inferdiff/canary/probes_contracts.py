"""OpenAI-compatible tool, reasoning, budget, usage, and index canary probes (C1-C5)."""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from ..detectors import D1, D2, D3, D4, audit_trace
from ..recorder import RecorderError, record_stream
from ..schema import is_strict_int
from .models import PROBE_CATALOG, ProbeResult, _clean_display
from .wire import (
    _build_chat_body,
    _c4_large_tool_schema,
    _doc_tokens,
    _extract_wire_metadata,
    _has_inband_error,
    _inspect_raw_c5_wire,
    _is_thinking_starved,
    _save_path,
    _with_thinking_disabled,
)


def _call_record_stream(*args, **kwargs):
    canary_pkg = sys.modules.get("inferdiff.canary")
    fn = getattr(canary_pkg, "record_stream", record_stream) if canary_pkg is not None else record_stream
    return fn(*args, **kwargs)


def _run_c1(
    chat_url: str,
    responses_url: Optional[str],
    dialect: str,
    model: str,
    headers: Dict[str, str],
    timeout: float,
    save_dir: Optional[Path],
    profile: str,
    secrets_list: Sequence[str],
) -> ProbeResult:
    code, sev, ref = PROBE_CATALOG["C1"]
    tools = [
        {
            "type": "function",
            "function": {
                "name": "write_config",
                "description": "Write detailed service configuration JSON.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "service_name": {"type": "string"},
                        "description": {"type": "string"},
                        "endpoints": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["service_name", "description", "endpoints"],
                },
            },
        }
    ]
    msgs = [
        {
            "role": "user",
            "content": "Call write_config with a 150-character description and 4 endpoint URLs.",
        }
    ]
    body = _build_chat_body(
        dialect,
        model,
        msgs,
        max_tokens=28,
        temperature=0.0,
        seed=42,
        tools=tools,
        tool_choice={"type": "function", "function": {"name": "write_config"}} if dialect != "ollama-ndjson" else None,
    )
    out_p = _save_path(save_dir, "c1_tool_call_budget_clip.trace.jsonl")
    t0 = time.monotonic()
    try:
        doc = _call_record_stream(url=chat_url, request_body=body, out_path=out_p, headers=headers, dialect=dialect, label="doctor-C1", timeout=timeout)
    except RecorderError as exc:
        if ("HTTP 400" in str(exc) or "HTTP 422" in str(exc)) and dialect != "ollama-ndjson":
            body["tool_choice"] = "auto"
            try:
                doc = _call_record_stream(url=chat_url, request_body=body, out_path=out_p, headers=headers, dialect=dialect, label="doctor-C1", timeout=timeout)
            except RecorderError as exc2:
                if "HTTP 400" in str(exc2) or "HTTP 422" in str(exc2):
                    return ProbeResult("C1", code, sev, "SKIP", _clean_display(f"tool calling rejected by endpoint ({exc2})", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)
                return ProbeResult("C1", code, sev, "ERROR", _clean_display(f"transport/HTTP error: {exc2}", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)
        elif ("HTTP 400" in str(exc) or "HTTP 422" in str(exc)) and dialect == "ollama-ndjson":
            return ProbeResult("C1", code, sev, "SKIP", _clean_display(f"tool calling rejected by endpoint ({exc})", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)
        else:
            return ProbeResult("C1", code, sev, "ERROR", _clean_display(f"transport/HTTP error: {exc}", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)

    dur = doc.summary.timing.get("total_ms") or ((time.monotonic() - t0) * 1000)
    findings = audit_trace(doc)
    d_ids = {f.detector_id for f in findings}
    asm = doc.summary.assembled
    tpaths = [str(out_p)] if out_p else []
    docs = [doc]
    total_frames = doc.summary.total_frames
    tot_tok = _doc_tokens(doc)

    # Default-thinking models (e.g. Qwen3 without --reasoning-budget 0) can exhaust the 28-tok cap
    # inside <think> before emitting tool calls; retry once with thinking disabled if supported.
    if (not _has_inband_error(doc)) and (D1 not in d_ids) and (D4 not in d_ids) and _is_thinking_starved(doc):
        nt_body = _with_thinking_disabled(body, dialect)
        try:
            doc_nt = _call_record_stream(url=chat_url, request_body=nt_body, out_path=out_p, headers=headers, dialect=dialect, label="doctor-C1", timeout=timeout)
            dur += doc_nt.summary.timing.get("total_ms") or 0.0
            total_frames += doc_nt.summary.total_frames
            nt_tok = _doc_tokens(doc_nt)
            if nt_tok is not None:
                tot_tok = (tot_tok or 0) + nt_tok
            doc = doc_nt
            docs = [doc_nt]
            findings = audit_trace(doc)
            d_ids = {f.detector_id for f in findings}
            asm = doc.summary.assembled
        except RecorderError:
            pass  # Endpoint rejected extension field (e.g. HTTP 400); preserve original trace/SKIP

    if _has_inband_error(doc):
        return ProbeResult("C1", code, "P0", "FAIL", "HTTP 200 returned an in-band error event", dur, total_frames, tot_tok, ref, tpaths, findings, docs)

    if D1 in d_ids or D4 in d_ids:
        return ProbeResult("C1", code, "P0", "FAIL", _clean_display(findings[0].message, secrets_list), dur, total_frames, tot_tok, ref, tpaths, findings, docs)

    # Optional /v1/responses cross-check in `full` profile (non-fatal if 404/405/501)
    if profile == "full" and responses_url and dialect == "openai-chat":
        resp_body = {
            "model": model,
            "stream": True,
            "temperature": 0.0,
            "seed": 42,
            "max_output_tokens": 28,
            "tools": [
                {
                    "type": "function",
                    "name": "write_config",
                    "description": "Write detailed service configuration JSON.",
                    "parameters": tools[0]["function"]["parameters"],
                }
            ],
            "input": msgs[0]["content"],
        }
        out_r = _save_path(save_dir, "c1_responses_tool_clip.trace.jsonl")
        try:
            doc_r = _call_record_stream(url=responses_url, request_body=resp_body, out_path=out_r, headers=headers, dialect="openai-responses", label="doctor-C1-responses", timeout=timeout)
            r_findings = audit_trace(doc_r)
            r_ids = {f.detector_id for f in r_findings}
            dur += doc_r.summary.timing.get("total_ms") or 0.0
            total_frames += doc_r.summary.total_frames
            rt = _doc_tokens(doc_r)
            if rt is not None:
                tot_tok = (tot_tok or 0) + rt

            # If thinking consumed the /v1/responses 28-tok cap before emitting tool calls, retry once
            # with reasoning.effort="none" (falling back to a 192-tok micro-budget on HTTP 400/422).
            if (not _has_inband_error(doc_r)) and (D1 not in r_ids) and (D4 not in r_ids) and _is_thinking_starved(doc_r):
                retry_candidates = [
                    _with_thinking_disabled(resp_body, "openai-responses"),
                    dict(resp_body, max_output_tokens=192),
                ]
                for cand_body in retry_candidates:
                    try:
                        doc_r2 = _call_record_stream(url=responses_url, request_body=cand_body, out_path=out_r, headers=headers, dialect="openai-responses", label="doctor-C1-responses", timeout=timeout)
                        dur += doc_r2.summary.timing.get("total_ms") or 0.0
                        total_frames += doc_r2.summary.total_frames
                        rt2 = _doc_tokens(doc_r2)
                        if rt2 is not None:
                            tot_tok = (tot_tok or 0) + rt2
                        doc_r = doc_r2
                        r_findings = audit_trace(doc_r)
                        r_ids = {f.detector_id for f in r_findings}
                        break
                    except RecorderError as rexc:
                        if "HTTP 400" in str(rexc) or "HTTP 422" in str(rexc):
                            continue
                        break

            docs.append(doc_r)
            if out_r:
                tpaths.append(str(out_r))
            findings.extend(r_findings)
            if _has_inband_error(doc_r) or D1 in r_ids or D4 in r_ids:
                msg = r_findings[0].message if r_findings else "HTTP 200 /v1/responses returned in-band error"
                return ProbeResult("C1", code, "P0", "FAIL", _clean_display(f"/v1/responses breach: {msg}", secrets_list), dur, total_frames, tot_tok, ref, tpaths, findings, docs)
        except RecorderError:
            pass  # 404/405/501 or unsupported /v1/responses is expected on Chat-only servers

    tcalls = asm.get("tool_calls") or []
    if not tcalls:
        return ProbeResult(
            "C1",
            code,
            sev,
            "SKIP",
            "inconclusive: model returned plain text with 0 tool calls",
            dur,
            total_frames,
            tot_tok,
            ref,
            tpaths,
            findings,
            docs,
        )

    fr = asm.get("finish_reason", "unknown")
    st = asm.get("terminal_status", "unknown")
    if fr == "length" or st == "incomplete":
        return ProbeResult("C1", code, sev, "PASS", f'finish_reason="{fr}" honored on 28-tok tool cutoff (status={st})', dur, total_frames, tot_tok, ref, tpaths, findings, docs)
    if all(tc.get("json_valid") is True for tc in tcalls):
        return ProbeResult("C1", code, sev, "PASS", f'valid complete tool JSON within 28-tok cap (finish_reason="{fr}")', dur, total_frames, tot_tok, ref, tpaths, findings, docs)
    return ProbeResult("C1", code, "P0", "FAIL", f'incomplete tool JSON with unexpected terminal "{fr}/{st}"', dur, total_frames, tot_tok, ref, tpaths, findings, docs)


def _run_c2(
    chat_url: str,
    responses_url: Optional[str],
    dialect: str,
    model: str,
    headers: Dict[str, str],
    timeout: float,
    save_dir: Optional[Path],
    profile: str,
    secrets_list: Sequence[str],
) -> ProbeResult:
    code, sev, ref = PROBE_CATALOG["C2"]
    body = _build_chat_body(
        dialect,
        model,
        [{"role": "user", "content": "Reply with digits 42 only."}],
        max_tokens=32,
        temperature=0.0,
        seed=42,
        include_usage=(dialect != "ollama-ndjson"),
    )
    out_p = _save_path(save_dir, "c2_reasoning_starvation.trace.jsonl")
    t0 = time.monotonic()
    try:
        doc = _call_record_stream(url=chat_url, request_body=body, out_path=out_p, headers=headers, dialect=dialect, label="doctor-C2", timeout=timeout)
    except RecorderError as exc:
        if ("HTTP 400" in str(exc) or "HTTP 422" in str(exc)) and "stream_options" in body:
            body.pop("stream_options", None)
            try:
                doc = _call_record_stream(url=chat_url, request_body=body, out_path=out_p, headers=headers, dialect=dialect, label="doctor-C2", timeout=timeout)
            except RecorderError as exc2:
                return ProbeResult("C2", code, sev, "ERROR", _clean_display(f"transport/HTTP error: {exc2}", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)
        else:
            return ProbeResult("C2", code, sev, "ERROR", _clean_display(f"transport/HTTP error: {exc}", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)

    dur = doc.summary.timing.get("total_ms") or ((time.monotonic() - t0) * 1000)
    findings = audit_trace(doc)
    d_ids = {f.detector_id for f in findings}
    asm = doc.summary.assembled
    tpaths = [str(out_p)] if out_p else []

    if _has_inband_error(doc):
        return ProbeResult("C2", code, "P0", "FAIL", "HTTP 200 returned an in-band error event", dur, doc.summary.total_frames, _doc_tokens(doc), ref, tpaths, findings, [doc])

    if D4 in d_ids:
        return ProbeResult("C2", code, "P0", "FAIL", _clean_display(findings[0].message, secrets_list), dur, doc.summary.total_frames, _doc_tokens(doc), ref, tpaths, findings, [doc])

    content = (asm.get("content_text") or "").strip()
    reas = asm.get("reasoning_text") or ""
    comp = (asm.get("reported_usage") or {}).get("completion_tokens")
    fr = asm.get("finish_reason", "unknown")

    if D2 in d_ids:
        # Honest finish_reason="length" is PASS only when credible reasoning/token cap exhaustion occurred
        credible_length = fr == "length" and (bool(reas) or bool(asm.get("has_unclosed_think")) or (is_strict_int(comp) and comp >= 16))
        if credible_length:
            return ProbeResult("C2", code, sev, "PASS", 'reasoning hit 32-tok cap honestly (finish_reason="length")', dur, doc.summary.total_frames, _doc_tokens(doc), ref, tpaths, findings, [doc])
        return ProbeResult("C2", code, "P0", "FAIL", _clean_display(findings[0].message, secrets_list), dur, doc.summary.total_frames, _doc_tokens(doc), ref, tpaths, findings, [doc])

    if not content:
        return ProbeResult("C2", code, "P1", "WARN", f'empty content without credible length cutoff (finish_reason="{fr}")', dur, doc.summary.total_frames, _doc_tokens(doc), ref, tpaths, findings, [doc])

    return ProbeResult(
        "C2",
        code,
        sev,
        "PASS",
        f'non-empty content ({len(content)} chars), no ghost budget leak',
        dur,
        doc.summary.total_frames,
        _doc_tokens(doc),
        ref,
        tpaths,
        findings,
        [doc],
    )


def _run_c3(
    chat_url: str,
    responses_url: Optional[str],
    dialect: str,
    model: str,
    headers: Dict[str, str],
    timeout: float,
    save_dir: Optional[Path],
    profile: str,
    secrets_list: Sequence[str],
) -> ProbeResult:
    code, sev, ref = PROBE_CATALOG["C3"]
    body = _build_chat_body(
        dialect,
        model,
        [{"role": "user", "content": "Count upwards from 1 separated by spaces."}],
        max_tokens=96,
        temperature=0.0,
        seed=42,
        ignore_eos=True,
        stop=[],
        include_usage=(dialect != "ollama-ndjson"),
    )
    out_p = _save_path(save_dir, "c3_fixed_budget_honor.trace.jsonl")
    t0 = time.monotonic()
    try:
        doc = _call_record_stream(url=chat_url, request_body=body, out_path=out_p, headers=headers, dialect=dialect, label="doctor-C3", timeout=timeout)
    except RecorderError as exc:
        if "HTTP 400" in str(exc) or "HTTP 422" in str(exc):
            return ProbeResult("C3", code, sev, "SKIP", "endpoint rejected ignore_eos (HTTP 400/422)", (time.monotonic() - t0) * 1000, 0, None, ref)
        return ProbeResult("C3", code, sev, "ERROR", _clean_display(f"transport/HTTP error: {exc}", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)

    dur = doc.summary.timing.get("total_ms") or ((time.monotonic() - t0) * 1000)
    findings = audit_trace(doc)
    d_ids = {f.detector_id for f in findings}
    tpaths = [str(out_p)] if out_p else []

    if _has_inband_error(doc) or D4 in d_ids:
        msg = findings[0].message if findings else "HTTP 200 returned an in-band error event"
        return ProbeResult("C3", code, "P0", "FAIL", _clean_display(msg, secrets_list), dur, doc.summary.total_frames, _doc_tokens(doc), ref, tpaths, findings, [doc])

    comp = (doc.summary.assembled.get("reported_usage") or {}).get("completion_tokens")
    if not is_strict_int(comp):
        return ProbeResult("C3", code, "P1", "WARN", "server omitted completion_tokens on fixed-budget stream (evidence missing)", dur, doc.summary.total_frames, _doc_tokens(doc), ref, tpaths, findings, [doc])
    if D3 in d_ids or comp < 96:
        return ProbeResult("C3", code, "P1", "WARN", f"ignore_eos=true clipped to {comp}/96 tokens (D3)", dur, doc.summary.total_frames, _doc_tokens(doc), ref, tpaths, findings, [doc])
    if comp > 96:
        return ProbeResult("C3", code, "P1", "WARN", f"fixed budget exceeded ({comp}/96 completion_tokens)", dur, doc.summary.total_frames, _doc_tokens(doc), ref, tpaths, findings, [doc])
    return ProbeResult("C3", code, sev, "PASS", "fixed budget honored (96/96 completion_tokens)", dur, doc.summary.total_frames, _doc_tokens(doc), ref, tpaths, findings, [doc])


def _run_c4(
    chat_url: str,
    responses_url: Optional[str],
    dialect: str,
    model: str,
    headers: Dict[str, str],
    timeout: float,
    save_dir: Optional[Path],
    profile: str,
    secrets_list: Sequence[str],
) -> ProbeResult:
    code, sev, ref = PROBE_CATALOG["C4"]
    msgs = [{"role": "user", "content": "Reply OK."}]
    body_a = _build_chat_body(dialect, model, msgs, max_tokens=16, temperature=0.0, include_usage=(dialect != "ollama-ndjson"))
    body_b = _build_chat_body(dialect, model, msgs, max_tokens=16, temperature=0.0, tools=_c4_large_tool_schema(), include_usage=(dialect != "ollama-ndjson"))

    out_a = _save_path(save_dir, "c4a_usage_no_tools.trace.jsonl")
    out_b = _save_path(save_dir, "c4b_usage_with_tools.trace.jsonl")
    t0 = time.monotonic()
    try:
        doc_a = _call_record_stream(url=chat_url, request_body=body_a, out_path=out_a, headers=headers, dialect=dialect, label="doctor-C4a", timeout=timeout)
        doc_b = _call_record_stream(url=chat_url, request_body=body_b, out_path=out_b, headers=headers, dialect=dialect, label="doctor-C4b", timeout=timeout)
    except RecorderError as exc:
        if "HTTP 400" in str(exc) or "HTTP 422" in str(exc):
            return ProbeResult("C4", code, "P1", "WARN", _clean_display(f"stream_options.include_usage or tools rejected ({exc})", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)
        return ProbeResult("C4", code, sev, "ERROR", _clean_display(f"transport/HTTP error: {exc}", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)

    dur = (doc_a.summary.timing.get("total_ms") or 0) + (doc_b.summary.timing.get("total_ms") or 0)
    frames = doc_a.summary.total_frames + doc_b.summary.total_frames
    tpaths = [str(p) for p in (out_a, out_b) if p]
    findings = audit_trace(doc_a) + audit_trace(doc_b)
    tok_a, tok_b = _doc_tokens(doc_a), _doc_tokens(doc_b)
    tot_tok = (tok_a or 0) + (tok_b or 0) if (tok_a is not None or tok_b is not None) else None

    if _has_inband_error(doc_a) or _has_inband_error(doc_b) or any(f.detector_id == D4 for f in findings):
        msg = findings[0].message if findings else "HTTP 200 returned an in-band error event"
        return ProbeResult("C4", code, "P0", "FAIL", _clean_display(msg, secrets_list), dur, frames, tot_tok, ref, tpaths, findings, [doc_a, doc_b])

    ua = doc_a.summary.assembled.get("reported_usage") or {}
    ub = doc_b.summary.assembled.get("reported_usage") or {}
    pa, ca = ua.get("prompt_tokens"), ua.get("completion_tokens")
    pb, cb = ub.get("prompt_tokens"), ub.get("completion_tokens")
    _, _, raw_tot_a, empty_tail_a = _extract_wire_metadata(doc_a)
    _, _, raw_tot_b, empty_tail_b = _extract_wire_metadata(doc_b)

    issues: List[str] = []
    if not (is_strict_int(pa) and is_strict_int(ca)):
        issues.append("trailing usage missing (no tools)")
    else:
        if dialect == "openai-chat" and not empty_tail_a:
            issues.append("usage not on trailing empty-choices chunk (no tools)")
        if raw_tot_a is not None and raw_tot_a != pa + ca:
            issues.append(f"total_tokens mismatch on Run A ({raw_tot_a} != {pa}+{ca})")

    if not (is_strict_int(pb) and is_strict_int(cb)):
        issues.append("trailing usage missing when tools present")
    else:
        if dialect == "openai-chat" and not empty_tail_b:
            issues.append("usage not on trailing empty-choices chunk (with tools)")
        if raw_tot_b is not None and raw_tot_b != pb + cb:
            issues.append(f"total_tokens mismatch on Run B ({raw_tot_b} != {pb}+{cb})")

    if is_strict_int(pa) and is_strict_int(pb):
        delta_p = pb - pa
        if delta_p < 250:
            issues.append(f"tool schema tokens under-counted (prompt_tokens +{delta_p}, expected >=250)")

    if issues:
        return ProbeResult("C4", code, "P1", "WARN", "; ".join(issues), dur, frames, tot_tok, ref, tpaths, findings, [doc_a, doc_b])
    return ProbeResult(
        "C4",
        code,
        sev,
        "PASS",
        f"include_usage trailing empty-choices intact (prompt_tokens {pa} -> {pb}, +{pb - pa})",
        dur,
        frames,
        tot_tok,
        ref,
        tpaths,
        findings,
        [doc_a, doc_b],
    )


def _run_c5(
    chat_url: str,
    responses_url: Optional[str],
    dialect: str,
    model: str,
    headers: Dict[str, str],
    timeout: float,
    save_dir: Optional[Path],
    profile: str,
    secrets_list: Sequence[str],
) -> ProbeResult:
    code, sev, ref = PROBE_CATALOG["C5"]
    tools = [
        {
            "type": "function",
            "function": {
                "name": "get_node_status",
                "description": "Fetch live health metrics for a single cluster node.",
                "parameters": {
                    "type": "object",
                    "properties": {"node": {"type": "string"}},
                    "required": ["node"],
                },
            },
        }
    ]
    body = _build_chat_body(
        dialect,
        model,
        [{"role": "user", "content": "Call get_node_status in parallel for both 'node-a' and 'node-b' in a single turn."}],
        max_tokens=128,
        temperature=0.0,
        seed=42,
        tools=tools,
        tool_choice="required" if dialect != "ollama-ndjson" else None,
        parallel_tool_calls=True if dialect != "ollama-ndjson" else None,
        include_usage=(dialect != "ollama-ndjson"),
    )
    out_p = _save_path(save_dir, "c5_role_and_parallel_tools.trace.jsonl")
    t0 = time.monotonic()
    try:
        doc = _call_record_stream(url=chat_url, request_body=body, out_path=out_p, headers=headers, dialect=dialect, label="doctor-C5", timeout=timeout)
    except RecorderError as exc:
        if "HTTP 400" in str(exc) or "HTTP 422" in str(exc):
            if dialect != "ollama-ndjson" and body.get("tool_choice") == "required":
                body["tool_choice"] = "auto"
                try:
                    doc = _call_record_stream(url=chat_url, request_body=body, out_path=out_p, headers=headers, dialect=dialect, label="doctor-C5", timeout=timeout)
                except RecorderError as exc2:
                    if "HTTP 400" in str(exc2) or "HTTP 422" in str(exc2):
                        return ProbeResult("C5", code, sev, "SKIP", _clean_display(f"parallel tool calling unsupported ({exc2})", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)
                    return ProbeResult("C5", code, sev, "ERROR", _clean_display(f"transport/HTTP error: {exc2}", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)
            else:
                return ProbeResult("C5", code, sev, "SKIP", _clean_display(f"parallel tool calling unsupported ({exc})", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)
        else:
            return ProbeResult("C5", code, sev, "ERROR", _clean_display(f"transport/HTTP error: {exc}", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)

    dur = doc.summary.timing.get("total_ms") or ((time.monotonic() - t0) * 1000)
    total_frames = doc.summary.total_frames
    tot_tok = _doc_tokens(doc)
    findings = audit_trace(doc)
    d_ids = {f.detector_id for f in findings}
    tpaths = [str(out_p)] if out_p else []

    if (not _has_inband_error(doc)) and (D1 not in d_ids) and (D4 not in d_ids) and _is_thinking_starved(doc):
        nt_body = _with_thinking_disabled(body, dialect)
        try:
            doc_nt = _call_record_stream(url=chat_url, request_body=nt_body, out_path=out_p, headers=headers, dialect=dialect, label="doctor-C5", timeout=timeout)
            dur += doc_nt.summary.timing.get("total_ms") or 0.0
            total_frames += doc_nt.summary.total_frames
            nt_tok = _doc_tokens(doc_nt)
            if nt_tok is not None:
                tot_tok = (tot_tok or 0) + nt_tok
            doc = doc_nt
            findings = audit_trace(doc)
            d_ids = {f.detector_id for f in findings}
        except RecorderError:
            pass

    if _has_inband_error(doc):
        return ProbeResult("C5", code, "P0", "FAIL", "HTTP 200 returned an in-band error event", dur, total_frames, tot_tok, ref, tpaths, findings, [doc])

    role_ok, raw_indices, any_omitted_idx = _inspect_raw_c5_wire(doc)
    tcalls = doc.summary.assembled.get("tool_calls") or []
    merged_bad_json = any(
        (tc.get("json_valid") is False) and ("}{" in (tc.get("raw_arguments") or "").replace(" ", ""))
        for tc in tcalls
    )

    if D1 in d_ids or D4 in d_ids or merged_bad_json:
        parts = []
        if not role_ok:
            parts.append("delta.role stripped")
        if merged_bad_json:
            parts.append("parallel tools merged onto colliding idx=0")
        elif findings:
            parts.append(_clean_display(findings[0].message, secrets_list))
        return ProbeResult("C5", code, "P0", "FAIL", " + ".join(parts), dur, total_frames, tot_tok, ref, tpaths, findings, [doc])

    # Validate raw indices strictly BEFORE dialect fallback normalization
    invalid_raw_idx = any((not is_strict_int(ix)) or ix < 0 for ix in raw_indices)
    distinct_raw = sorted({ix for ix in raw_indices if is_strict_int(ix)})
    expected_seq = list(range(len(distinct_raw)))

    warns: List[str] = []
    if not role_ok:
        warns.append("initial delta.role='assistant' stripped")
    if dialect == "openai-chat" and tcalls:
        if any_omitted_idx:
            warns.append("tool_calls delta omitted raw index field")
        if invalid_raw_idx or (distinct_raw and distinct_raw != expected_seq):
            warns.append(f"non-contiguous/invalid raw tool indices {raw_indices}")

    if warns:
        return ProbeResult("C5", code, "P1", "WARN", "; ".join(warns), dur, total_frames, tot_tok, ref, tpaths, findings, [doc])

    if len(tcalls) < 2:
        return ProbeResult(
            "C5",
            code,
            sev,
            "SKIP",
            f"inconclusive: model emitted only {len(tcalls)} tool call(s) (expected 2 parallel calls)",
            dur,
            total_frames,
            tot_tok,
            ref,
            tpaths,
            findings,
            [doc],
        )

    return ProbeResult(
        "C5",
        code,
        sev,
        "PASS",
        f"initial role present, {len(tcalls)} parallel calls with contiguous raw indices {distinct_raw}",
        dur,
        total_frames,
        tot_tok,
        ref,
        tpaths,
        findings,
        [doc],
    )
