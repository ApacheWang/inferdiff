"""Streaming UTF-8 integrity, fake-SSE burst, and backend pool drift probes (C6-C8)."""

from __future__ import annotations

import secrets
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from ..detectors import D4, audit_trace
from ..recorder import RecorderError, record_stream
from ..schema import is_strict_int
from .models import (
    C6_TARGET_TEXT,
    C6_TRAILING_EMOJI,
    PROBE_CATALOG,
    ProbeResult,
    _clean_display,
)
from .wire import (
    _build_chat_body,
    _doc_tokens,
    _extract_wire_metadata,
    _has_inband_error,
    _is_thinking_starved,
    _save_path,
    _with_thinking_disabled,
)


def _call_record_stream(*args, **kwargs):
    canary_pkg = sys.modules.get("inferdiff.canary")
    fn = getattr(canary_pkg, "record_stream", record_stream) if canary_pkg is not None else record_stream
    return fn(*args, **kwargs)


def _run_c6(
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
    code, sev, ref = PROBE_CATALOG["C6"]
    body = _build_chat_body(
        dialect,
        model,
        [{"role": "user", "content": f"原样逐字复述，不要解释：{C6_TARGET_TEXT}"}],
        max_tokens=48,
        temperature=0.0,
        seed=42,
    )
    out_p = _save_path(save_dir, "c6_utf8_multibyte_integrity.trace.jsonl")
    t0 = time.monotonic()
    try:
        doc = _call_record_stream(url=chat_url, request_body=body, out_path=out_p, headers=headers, dialect=dialect, label="doctor-C6", timeout=timeout)
    except RecorderError as exc:
        return ProbeResult("C6", code, sev, "ERROR", _clean_display(f"transport/HTTP error: {exc}", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)

    dur = doc.summary.timing.get("total_ms") or ((time.monotonic() - t0) * 1000)
    total_frames = doc.summary.total_frames
    tot_tok = _doc_tokens(doc)
    findings = audit_trace(doc)
    d_ids = {f.detector_id for f in findings}
    tpaths = [str(out_p)] if out_p else []

    if (not _has_inband_error(doc)) and (D4 not in d_ids) and _is_thinking_starved(doc):
        nt_body = _with_thinking_disabled(body, dialect)
        try:
            doc_nt = _call_record_stream(url=chat_url, request_body=nt_body, out_path=out_p, headers=headers, dialect=dialect, label="doctor-C6", timeout=timeout)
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
        return ProbeResult("C6", code, "P0", "FAIL", "HTTP 200 returned an in-band error event", dur, total_frames, tot_tok, ref, tpaths, findings, [doc])

    content = doc.summary.assembled.get("content_text") or ""
    has_fffd_frame = any(
        "\ufffd" in ((f.norm or {}).get("text_delta") or "") or "\ufffd" in ((f.norm or {}).get("reasoning_delta") or "")
        for f in doc.frames
    )
    has_bad_utf8 = any(f.parse_error == "invalid_utf8" for f in doc.frames)
    has_fffd_text = "\ufffd" in content or "\ufffd" in (doc.summary.assembled.get("reasoning_text") or "")
    swallowed_tail = (
        ("🔥" in content or "🚀" in content)
        and (C6_TRAILING_EMOJI not in content)
        and (doc.summary.assembled.get("finish_reason") == "stop")
    )

    if D4 in d_ids or has_fffd_frame or has_fffd_text or has_bad_utf8 or swallowed_tail:
        reasons = []
        if has_fffd_frame or has_fffd_text:
            reasons.append("U+FFFD replacement char detected in UTF-8 stream")
        if has_bad_utf8:
            reasons.append("invalid UTF-8 wire bytes")
        if swallowed_tail:
            reasons.append("trailing 4-byte emoji swallowed before finish_reason=stop")
        if D4 in d_ids and not reasons:
            reasons.append(_clean_display(findings[0].message, secrets_list))
        return ProbeResult("C6", code, "P0", "FAIL", "; ".join(reasons), dur, total_frames, tot_tok, ref, tpaths, findings, [doc])

    # Require actual multilingual + 4-byte emoji echo to claim PASS (ASCII-only output is inconclusive)
    has_multibyte = ("吞吐量" in content or "Δ" in content) and (C6_TRAILING_EMOJI in content)
    if not has_multibyte:
        return ProbeResult(
            "C6",
            code,
            sev,
            "SKIP",
            "inconclusive: output did not echo CJK + trailing 4-byte emoji target",
            dur,
            total_frames,
            tot_tok,
            ref,
            tpaths,
            findings,
            [doc],
        )

    return ProbeResult(
        "C6",
        code,
        sev,
        "PASS",
        f"0 U+FFFD across {doc.summary.total_frames} frames, CJK & trailing 4-byte emoji intact",
        dur,
        total_frames,
        tot_tok,
        ref,
        tpaths,
        findings,
        [doc],
    )


def _run_c7(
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
    code, sev, ref = PROBE_CATALOG["C7"]
    body = _build_chat_body(
        dialect,
        model,
        [{"role": "user", "content": "Output integers 01 through 25 separated by commas on one line, nothing else."}],
        max_tokens=90,
        temperature=0.0,
        seed=42,
    )
    out_p = _save_path(save_dir, "c7_fake_streaming_buffer.trace.jsonl")
    t0 = time.monotonic()
    try:
        doc = _call_record_stream(url=chat_url, request_body=body, out_path=out_p, headers=headers, dialect=dialect, label="doctor-C7", timeout=timeout)
    except RecorderError as exc:
        return ProbeResult("C7", code, sev, "ERROR", _clean_display(f"transport/HTTP error: {exc}", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)

    dur = doc.summary.timing.get("total_ms") or ((time.monotonic() - t0) * 1000)
    findings = audit_trace(doc)
    d_ids = {f.detector_id for f in findings}
    tpaths = [str(out_p)] if out_p else []

    if _has_inband_error(doc) or D4 in d_ids:
        msg = findings[0].message if findings else "HTTP 200 returned an in-band error event"
        return ProbeResult("C7", code, "P0", "FAIL", _clean_display(msg, secrets_list), dur, doc.summary.total_frames, _doc_tokens(doc), ref, tpaths, findings, [doc])

    ttft_eff = doc.summary.timing.get("ttft_effective_ms") or 0.0
    total_ms = doc.summary.timing.get("total_ms") or 0.0
    eff_frames = [
        f for f in doc.frames
        if (f.norm or {}).get("text_delta") or (f.norm or {}).get("reasoning_delta")
    ]
    eff_count = len(eff_frames)
    content_bytes = doc.summary.assembled.get("content_utf8_bytes") or 0
    reasoning_bytes = len((doc.summary.assembled.get("reasoning_text") or "").encode("utf-8"))
    stream_bytes = content_bytes + reasoning_bytes

    ratio = (ttft_eff / total_ms) if total_ms > 0 else 0.0
    stream_span_ms = (eff_frames[-1].t_rel_ms - eff_frames[0].t_rel_ms) if eff_count >= 2 else 0.0

    # Buffered fake streaming: >=40B streamed payload (content or reasoning), >=250ms total latency,
    # >96% spent waiting for first token, AND all payload delivered in a single burst (<5ms arrival span).
    is_buffered = (
        stream_bytes >= 40
        and total_ms >= 250.0
        and ratio > 0.96
        and stream_span_ms < 5.0
    )
    if is_buffered:
        return ProbeResult(
            "C7",
            code,
            "P1",
            "WARN",
            f"{ratio * 100:.1f}% latency in TTFT ({ttft_eff:.0f}/{total_ms:.0f} ms), {eff_count}-frame burst ({stream_span_ms:.1f} ms span)",
            dur,
            doc.summary.total_frames,
            _doc_tokens(doc),
            ref,
            tpaths,
            findings,
            [doc],
        )

    # Insufficient frames on a fast stream: mark inconclusive instead of claiming incremental delivery
    if eff_count < 4:
        return ProbeResult(
            "C7",
            code,
            sev,
            "SKIP",
            f"inconclusive: only {eff_count} streamed frame(s) over {total_ms:.1f} ms (span {stream_span_ms:.1f} ms)",
            dur,
            doc.summary.total_frames,
            _doc_tokens(doc),
            ref,
            tpaths,
            findings,
            [doc],
        )

    frame_kind = "content" if content_bytes > 0 else "reasoning"
    return ProbeResult(
        "C7",
        code,
        sev,
        "PASS",
        f"incremental stream ({eff_count} {frame_kind} frames, span {stream_span_ms:.1f} ms)",
        dur,
        doc.summary.total_frames,
        _doc_tokens(doc),
        ref,
        tpaths,
        findings,
        [doc],
    )


def _run_c8(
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
    code, sev, ref = PROBE_CATALOG["C8"]
    n1 = secrets.token_hex(4)
    n2 = secrets.token_hex(4)
    body_1 = _build_chat_body(
        dialect,
        model,
        [{"role": "user", "content": f"[nonce:{n1}] Reply with the single word READY."}],
        max_tokens=32,
        temperature=0.0,
        seed=42,
        include_usage=(dialect != "ollama-ndjson"),
    )
    body_2 = _build_chat_body(
        dialect,
        model,
        [{"role": "user", "content": f"[nonce:{n2}] Reply with the single word READY."}],
        max_tokens=32,
        temperature=0.0,
        seed=42,
        include_usage=(dialect != "ollama-ndjson"),
    )
    out_1 = _save_path(save_dir, "c8a_relay_drift_1.trace.jsonl")
    out_2 = _save_path(save_dir, "c8b_relay_drift_2.trace.jsonl")
    t0 = time.monotonic()
    try:
        d1 = _call_record_stream(url=chat_url, request_body=body_1, out_path=out_1, headers=headers, dialect=dialect, label="doctor-C8a", timeout=timeout)
        d2 = _call_record_stream(url=chat_url, request_body=body_2, out_path=out_2, headers=headers, dialect=dialect, label="doctor-C8b", timeout=timeout)
    except RecorderError as exc:
        return ProbeResult("C8", code, sev, "ERROR", _clean_display(f"transport/HTTP error: {exc}", secrets_list), (time.monotonic() - t0) * 1000, 0, None, ref)

    dur = (d1.summary.timing.get("total_ms") or 0) + (d2.summary.timing.get("total_ms") or 0)
    frames = d1.summary.total_frames + d2.summary.total_frames
    tpaths = [str(p) for p in (out_1, out_2) if p]
    findings = audit_trace(d1) + audit_trace(d2)
    t1, t2 = _doc_tokens(d1), _doc_tokens(d2)
    tot_tok = (t1 or 0) + (t2 or 0) if (t1 is not None or t2 is not None) else None

    if _has_inband_error(d1) or _has_inband_error(d2) or any(f.detector_id == D4 for f in findings):
        msg = findings[0].message if findings else "HTTP 200 returned an in-band error event"
        return ProbeResult("C8", code, "P0", "FAIL", _clean_display(msg, secrets_list), dur, frames, tot_tok, ref, tpaths, findings, [d1, d2])

    m1, fp1, _, _ = _extract_wire_metadata(d1)
    m2, fp2, _, _ = _extract_wire_metadata(d2)
    p1 = (d1.summary.assembled.get("reported_usage") or {}).get("prompt_tokens")
    p2 = (d2.summary.assembled.get("reported_usage") or {}).get("prompt_tokens")
    txt1 = (d1.summary.assembled.get("content_text") or "").strip()
    txt2 = (d2.summary.assembled.get("content_text") or "").strip()
    tail1 = (d1.summary.assembled.get("saw_textless_usage_frame"), d1.summary.assembled.get("finish_reason"))
    tail2 = (d2.summary.assembled.get("saw_textless_usage_frame"), d2.summary.assembled.get("finish_reason"))

    drifts: List[str] = []
    if m1 and m2 and m1 != m2:
        drifts.append(f"model drifted ({_clean_display(m1, secrets_list, 48)} -> {_clean_display(m2, secrets_list, 48)})")
    if fp1 and fp2 and fp1 != fp2:
        drifts.append(f"system_fingerprint drifted ({_clean_display(fp1, secrets_list, 32)} -> {_clean_display(fp2, secrets_list, 32)})")
    if is_strict_int(p1) and is_strict_int(p2) and abs(p1 - p2) >= 3:
        drifts.append(f"prompt_tokens shifted ({p1} -> {p2}) on identical template")
    if tail1 != tail2:
        drifts.append(f"protocol tail mutated ({tail1} -> {tail2})")

    if drifts:
        return ProbeResult("C8", code, "P2", "WARN", "; ".join(drifts), dur, frames, tot_tok, ref, tpaths, findings, [d1, d2])

    # Require reported telemetry (usage or fingerprint/model) to claim full backend consistency
    has_telemetry = (is_strict_int(p1) and is_strict_int(p2)) or bool(fp1 and fp2)
    if not has_telemetry:
        if txt1 != txt2:
            return ProbeResult(
                "C8",
                code,
                "P2",
                "WARN",
                "output text drifted across seed=42 runs (prompt_tokens and system_fingerprint omitted)",
                dur,
                frames,
                tot_tok,
                ref,
                tpaths,
                findings,
                [d1, d2],
            )
        return ProbeResult(
            "C8",
            code,
            sev,
            "SKIP",
            "inconclusive: output matched, but server omitted prompt_tokens and system_fingerprint",
            dur,
            frames,
            tot_tok,
            ref,
            tpaths,
            findings,
            [d1, d2],
        )

    if txt1 != txt2:
        return ProbeResult(
            "C8",
            code,
            sev,
            "PASS",
            f"consistent backend identity & tokenization (prompt_tokens={p1}/{p2}; minor text variance under seed=42)",
            dur,
            frames,
            tot_tok,
            ref,
            tpaths,
            findings,
            [d1, d2],
        )

    return ProbeResult(
        "C8",
        code,
        sev,
        "PASS",
        f"consistent backend identity, tokenization (prompt_tokens={p1}/{p2}), and output",
        dur,
        frames,
        tot_tok,
        ref,
        tpaths,
        findings,
        [d1, d2],
    )
