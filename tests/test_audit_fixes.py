"""Regression tests for bugs uncovered during the engineering audit."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
import zlib
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from inferdiff._http_server import ManagedHTTPServer
from inferdiff.anthropic import inspect_anthropic_stream
from inferdiff.audit_cmd import audit_capture, stream_audit_cases
from inferdiff.canary import _iter_frame_json_objects, _run_c1, resolve_endpoints_and_model, run_doctor
from inferdiff.cli import main
from inferdiff.comparison import _wire_identity
from inferdiff.detectors import D1, D2, D4, Finding, audit_trace, detect_d1, detect_d2, detect_d4
from inferdiff.differ import diff_traces
from inferdiff.exporter import (
    _enforce_line_budget,
    render_ci_summary,
    render_diff_terminal,
    sanitize_trace_for_json_export,
)
from inferdiff.probes._http import validate_timeout
from inferdiff.probes.mooncake import MooncakeStoreProbe
from inferdiff.probes.proc_io import LinuxProcIoProbe
from inferdiff.probes.prom import parse_scrape, series_deltas
from inferdiff.proxy import _HOP_HEADERS, _Capture, _fallback_auth, _query_secrets
from inferdiff.recorder import (
    RecorderError,
    WireChunk,
    _scrub_wire_chunk,
    build_frame_from_chunk,
    record_stream,
)
from inferdiff.redact import (
    redact_secret_text,
    sanitize_body_for_export,
    scrub_known_secrets,
    scrub_report_text,
)
from inferdiff.replay import ReplayReport, ReplayTrace
from inferdiff.schema import (
    SCHEMA_VERSION,
    TraceDocument,
    TraceFrame,
    TraceHeader,
    TraceSchemaError,
    assemble_summary,
    canonical_json_line,
    extract_effective_params,
    parse_trace_bytes,
)
from inferdiff.testing import assert_sse_honest
from inferdiff.waterfall import MAX_HTML_BYTES, render_replay_html


def _make_doc(
    dialect: str,
    chunks: list[tuple[str | None, str, str]],
    *,
    request_body: dict | None = None,
    label: str = "test",
    ndjson: bool = False,
    eof_clean: bool = True,
    url: str = "http://127.0.0.1:8080/v1/chat/completions",
) -> TraceDocument:
    body = request_body if request_body is not None else {"model": "demo", "stream": True}
    header = TraceHeader(
        trace_id="tr_audit_test",
        label=label,
        recorded_at_utc="2026-12-06T00:00:00Z",
        dialect=dialect,
        request={
            "method": "POST",
            "url": url,
            "headers_redacted": {},
            "body_sha256": "0" * 64,
            "body": body,
            "effective_params": extract_effective_params(body, dialect),
        },
        response_meta={"status_code": 200, "content_type": "text/event-stream", "t_headers_ms": 1.0},
    )
    frames: list[TraceFrame] = []
    prev_ms = 0.0
    sglang_prev = ""
    for seq, (ev, payload, wire) in enumerate(chunks):
        wc = WireChunk((seq + 1) * 1_000_000, ev, payload, wire)
        frame, sglang_prev = build_frame_from_chunk(
            wc, seq=seq, dialect=dialect, prev_rel_ms=prev_ms, t0_ns=0, sglang_prev_text=sglang_prev,
        )
        frames.append(frame)
        prev_ms = frame.t_rel_ms
    summary = assemble_summary(header, frames, total_ms=prev_ms + 1.0, socket_eof_clean=eof_clean, ndjson=ndjson)
    return TraceDocument(header, frames, summary)


def _trace_bytes(doc: TraceDocument) -> bytes:
    lines = [canonical_json_line(doc.header.to_dict())]
    lines.extend(canonical_json_line(f.to_dict()) for f in doc.frames)
    lines.append(canonical_json_line(doc.summary.to_dict()))
    return ("\n".join(lines) + "\n").encode("utf-8")


class TestDetectorDialectAndSchemaFixes(unittest.TestCase):
    def test_d1_catches_anthropic_truncated_tool_use_and_chat_function_call(self) -> None:
        p0 = json.dumps({"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "tu_1", "name": "lookup", "input": {}}})
        p1 = json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": '{"a":'}})
        p2 = json.dumps({"type": "content_block_stop", "index": 0})
        p3 = json.dumps({"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 5}})
        p4 = json.dumps({"type": "message_stop"})
        adoc = _make_doc(
            "anthropic-messages",
            [
                ("content_block_start", p0, f"event: content_block_start\ndata: {p0}\n\n"),
                ("content_block_delta", p1, f"event: content_block_delta\ndata: {p1}\n\n"),
                ("content_block_stop", p2, f"event: content_block_stop\ndata: {p2}\n\n"),
                ("message_delta", p3, f"event: message_delta\ndata: {p3}\n\n"),
                ("message_stop", p4, f"event: message_stop\ndata: {p4}\n\n"),
            ],
        )
        self.assertEqual([f.detector_id for f in detect_d1(adoc)], [D1])

        c0 = json.dumps({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "c1", "function": {"name": "f", "arguments": '{"x":'}}]}}]})
        c1 = json.dumps({"choices": [{"index": 0, "delta": {}, "finish_reason": "function_call"}]})
        cdoc = _make_doc(
            "openai-chat",
            [
                (None, c0, f"data: {c0}\n\n"),
                (None, c1, f"data: {c1}\n\n"),
                (None, "[DONE]", "data: [DONE]\n\n"),
            ],
        )
        self.assertEqual([f.detector_id for f in detect_d1(cdoc)], [D1])

    def test_ollama_length_truncation_does_not_false_positive_d1(self) -> None:
        m0 = json.dumps({"message": {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "write_config", "arguments": '{"a":'}}]}, "done": False})
        m1 = json.dumps({"message": {"role": "assistant", "content": ""}, "done": True, "done_reason": "length", "eval_count": 28})
        doc = _make_doc("ollama-ndjson", [(None, m0, m0 + "\n"), (None, m1, m1 + "\n")], ndjson=True)
        self.assertEqual(doc.summary.assembled["terminal_status"], "incomplete")
        self.assertEqual(detect_d1(doc), [])

    def test_anthropic_stop_sequences_suppresses_d2_and_detects_empty_end_turn(self) -> None:
        p0 = json.dumps({"type": "message_delta", "delta": {"stop_reason": "stop_sequence", "stop_sequence": "END"}, "usage": {"output_tokens": 1}})
        p1 = json.dumps({"type": "message_stop"})
        stopped = _make_doc(
            "anthropic-messages",
            [("message_delta", p0, f"event: message_delta\ndata: {p0}\n\n"), ("message_stop", p1, f"event: message_stop\ndata: {p1}\n\n")],
            request_body={"model": "claude-3", "max_tokens": 64, "stop_sequences": ["END"]},
        )
        self.assertEqual(stopped.header.request["effective_params"]["stop_conditions"], ["END"])
        self.assertEqual(detect_d2(stopped), [])

        e0 = json.dumps({"type": "message_delta", "delta": {"stop_reason": "end_turn"}})
        empty_end = _make_doc(
            "anthropic-messages",
            [("message_delta", e0, f"event: message_delta\ndata: {e0}\n\n"), ("message_stop", p1, f"event: message_stop\ndata: {p1}\n\n")],
        )
        self.assertEqual([f.detector_id for f in detect_d2(empty_end)], [D2])

        r0 = json.dumps({"type": "response.completed", "response": {"status": "completed"}})
        empty_resp = _make_doc("openai-responses", [("response.completed", r0, f"event: response.completed\ndata: {r0}\n\n")])
        self.assertEqual([f.detector_id for f in detect_d2(empty_resp)], [D2])

    def test_anthropic_trailing_frame_after_message_stop_triggers_d4(self) -> None:
        p0 = json.dumps({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 1}})
        p1 = json.dumps({"type": "message_stop"})
        p2 = json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "EXTRA"}})
        doc = _make_doc(
            "anthropic-messages",
            [
                ("message_delta", p0, f"event: message_delta\ndata: {p0}\n\n"),
                ("message_stop", p1, f"event: message_stop\ndata: {p1}\n\n"),
                ("content_block_delta", p2, f"event: content_block_delta\ndata: {p2}\n\n"),
            ],
        )
        self.assertEqual([f.detector_id for f in detect_d4(doc)], [D4])

    def test_anthropic_live_inspector_rejects_invalid_stop_reason(self) -> None:
        p0 = json.dumps({"type": "message_start", "message": {"id": "m1", "role": "assistant", "content": [], "model": "claude-x", "usage": {"input_tokens": 10, "output_tokens": 0}}})
        p1 = json.dumps({"type": "message_delta", "delta": {"stop_reason": "length"}, "usage": {"output_tokens": 10}})
        p2 = json.dumps({"type": "message_stop"})
        doc = _make_doc(
            "anthropic-messages",
            [
                ("message_start", p0, f"event: message_start\ndata: {p0}\n\n"),
                ("message_delta", p1, f"event: message_delta\ndata: {p1}\n\n"),
                ("message_stop", p2, f"event: message_stop\ndata: {p2}\n\n"),
            ],
        )
        contract = inspect_anthropic_stream(doc, max_tokens=32)
        self.assertTrue(any("unsupported value" in v for v in contract.violations))

    def test_schema_rejects_non_string_norm_fields(self) -> None:
        p0 = json.dumps({"choices": [{"index": 0, "delta": {"content": "ok"}, "finish_reason": "stop"}]})
        doc = _make_doc("openai-chat", [(None, p0, f"data: {p0}\n\n"), (None, "[DONE]", "data: [DONE]\n\n")])
        doc.frames[0].norm["text_delta"] = 123
        with self.assertRaises(TraceSchemaError):
            parse_trace_bytes(io.BytesIO(_trace_bytes(doc)), source="bad.jsonl")


class TestDifferAuditExporterWaterfallAndCliFixes(unittest.TestCase):
    def test_cross_dialect_terminal_equivalence_and_zero_seq_and_shared_index_tools(self) -> None:
        c0 = json.dumps({"choices": [{"index": 0, "delta": {"content": "Hi"}, "finish_reason": "stop"}]})
        chat_doc = _make_doc("openai-chat", [(None, c0, f"data: {c0}\n\n"), (None, "[DONE]", "data: [DONE]\n\n")])
        a0 = json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hi"}})
        a1 = json.dumps({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 1}})
        a2 = json.dumps({"type": "message_stop"})
        anth_doc = _make_doc(
            "anthropic-messages",
            [
                ("content_block_delta", a0, f"event: content_block_delta\ndata: {a0}\n\n"),
                ("message_delta", a1, f"event: message_delta\ndata: {a1}\n\n"),
                ("message_stop", a2, f"event: message_stop\ndata: {a2}\n\n"),
            ],
        )
        diff = diff_traces(chat_doc, anth_doc, ignore_timing=True, fail_on="p1")
        self.assertTrue(diff.semantic_equal)
        self.assertEqual(diff.exit_code, 0)

        # Shared index=0 with distinct IDs must not conflate arguments across tool calls.
        t0 = json.dumps({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call_a", "function": {"name": "fa", "arguments": '{"a":1}'}}]}}]})
        t1 = json.dumps({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call_b", "function": {"name": "fb", "arguments": '{"b":2}'}}]}}]})
        t1_diff = json.dumps({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call_b", "function": {"name": "fb", "arguments": '{"b":9}'}}]}}]})
        tdone = json.dumps({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})
        b_doc = _make_doc("openai-chat", [(None, t0, f"data: {t0}\n\n"), (None, t1, f"data: {t1}\n\n"), (None, tdone, f"data: {tdone}\n\n"), (None, "[DONE]", "data: [DONE]\n\n")])
        a_doc = _make_doc("openai-chat", [(None, t0, f"data: {t0}\n\n"), (None, t1_diff, f"data: {t1_diff}\n\n"), (None, tdone, f"data: {tdone}\n\n"), (None, "[DONE]", "data: [DONE]\n\n")])
        tdiff = diff_traces(b_doc, a_doc, ignore_timing=True, fail_on="p1")
        self.assertIsNotNone(tdiff.first_divergence)
        self.assertEqual(tdiff.first_divergence.before_seq, 1)
        self.assertEqual(tdiff.first_divergence.after_seq, 1)

        # Tool call with empty arguments at seq 0 must attribute divergence to seq 0, not terminal frame.
        z0 = json.dumps({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "c0", "function": {"name": "f", "arguments": ""}}]}}]})
        z1 = json.dumps({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "c0", "function": {"name": "f", "arguments": '{"k":1}'}}]}}]})
        zb = _make_doc("openai-chat", [(None, z0, f"data: {z0}\n\n"), (None, tdone, f"data: {tdone}\n\n"), (None, "[DONE]", "data: [DONE]\n\n")])
        za = _make_doc("openai-chat", [(None, z1, f"data: {z1}\n\n"), (None, tdone, f"data: {tdone}\n\n"), (None, "[DONE]", "data: [DONE]\n\n")])
        zdiff = diff_traces(zb, za, ignore_timing=True, fail_on="p1")
        self.assertIsNotNone(zdiff.first_divergence)
        self.assertEqual(zdiff.first_divergence.before_seq, 0)

    def test_comparison_extracts_gemini_model_version(self) -> None:
        g0 = json.dumps({"modelVersion": "gemini-2.5-pro", "candidates": [{"content": {"parts": [{"text": "ok"}]}, "finishReason": "STOP"}]})
        doc = _make_doc("gemini-sse", [(None, g0, f"data: {g0}\n\n")])
        models, _ = _wire_identity(doc, lambda s: s)
        self.assertEqual(models, ["gemini-2.5-pro"])

    def test_audit_preserves_utf8_and_ghost_d2_and_sorts_p0_first_in_html(self) -> None:
        p0 = json.dumps({"choices": [{"index": 0, "delta": {"reasoning_content": "bad\ufffd"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 5, "completion_tokens": 10, "total_tokens": 15}})
        doc = _make_doc("openai-chat", [(None, p0, f"data: {p0}\n\n"), (None, "[DONE]", "data: [DONE]\n\n")])
        report, _, _ = audit_capture(_trace_bytes(doc), dialect="auto", expect_usage=False, strict=True, only=None)
        d2_messages = [f["message"] for f in report["findings"] if f["detector_id"] == "D2"]
        self.assertEqual(len(d2_messages), 2)

        # Recorded trace with P1 D3 and P0 D4 must show P0 in hero badge in audit --html.
        s0 = json.dumps({"choices": [{"index": 0, "delta": {"content": "short"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10}})
        d3_d4_doc = _make_doc(
            "openai-chat",
            [(None, s0, f"data: {s0}\n\n")],
            request_body={"model": "m", "stream": True, "ignore_eos": True, "max_tokens": 100},
            eof_clean=False,
        )
        with tempfile.TemporaryDirectory() as tmp:
            trace_p = Path(tmp) / "t.trace.jsonl"
            html_p = Path(tmp) / "out.html"
            trace_p.write_bytes(_trace_bytes(d3_d4_doc))
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["audit", str(trace_p), "--html", str(html_p)])
            self.assertEqual(rc, 2)
            html = html_p.read_text(encoding="utf-8")
            self.assertIn("P0 · D4:", html)

    def test_exporter_line_budget_mooncake_status_secret_scrub_and_replay_budget(self) -> None:
        lines = [f"line {i}" for i in range(23)] + ["```diff", "x", "footer"]
        out = _enforce_line_budget(lines, max_lines=25)
        self.assertEqual(sum(1 for ln in out.splitlines() if ln.lstrip().startswith("```")) % 2, 0)

        p0 = json.dumps({"choices": [{"index": 0, "delta": {"content": "ok"}, "finish_reason": "stop"}]})
        secret = "OpaqueQuerySecret12345"
        doc = _make_doc(
            "openai-chat",
            [(None, p0, f"data: {p0}\n\n"), (None, "[DONE]", "data: [DONE]\n\n")],
            label=f"run-{secret}",
            url=f"http://127.0.0.1:8080/v1/chat/completions?api_key={secret}",
        )
        doc.summary.backend_probe = {"probe_version": 1, "sources": ["mooncake"], "mooncake": {"status": "probe_error"}}
        exported = sanitize_trace_for_json_export(doc)
        self.assertEqual(exported["summary"]["backend_probe"]["mooncake"]["status"], "probe_error")

        ci_text = render_ci_summary(doc, None, audit_findings=[])
        self.assertNotIn(secret, ci_text)
        diff = diff_traces(doc, doc, ignore_timing=True)
        term_text = render_diff_terminal(diff, no_color=True, known_secrets=[secret])
        self.assertNotIn(secret, term_text)

        finding = Finding(D1, "UNCLOSED_TOOL_CALL_SUCCESS", "P0", "truncated tool json " * 5, 0)
        traces = [ReplayTrace(Path(f"case_{i:04d}.trace.jsonl"), f"suite/case_{i:04d}.trace.jsonl", doc, [finding]) for i in range(500)]
        replay_report = ReplayReport(traces=traces, baseline_traces=[], regression=None, exit_code=2)
        replay_html = render_replay_html(replay_report)
        self.assertLessEqual(len(replay_html.encode("utf-8")), MAX_HTML_BYTES)

    def test_cli_validation_and_testing_sdk_ollama_and_gemini_thinking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "req.json"
            req.write_text('{"model":"m","messages":[{"role":"user","content":"hi"}]}', encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                rc = main(["record", "--url", "http://127.0.0.1:8080/v1/chat/completions", "-d", str(req), "-o", str(req)])
            self.assertEqual(rc, 1)

            p0 = json.dumps({"choices": [{"index": 0, "delta": {"content": "ok"}, "finish_reason": "stop"}]})
            tr = Path(tmp) / "a.trace.jsonl"
            tr.write_bytes(_trace_bytes(_make_doc("openai-chat", [(None, p0, f"data: {p0}\n\n"), (None, "[DONE]", "data: [DONE]\n\n")])))
            err2 = io.StringIO()
            with redirect_stderr(err2):
                rc2 = main(["diff", str(tr), str(tr), "--ttft-regress-pct", "nan"])
            self.assertEqual(rc2, 1)

        ollama_stream = '{"message":{"role":"assistant","content":"hi"},"done":false}\n{"message":{"role":"assistant","content":""},"done":true,"done_reason":"stop"}\n'
        self.assertEqual(assert_sse_honest(ollama_stream, dialect="ollama-ndjson")["grade"], "A+")

        gemini_think_only = (
            'data: {"candidates":[{"content":{"parts":[{"text":"hmm","thought":true}]},"finishReason":"MAX_TOKENS"}],'
            '"usageMetadata":{"promptTokenCount":10,"thoughtsTokenCount":32,"totalTokenCount":42}}\n\n'
        )
        self.assertEqual(assert_sse_honest(gemini_think_only, dialect="gemini-sse", expect_usage=True)["grade"], "A+")


class TestProxyCanaryRecorderRedactAndProbeFixes(unittest.TestCase):
    def test_proxy_query_secrets_fallback_auth_hop_headers_raw_deflate_and_sniff(self) -> None:
        self.assertIn("expect", _HOP_HEADERS)
        self.assertEqual(_query_secrets("stream=true&alt=sse&api-version=2024-01"), [])
        self.assertIn("tok123", _query_secrets("stream=true&key=tok123"))

        headers = [
            ("X-OpenAI-Api-Key", "primary-secret"),
            ("Cookie", "session=primary-cookie"),
            ("X-Custom-Header", "keep-me"),
        ]
        new_query = _fallback_auth(headers, "access_token=primary-tok&region=us", "fallback-key")
        header_dict = {k.lower(): v for k, v in headers}
        self.assertNotIn("x-openai-api-key", header_dict)
        self.assertNotIn("cookie", header_dict)
        self.assertEqual(header_dict["x-custom-header"], "keep-me")
        self.assertEqual(header_dict["authorization"], "Bearer fallback-key")
        self.assertEqual(new_query, "region=us")

        # Raw RFC 1951 deflate SSE stream decodes cleanly without false D4.
        sse = b'data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n'
        comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-zlib.MAX_WBITS)
        raw_deflate = comp.compress(sse) + comp.flush()
        cap = _Capture("/v1/chat/completions", "text/event-stream", "deflate", chunked=True)
        cap.feed(raw_deflate, 1_000_000)
        self.assertTrue(cap.decoding_clean)
        self.assertEqual(len(cap.wire), 2)

        # Indented non-SSE text must not be sniffed as SSE.
        yaml_cap = _Capture("/v1/other", "text/plain", "", chunked=True)
        yaml_cap.feed(b"  data: not-sse\n", 1_000_000)
        self.assertFalse(yaml_cap.streaming)

    def test_canary_ollama_discovery_multiline_sse_and_c1_retry_error(self) -> None:
        with patch("inferdiff.canary._http_get_json", return_value=(200, {"models": [{"name": "qwen3:8b"}]})):
            chat_url, _, dialect, model = resolve_endpoints_and_model(
                "http://127.0.0.1:11434/api/chat", model=None, headers={}, timeout=5.0,
            )
        self.assertEqual(chat_url, "http://127.0.0.1:11434/api/chat")
        self.assertEqual(dialect, "ollama-ndjson")
        self.assertEqual(model, "qwen3:8b")

        multiline = 'data: {\r\ndata:   "model": "m1",\r\ndata:   "choices": [],\r\ndata:   "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}\r\ndata: }\r\n\r\n'
        u2028 = 'data: {"model":"m2","choices":[{"delta":{"role":"assistant","content":"a\u2028b"},"finish_reason":"stop"}]}\n\n'
        doc = _make_doc(
            "openai-chat",
            [
                (None, '{"model":"m1","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}', multiline),
                (None, '{"model":"m2","choices":[{"delta":{"role":"assistant","content":"a\u2028b"},"finish_reason":"stop"}]}', u2028),
            ],
        )
        objs = _iter_frame_json_objects(doc)
        self.assertEqual([o["model"] for o in objs], ["m1", "m2"])

        with patch("inferdiff.canary.record_stream", side_effect=[RecorderError("HTTP 400"), RecorderError("HTTP 500")]):
            res = _run_c1("http://127.0.0.1:8080/v1/chat/completions", None, "openai-chat", "m", {}, 5.0, None, "quick", [])
        self.assertEqual(res.status, "ERROR")

    def test_recorder_sglang_ndjson_scrub_and_redact_bypasses(self) -> None:
        payload = '{"text":"hello","token":"opaque_leak_999","meta_info":{"finish_reason":{"type":"stop"}}}'
        wc = WireChunk(0, None, payload, payload + "\n")
        scrubbed = _scrub_wire_chunk(wc, "sglang-native", ["stop"], ndjson=True)
        self.assertNotIn("opaque_leak_999", scrubbed.raw_wire)
        self.assertIn('"type": "stop"', scrubbed.raw_wire.replace('":"', '": "'))

        js = '{"access_token": "opaque_tok_12345", "password": "hunter2_password", "client_secret": "cs_99999"}'
        red = redact_secret_text(js)
        for leaked in ("opaque_tok_12345", "hunter2_password", "cs_99999"):
            self.assertNotIn(leaked, red)

        body = sanitize_body_for_export({
            "secret_key": "my_opaque_secret",
            "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG",
            "tuple_field": ("sk-proj-1234567890abcdef",),
        })
        self.assertNotIn("my_opaque_secret", json.dumps(body))
        self.assertNotIn("wJalrXUtnFEMI", json.dumps(body))
        self.assertNotIn("sk-proj-1234567890abcdef", json.dumps(body))

        self.assertNotIn("abc%2fdef%2bghi%3d", scrub_known_secrets("echo: abc%2fdef%2bghi%3d", ["abc/def+ghi="]))
        url_space = scrub_report_text("https://h.test/v1?a=my%2fsecret&b=hi%20there&opaque=LEAKED_SECRET_999", ["my/secret"])
        self.assertNotIn("LEAKED_SECRET_999", url_space)

    def test_probes_and_windows_portability(self) -> None:
        before = parse_scrape("lmcache_hit_l2_keys_total 1\n", 0)
        after = parse_scrape(
            "lmcache_hit_l2_keys_total 3\n# TYPE lmcache_l2_prefetch_failures counter\nlmcache_l2_prefetch_failures_total{reason=\"oom\"} 1\n",
            10,
        )
        _, incomplete, first_seen = series_deltas(before, after, lambda _: True)
        self.assertTrue(incomplete)
        self.assertIn("lmcache_l2_prefetch_failures_total", first_seen)

        self.assertEqual(MooncakeStoreProbe._subpath(urlsplit("http://proxy:8080/mooncake-master"), "/metrics").path, "/mooncake-master/metrics")
        self.assertEqual(MooncakeStoreProbe._subpath(urlsplit("http://proxy:8080/"), "/metrics").path, "/metrics")

        with tempfile.TemporaryDirectory() as tmp:
            proc_dir = Path(tmp) / "42"
            proc_dir.mkdir()
            (proc_dir / "comm").write_bytes(b"python3\r\n")
            probe = LinuxProcIoProbe(42, proc_root=tmp)
            _, comm = probe._identity()
            self.assertEqual(comm, "python3")

        self.assertEqual(ManagedHTTPServer.allow_reuse_address, os.name != "nt")
        with self.assertRaises(ValueError):
            validate_timeout(1e20)
        with self.assertRaises(RecorderError):
            record_stream(url="http://127.0.0.1:1/v1/chat/completions", request_body={"model": "m"}, timeout=1e20)
        with self.assertRaises(ValueError):
            run_doctor(base_url="http://127.0.0.1:1/v1", model="m", timeout=1e20)


if __name__ == "__main__":
    unittest.main()
