"""Regression coverage for bounded capture framing and offline inputs."""

from __future__ import annotations

import io
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from inferdiff.audit_cmd import audit_capture, read_capture
from inferdiff.detectors import audit_trace
from inferdiff.recorder import NDJSONFramer, SSEFramer, _iter_chunked_body_strict, record_stream
from inferdiff.replay import run_replay
from inferdiff.schema import TraceSchemaError, load_trace


_EXAMPLE = (Path(__file__).resolve().parents[1] / "examples"
            / "case1_responses_truncated_tool" / "target.trace.jsonl")
_CHAT = b'data: {"choices":[{"delta":{"content":"hello"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n'


@contextmanager
def _capture_server(body: bytes, content_type: str):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", content_type)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join()


class StreamLimitTests(unittest.TestCase):
    def test_sse_skips_one_oversized_event_and_resumes_after_split_crlf(self):
        framer = SSEFramer(max_frame_bytes=64)
        parts = [b"data: " + b"x" * 60, b"x" * 20, b"\r", b"\n",
                 b"data: ignored\r\n\r", b"\ndata: [DONE]\r\n\r\n"]
        frames = [frame for part in parts for frame in framer.feed(part, 1)] + framer.finish(2)
        self.assertEqual([frame.framing_error for frame in frames], ["wire_frame_too_large", None])
        self.assertEqual(frames[0].raw_wire, "")
        self.assertEqual(frames[1].raw_wire, "data: [DONE]\r\n\r\n")

    def test_sse_caps_a_multiline_event_at_eof(self):
        framer = SSEFramer(max_frame_bytes=64)
        frames = framer.feed(b"data: abcdef\n" * 12, 1) + framer.finish(2)
        self.assertEqual([frame.framing_error for frame in frames], ["wire_frame_too_large"])
        self.assertEqual(frames[0].raw_wire, "")

    def test_ndjson_skips_oversized_line_and_preserves_next_complete_object(self):
        framer = NDJSONFramer(max_frame_bytes=64)
        frames = framer.feed(b'{"data":"' + b"x" * 65, 1)
        frames += framer.feed(b'x"}\r\n{"done":true}\r\n', 2) + framer.finish(3)
        self.assertEqual([frame.framing_error for frame in frames], ["wire_frame_too_large", None])
        self.assertEqual(frames[0].raw_wire, "")
        self.assertEqual(frames[1].payload_text, '{"done":true}')

    def test_audit_rejects_oversize_capture_from_file_and_stdin(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture"
            path.write_bytes(_CHAT)
            with patch("inferdiff._sse_contract.MAX_CAPTURE_BYTES", 32, create=True), patch(
                "sys.stdin", io.TextIOWrapper(io.BytesIO(_CHAT), encoding="utf-8")
            ):
                for input_path in (str(path), "-"):
                    with self.subTest(input_path=input_path), self.assertRaisesRegex(ValueError, "byte limit"):
                        read_capture(input_path)

    def test_audit_rejects_excessive_number_of_events(self):
        with patch("inferdiff._sse_contract.MAX_CAPTURE_FRAMES", 2, create=True):
            with self.assertRaisesRegex(ValueError, "frame limit"):
                self._audit(b'data: {"choices":[]}\n\n' + _CHAT)

    def test_audit_keeps_oversized_wire_frame_as_p0_evidence(self):
        report = self._audit(b"data: " + b"x" * (1024 * 1024) + b"\n\n" + _CHAT)
        self.assertEqual(report["exit_code"], 2)
        self.assertIn(("D4", 0), {(item["code"], item["frame_seq"]) for item in report["findings"]})

    def test_raw_audit_detects_ghost_completion_from_final_reported_usage(self):
        report = self._audit(
            b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
            b'data: {"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":3}}\n\n'
            b"data: [DONE]\n\n"
        )
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("D2", {item["code"] for item in report["findings"]})

    def test_usage_in_shared_frame_is_not_attributed_to_one_candidate(self):
        report = self._audit(
            b'data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"},'
            b'{"index":1,"delta":{"content":"hello"},"finish_reason":"stop"}]}\n\n'
            b'data: {"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":3}}\n\n'
            b"data: [DONE]\n\n"
        )
        self.assertEqual(report["exit_code"], 0)

    def test_sglang_audit_detects_cumulative_text_rewrite(self):
        report = self._audit(
            b'data: {"text":"hello","meta_info":{}}\n\n'
            b'data: {"text":"world","meta_info":{"finish_reason":{"type":"stop"}}}\n\n'
            b"data: [DONE]\n\n"
        )
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("D4", {item["code"] for item in report["findings"]})

    def test_trace_file_read_rejects_oversized_jsonl_record(self):
        with patch("inferdiff.schema.MAX_TRACE_LINE_BYTES", 32, create=True):
            with self.assertRaisesRegex(TraceSchemaError, "record byte limit"):
                load_trace(_EXAMPLE)

    def test_live_recording_stops_at_frame_limit_with_p0_and_no_invented_frame(self):
        with _capture_server(_CHAT, "text/event-stream") as url, patch(
            "inferdiff.recorder.MAX_CAPTURE_FRAMES", 1
        ):
            doc = record_stream(url=url + "/v1/chat/completions", request_body={"model": "test"})
        self.assertEqual(len(doc.frames), 1)
        self.assertFalse(doc.summary.eof_clean)
        self.assertIn("capture_limit_exceeded", doc.summary.assembled["protocol_violations"])
        self.assertIn("D4", {finding.detector_id for finding in audit_trace(doc)})

    def test_recording_uses_saved_trace_budget_and_keeps_a_readable_prefix(self):
        frame = b'data: {"choices":[{"delta":{"content":"hello"}}]}\n\n'
        body = frame * 20 + _CHAT
        with tempfile.TemporaryDirectory() as directory, _capture_server(body, "text/event-stream") as url:
            path = Path(directory) / "capture.trace.jsonl"
            with patch("inferdiff.recorder.MAX_TRACE_BYTES", 5000, create=True):
                record_stream(url=url + "/v1/chat/completions", request_body={"model": "test"}, out_path=path)
            self.assertLessEqual(path.stat().st_size, 5000)
            self.assertFalse(load_trace(path).summary.eof_clean)

    def test_audit_accepts_saved_traces_larger_than_raw_wire_capture_limit(self):
        with patch("inferdiff._sse_contract.MAX_CAPTURE_BYTES", 32):
            report = self._audit(read_capture(str(_EXAMPLE)))
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("D1", {finding["code"] for finding in report["findings"]})

    def test_sglang_live_ndjson_uses_terminal_finish_with_no_done_sentinel(self):
        raw = (
            b'{"text":"hello","meta_info":{"completion_tokens":1}}\r\n'
            b'{"text":"hello","meta_info":{"finish_reason":{"type":"stop"},"completion_tokens":1}}\r\n'
        )
        with _capture_server(raw, "application/x-ndjson") as url:
            doc = record_stream(url=url + "/generate", request_body={"text": "test"})
        self.assertEqual(doc.header.dialect, "sglang-native")
        self.assertTrue(doc.summary.eof_clean)
        self.assertEqual(doc.summary.assembled["content_text"], "hello")
        self.assertEqual(doc.summary.assembled["reported_usage"]["completion_tokens"], 1)

    def test_http_chunk_size_limit_applies_when_crlf_is_in_the_same_read(self):
        raw = b"1;x=" + b"a" * 64 + b"\r\na\r\n0\r\n\r\n"
        with patch("inferdiff.recorder._MAX_CHUNK_LINE_BYTES", 32):
            self.assertEqual(list(_iter_chunked_body_strict(io.BytesIO(raw))), [(b"", False)])

    def test_http_chunk_size_rejects_overlong_hex_even_with_a_short_extension(self):
        raw = b"0" * 64 + b";x=y\r\n\r\n"
        self.assertEqual(list(_iter_chunked_body_strict(io.BytesIO(raw))), [(b"", False)])

    def test_replay_limit_includes_entire_target_and_baseline_bundle(self):
        with patch("inferdiff.replay.MAX_REPLAY_BYTES", _EXAMPLE.stat().st_size, create=True):
            with tempfile.TemporaryDirectory() as directory:
                baseline = Path(directory)
                (baseline / _EXAMPLE.name).write_bytes(_EXAMPLE.read_bytes())
                with self.assertRaisesRegex(ValueError, "bundle byte limit"):
                    run_replay(_EXAMPLE, baseline=baseline)

    def _audit(self, raw: bytes) -> dict:
        report, _, _ = audit_capture(raw, dialect="auto", expect_usage=False, strict=True, only=None)
        return report
