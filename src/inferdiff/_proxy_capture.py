"""Stream capture, decompression, redaction, and dashboard formatting helpers for inferdiff proxy."""

from __future__ import annotations

import re
import sys
import zlib
from urllib.parse import unquote, unquote_plus

from ._proxy_http import _READ_SIZE
from .detectors import Finding
from .dialects import detect_dialect
from .exporter import _md_code_span
from .recorder import (
    NDJSONFramer,
    SSEFramer,
    WireChunk,
    _scrub_normalized_data,
    _scrub_wire_chunk,
    build_frame_from_chunk,
)
from .redact import (
    SAFE_EXPORT_QUERY_KEYS,
    extract_header_secret_values,
    is_protocol_enum,
    is_protocol_event,
    sanitize_url_path,
    scrub_report_text,
)
from .schema import (
    TraceDocument,
    TraceFrame,
    TraceHeader,
    assemble_summary,
    safe_utf8_len,
    strict_json_loads,
)

_NDJSON_TYPES = {"application/x-ndjson", "application/ndjson"}
_STREAM_TYPES = {"text/event-stream"} | _NDJSON_TYPES
_SSE_PREFIXES = (b"data:", b"event:", b"id:", b"retry:", b":")
_DETECTORS = {"D1", "D2", "D3", "D4"}
_FINDING_DESCRIPTIONS = {
    "D1": "The stream reported success with an incomplete or inconsistent tool call.",
    "D2": "The stream returned empty visible output despite signs of generation.",
    "D3": "The stream produced fewer tokens than the fixed generation budget.",
    "D4": "The stream ended without a clean protocol or transport termination.",
}
_FRAME_LIMIT = 200
_DEFAULT_CAPTURE_BYTES = 16 * 1024 * 1024
_DEFAULT_CAPTURE_FRAMES = 32_768
_FINDINGS_PER_DETECTOR = 25
_URL_QUERY = re.compile(r"((?:https?://|(?<![\w/:])/)[^\s<>\"'\\?#]+)\?[^\s<>\"'\\#]+", re.IGNORECASE)
_PATH_SUFFIX = re.compile(r"[?#]|%(?:25)*(?:3f|23)", re.IGNORECASE)


def _capture_limits() -> tuple[int, int]:
    """Resolve active capture budgets, honoring test monkeypatches on inferdiff.proxy."""
    proxy_mod = sys.modules.get("inferdiff.proxy")
    max_bytes = getattr(proxy_mod, "_CAPTURE_BYTES", _DEFAULT_CAPTURE_BYTES) if proxy_mod else _DEFAULT_CAPTURE_BYTES
    max_frames = getattr(proxy_mod, "_CAPTURE_FRAMES", _DEFAULT_CAPTURE_FRAMES) if proxy_mod else _DEFAULT_CAPTURE_FRAMES
    return max_bytes, max_frames


def _header_secrets(headers) -> list[str]:
    secrets = [secret for name, value in headers.items()
               for secret in extract_header_secret_values({name: value}, min_length=1)]
    for value in headers.get_all("Authorization", []):
        # A provider-specific scheme can still carry a key reflected on its own.
        parts = value.split(None, 1)
        if len(parts) == 2 and parts[1].strip():
            secrets.append(parts[1].strip())
    return secrets


def _query_secrets(query: str) -> list[str]:
    secrets = []
    for field in query.split("&"):
        if not field:
            continue
        name, sep, value = field.partition("=")
        if sep and unquote_plus(name).lower() in SAFE_EXPORT_QUERY_KEYS:
            continue
        raw = value if sep else name
        if raw:
            secrets.extend((raw, unquote_plus(raw)))
    return secrets


def _display(text: str, secrets: list[str]) -> str:
    clean = scrub_report_text(text, secrets)
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in clean)


def _display_path(path: str, secrets: list[str]) -> str:
    path = sanitize_url_path(path)
    decoded = unquote(path)
    if decoded != path:
        scrubbed = scrub_report_text(decoded, secrets)
        if scrubbed != decoded:
            path = scrubbed
    # Encoded URL delimiters can disguise credential-bearing queries or fragments.
    return _display(_PATH_SUFFIX.split(path, maxsplit=1)[0], secrets)


def _scrub_capture_text(text: str, secrets: list[str]) -> str:
    return scrub_report_text(_URL_QUERY.sub(r"\1", text), secrets)


def _request_metadata(raw: bytearray) -> dict:
    try:
        body = strict_json_loads(raw)
    except (ValueError, RecursionError):
        return {}
    return body if isinstance(body, dict) else {}


def _elapsed(start: int, end: int) -> float:
    return round((end - start) / 1_000_000, 3)


class _Capture:
    """Collect framed stream evidence after each successful downstream write."""

    def __init__(
        self,
        path: str,
        content_type: str,
        encoding: str,
        chunked: bool,
        *,
        max_bytes: int | None = None,
        max_frames: int | None = None,
    ) -> None:
        self._max_bytes = max_bytes
        self._max_frames = max_frames
        self.media_type = content_type.partition(";")[0].strip().lower()
        self.detected_dialect = detect_dialect(path, content_type, default="other")
        self.ndjson = self.media_type in _NDJSON_TYPES
        if self.ndjson and self.detected_dialect == "other":
            self.detected_dialect = "ollama-ndjson"
        self.dialect = "openai-chat" if self.detected_dialect == "other" else self.detected_dialect
        self.framer = None
        self.wire: list[WireChunk] = []
        self.streaming = self.media_type in _STREAM_TYPES
        self.sniff = chunked and not self.streaming
        self.prefix = bytearray()
        self.decoder = None
        self.gzip = encoding in {"gzip", "x-gzip"}
        self.deflate = encoding == "deflate"
        self.deflate_started = False
        self.available = True
        self.decoding_clean = True
        self.limited = False
        self.decoded_bytes = 0
        if self.streaming or self.sniff:
            if self.gzip:
                self.decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
            elif self.deflate:
                self.decoder = zlib.decompressobj()
            elif encoding not in {"", "identity"}:
                self.available = False
        if self.streaming and self.available:
            self.framer = NDJSONFramer() if self.ndjson else SSEFramer()

    def feed(self, data: bytes, now: int) -> None:
        if self.limited or not self.available or not (self.streaming or self.sniff) or not self.decoding_clean:
            return
        max_bytes = self._max_bytes if self._max_bytes is not None else _capture_limits()[0]
        try:
            pieces = (data,) if self.decoder is None else self._decode(data)
            for piece in pieces:
                self.decoded_bytes += len(piece)
                if self.decoded_bytes > max_bytes:
                    self._limit()
                    break
                self._feed_decoded(piece, now)
                if self.limited or not (self.sniff or self.streaming):
                    break
        except zlib.error:
            self.decoding_clean = False

    def _limit(self) -> None:
        self.limited = True
        self.prefix.clear()
        self.wire.clear()
        self.framer = None
        self.decoder = None

    def _feed_decoded(self, data: bytes, now: int) -> None:
        if self.sniff and self.framer is None:
            self.prefix.extend(data)
            candidate = bytes(self.prefix).removeprefix(b"\xef\xbb\xbf").lstrip(b"\r\n")
            if candidate.startswith(_SSE_PREFIXES):
                self.streaming = True
                self.framer = SSEFramer()
                data = bytes(self.prefix)
            elif len(self.prefix) < _READ_SIZE and (
                any(prefix.startswith(candidate) for prefix in _SSE_PREFIXES)
                or b"\xef\xbb\xbf".startswith(candidate)
            ):
                return
            self.sniff = False
            self.prefix.clear()
        if self.framer is not None:
            max_frames = self._max_frames if self._max_frames is not None else _capture_limits()[1]
            self.wire.extend(self.framer.feed(data, now))
            if len(self.wire) > max_frames:
                self._limit()

    def _decode(self, data: bytes):
        while True:
            if self.decoder.eof:
                if not data:
                    return
                if not self.gzip:
                    self.decoding_clean = False
                    return
                self.decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
            try:
                piece = self.decoder.decompress(data, _READ_SIZE)
                self.deflate_started = True
            except zlib.error:
                if self.deflate and not self.deflate_started:
                    # Fall back to raw RFC 1951 deflate if the upstream omitted the zlib header.
                    self.decoder = zlib.decompressobj(-zlib.MAX_WBITS)
                    self.deflate_started = True
                    piece = self.decoder.decompress(data, _READ_SIZE)
                else:
                    raise
            data = self.decoder.unused_data if self.decoder.eof else self.decoder.unconsumed_tail
            if piece:
                yield piece
            if not data and len(piece) < _READ_SIZE:
                return

    def document(self, header: TraceHeader, secrets: list[str], *, start: int, end: int, clean: bool) -> TraceDocument:
        assert self.framer is not None
        self.wire.extend(self.framer.finish(end))
        frames: list[TraceFrame] = []
        prev_ms, prev_text = 0.0, ""

        def scrub(text: str) -> str:
            return _scrub_capture_text(text, secrets)

        for chunk in self.wire:
            frame, prev_text = build_frame_from_chunk(
                _scrub_wire_chunk(chunk, self.dialect, secrets, scrub_text=scrub, ndjson=self.ndjson),
                seq=len(frames), dialect=self.dialect,
                prev_rel_ms=prev_ms, t0_ns=start, sglang_prev_text=prev_text,
            )
            if frame.parse_error:
                code, sep, detail = frame.parse_error.partition(": ")
                frame.parse_error = code + sep + scrub_report_text(detail, secrets)
            frame.norm = _scrub_normalized_data(frame.norm, self.dialect, secrets)
            frames.append(frame)
            prev_ms = frame.t_rel_ms
        clean = clean and self.decoding_clean and (self.decoder is None or self.decoder.eof)
        summary = assemble_summary(header, frames, total_ms=_elapsed(start, end), socket_eof_clean=clean,
                                   ndjson=self.ndjson)
        summary.assembled = _scrub_normalized_data(summary.assembled, self.dialect, secrets)
        summary.assembled["content_utf8_bytes"] = safe_utf8_len(summary.assembled["content_text"])
        return TraceDocument(header, frames, summary)


def _frame_metadata(frame: TraceFrame, dialect: str) -> dict:
    norm = frame.norm
    event = frame.sse_event
    if frame.is_done_sentinel:
        event = "[DONE]"
    elif not event or not is_protocol_event(dialect, event):
        event = norm.get("phase", "UNKNOWN")
    reason = norm.get("finish_reason")
    return {
        "seq": frame.seq, "t_rel_ms": frame.t_rel_ms, "dt_ms": frame.dt_ms, "event": event,
        "finish_reason": reason if is_protocol_enum(dialect, "finish_reason", reason) else None,
        "terminal": norm.get("phase") == "TERMINAL", "parse_error": bool(frame.parse_error),
        "content_bytes": safe_utf8_len(norm.get("text_delta") or ""),
        "tool_call_count": len(norm.get("tool_deltas") or []),
    }


def _dashboard_findings(findings: list[Finding]) -> list[dict]:
    # Detector messages/evidence can include provider-supplied names and parse excerpts.
    retained = []
    counts: dict[str, int] = {}
    for finding in findings:
        detector = finding.detector_id
        count = counts.get(detector, 0)
        if count < _FINDINGS_PER_DETECTOR:
            retained.append({
                "detector_id": detector, "code": finding.code, "severity": finding.severity,
                "message": _FINDING_DESCRIPTIONS[detector], "frame_seq": finding.frame_seq,
            })
            counts[detector] = count + 1
    return retained


def _issue_markdown(event: dict) -> str:
    request = _md_code_span(f"{event['method']} {event['path']}")
    ttft = event["ttft_ms"]
    ttft_note = "Unavailable" if ttft is None else f"{ttft:g} ms"
    lines = [
        "## inferdiff proxy incident", "", "### Request and stream", "",
        f"- Request: {request}",
        f"- HTTP status: {event['status']}",
        f"- Dialect: {event['dialect'] or 'Unknown'}",
        f"- Finish: {event['finish_reason'] or event['terminal_status'] or 'Unknown'}",
        f"- TTFT: {ttft_note}",
        f"- Total time: {event['total_ms']:g} ms",
        f"- Frames: {event['frame_count']}", "", "### Findings", "",
    ]
    for finding in event["findings"]:
        seq = finding["frame_seq"]
        frame = f" at frame {seq}" if seq is not None else ""
        lines.append(f"- **{finding['severity']} {finding['detector_id']}** `{finding['code']}`{frame}. "
                     f"{finding['message']}")
    if event["capture_status"] is not None:
        lines.append("No verdict. Capture was incomplete.")
    elif not event["findings"]:
        lines.append("No D1–D4 findings.")
    elif event["findings_count"] > len(event["findings"]):
        lines.append(f"\n{event['findings_count'] - len(event['findings'])} additional findings omitted.")
    return "\n".join(lines) + "\n"
