"""Monotonic-clock HTTP streaming recorder with strict RFC 9112 framing, SSE/NDJSON framers, and per-frame flush."""

from __future__ import annotations

import dataclasses
import datetime
import http.client
import json
import math
import re
import secrets
import socket
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import unquote_plus, urlsplit

from ._probe_data import PROBE_URL_FIELDS, probe_url
from ._urls import RecorderError, gemini_request_url, validate_socket_timeout, validate_url
from .dialects import detect_dialect, normalize_payload
from .probes import (
    BackendProbe, CompositeBackendProbe, LinuxProcIoProbe, LmcacheMpProbe, MooncakeStoreProbe, NullProbe,
)
from .probes._task import TTFT_HOOK_BUDGET, ProbeTask, run_ttft_hook
from .redact import (
    extract_body_secret_values,
    extract_header_secret_values,
    extract_url_secret_values,
    has_control_chars,
    is_protocol_enum,
    is_protocol_event,
    redact_headers,
    sanitize_url_for_error,
    sanitize_url_for_export,
    scrub_known_secrets,
    scrub_protocol_payload,
    scrub_report_data,
    scrub_report_text,
)
from .schema import (
    MAX_TRACE_BYTES,
    MAX_TRACE_LINE_BYTES,
    TraceDocument,
    TraceFrame,
    TraceHeader,
    assemble_summary,
    body_sha256,
    canonical_json_bytes,
    canonical_json_line,
    empty_usage,
    extract_effective_params,
    frame_has_effective_payload,
    has_lone_surrogate,
    safe_utf8_len,
    strict_json_loads,
    validate_backend_probe,
)

# RFC 9110 HTTP field-name token characters
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_MANAGED_HEADERS = frozenset({"content-length", "transfer-encoding", "host"})
_MAX_CHUNK_LINE_BYTES = 16384
_MAX_CHUNK_SIZE_DIGITS = 16
_MAX_TRAILER_BYTES = 65536
_SSE_LINE_RE = re.compile(r"[^\r\n]+")
_SSE_DELIMITER = re.compile(br"[\r\n]")
MAX_WIRE_FRAME_BYTES = 1024 * 1024
MAX_CAPTURE_BYTES = 32 * 1024 * 1024
MAX_CAPTURE_FRAMES = 32768
# One EOF phase can make five default HTTP calls plus a local snapshot.
_PROBE_HOOK_BUDGET = 12.0
# The built-in TTFT hooks only schedule work or return immediately.
_NONBLOCKING_TTFT_HOOKS = frozenset({
    CompositeBackendProbe.sample_ttft, LinuxProcIoProbe.sample_ttft,
    LmcacheMpProbe.sample_ttft, MooncakeStoreProbe.sample_ttft,
})
# Only the built-ins accept the recorder's monotonic EOF time.
_EOF_CUTOFF_HOOKS = frozenset({CompositeBackendProbe.sample_eof, LinuxProcIoProbe.sample_eof})


class RecorderHTTPError(RecorderError):
    """A non-200 HTTP response received before recording could begin."""

    def __init__(self, status_code: int, url: str, known_secrets: Sequence[str] = ()) -> None:
        self.status_code = status_code
        endpoint = scrub_report_text(sanitize_url_for_error(url), known_secrets)
        super().__init__(
            f"HTTP {status_code} from {endpoint} (expected HTTP 200 for streaming capture)"
        )


def validate_and_merge_headers(
    base: Mapping[str, str],
    extra: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """Validate RFC 9110 header names/values, merge case-insensitively, and reject framing overrides."""
    merged: Dict[str, Tuple[str, str]] = {}
    for k, v in base.items():
        merged[k.lower()] = (k, v)

    if extra:
        for raw_k, raw_v in extra.items():
            if not isinstance(raw_k, str) or not isinstance(raw_v, str):
                raise RecorderError("HTTP headers must be string key/value pairs.")
            k = raw_k.strip()
            v = raw_v.strip()
            if not k or not _HEADER_NAME_RE.match(k):
                raise RecorderError(f"Invalid HTTP header name: {k!r}")
            if has_control_chars(v):
                raise RecorderError(f"Invalid control characters in HTTP header value for {k!r}.")
            low = k.lower()
            if low in _MANAGED_HEADERS:
                raise RecorderError(f"Header {k!r} is managed internally by inferdiff and cannot be overridden.")
            merged[low] = (k, v)

    return {orig_k: val for orig_k, val in merged.values()}


def _decode_safe(data: bytes) -> Tuple[str, bool]:
    """Decode UTF-8 bytes cleanly; fall back to surrogateescape on invalid byte sequences."""
    try:
        return data.decode("utf-8"), False
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="surrogateescape"), True


@dataclass
class WireChunk:
    """One framed raw wire record (either an SSE block or an NDJSON line)."""

    t_mono_ns: int
    sse_event: Optional[str]
    payload_text: str
    raw_wire: str
    is_incomplete: bool = False
    invalid_utf8: bool = False
    framing_error: Optional[str] = None


def _scrub_wire_chunk(
    wc: WireChunk,
    dialect: str,
    known_secrets: Sequence[str],
    *,
    scrub_text: Callable[[str], str] | None = None,
    ndjson: bool | None = None,
) -> WireChunk:
    payload = scrub_protocol_payload(wc.payload_text, dialect, known_secrets, scrub_text=scrub_text)

    def clean(text: str) -> str:
        return scrub_text(text) if scrub_text else scrub_known_secrets(text, known_secrets, min_length=1)

    is_ndjson = (dialect == "ollama-ndjson") if ndjson is None else ndjson
    if is_ndjson:
        wire = payload + wc.raw_wire[len(wc.payload_text):] if wc.payload_text else clean(wc.raw_wire)
        return dataclasses.replace(wc, raw_wire=wire, payload_text=payload)

    lines = iter(payload.split("\n"))

    def scrub_line(match: re.Match[str]) -> str:
        line = match[0]
        field, separator, value = line.partition(":")
        if field == "data":
            safe = next(lines, "")
            return field + separator + (" " if value.startswith(" ") else "") + safe
        if field == "event" and is_protocol_event(dialect, value.removeprefix(" ")):
            return line
        if separator and field in {"", "event", "id", "retry"}:
            return field + separator + clean(value)
        return clean(line)

    event = wc.sse_event
    if event and not is_protocol_event(dialect, event):
        event = clean(event)
    wire = _SSE_LINE_RE.sub(scrub_line, wc.raw_wire)
    return dataclasses.replace(wc, sse_event=event, raw_wire=wire, payload_text=payload)


def _scrub_normalized_data(data: dict[str, Any], dialect: str, known_secrets: Sequence[str]) -> dict[str, Any]:
    """Scrub freely supplied strings, including reflections split across events."""
    clean = {}
    for key, value in data.items():
        if key in {"phase", "usage", "reported_usage"} or is_protocol_enum(dialect, key, value):
            clean[key] = value
        elif key == "closed_events":
            clean[key] = [
                event if event == "[DONE]" or is_protocol_event(dialect, event) else scrub_report_text(event, known_secrets)
                for event in value
            ]
        else:
            clean[key] = scrub_report_data(value, known_secrets)
    return clean


class SSEFramer:
    """Incremental WHATWG SSE byte framer resilient to split UTF-8, mixed CRLF/LF/CR, and sticky packets."""

    def __init__(self, *, max_frame_bytes: int = MAX_WIRE_FRAME_BYTES) -> None:
        self._max_frame_bytes = max_frame_bytes
        self._oversized = False
        self._discard_line = False
        self._bom_checked = False
        self._bom_buf = bytearray()
        self._line_buf = bytearray()
        self._pending_cr = False
        self._discard_next_lf = False
        self._block_raw = bytearray()
        self._event_name: Optional[str] = None
        self._data_suffixes: List[bytes] = []
        self._has_data = False
        self._has_meaningful_field = False
        self._pending_dispatch: Optional[Tuple[int, Optional[str], List[bytes], bytearray]] = None

    def feed(self, chunk: bytes, t_mono_ns: int) -> List[WireChunk]:
        if not chunk:
            return []
        events: List[WireChunk] = []
        data = chunk

        if not self._bom_checked:
            buffered = len(self._bom_buf)
            prefix_len = 3 - buffered
            self._bom_buf.extend(data[:prefix_len])
            if len(self._bom_buf) < 3:
                if b"\xef\xbb\xbf".startswith(bytes(self._bom_buf)):
                    return events
            if self._bom_buf == b"\xef\xbb\xbf":
                data = data[prefix_len:]
            elif buffered:
                data = bytes(self._bom_buf) + data[prefix_len:]
            self._bom_buf.clear()
            self._bom_checked = True

        i = 0
        n = len(data)
        while i < n:
            b = data[i]
            if self._pending_cr:
                self._pending_cr = False
                if b == 0x0A:
                    if self._pending_dispatch is not None:
                        ts, ev, sufs, raw = self._pending_dispatch
                        raw.append(0x0A)
                        self._pending_dispatch = None
                        events.append(self._emit(ts, ev, sufs, raw, incomplete=False))
                    elif self._discard_next_lf:
                        self._discard_next_lf = False
                    else:
                        self._block_raw.append(0x0A)
                    i += 1
                    continue
                self._discard_next_lf = False
                if self._pending_dispatch is not None:
                    ts, ev, sufs, raw = self._pending_dispatch
                    self._pending_dispatch = None
                    events.append(self._emit(ts, ev, sufs, raw, incomplete=False))

            if self._oversized:
                if b in (0x0D, 0x0A):
                    if not self._discard_line:
                        events.append(WireChunk(t_mono_ns, None, "", "", framing_error="wire_frame_too_large"))
                        self._oversized = False
                    self._discard_line = False
                    self._pending_cr = b == 0x0D
                    self._discard_next_lf = self._pending_cr
                    i += 1
                else:
                    self._discard_line = True
                    delimiter = _SSE_DELIMITER.search(data, i)
                    i = delimiter.start() if delimiter else n
                continue

            if b == 0x0D:  # CR
                line = bytes(self._line_buf)
                self._line_buf.clear()
                self._pending_cr = True
                if not line:
                    self._block_raw.append(0x0D)
                    if self._has_data:
                        self._pending_dispatch = (t_mono_ns, self._event_name, self._data_suffixes, self._block_raw)
                        self._block_raw = bytearray()
                        self._event_name = None
                        self._data_suffixes = []
                        self._has_data = False
                        self._has_meaningful_field = False
                    else:
                        # Discard paired LF of this non-data/comment-only CRLF blank line
                        self._discard_next_lf = True
                        self._reset_block()
                else:
                    self._block_raw.extend(line)
                    self._block_raw.append(0x0D)
                    self._handle_line(line)
                i += 1
            elif b == 0x0A:  # LF
                line = bytes(self._line_buf)
                self._line_buf.clear()
                if not line:
                    self._block_raw.append(0x0A)
                    if self._has_data:
                        events.append(self._emit(t_mono_ns, self._event_name, self._data_suffixes, self._block_raw, incomplete=False))
                    self._reset_block()
                else:
                    self._block_raw.extend(line)
                    self._block_raw.append(0x0A)
                    self._handle_line(line)
                i += 1
            else:
                delimiter = _SSE_DELIMITER.search(data, i)
                end = delimiter.start() if delimiter else n
                if len(self._block_raw) + len(self._line_buf) + end - i > self._max_frame_bytes:
                    self._line_buf.clear()
                    self._reset_block()
                    self._oversized = True
                    self._discard_line = True
                else:
                    self._line_buf.extend(data[i:end])
                i = end
        return events

    def finish(self, t_end_ns: int) -> List[WireChunk]:
        events: List[WireChunk] = []
        if not self._bom_checked and self._bom_buf:
            leftover = bytes(self._bom_buf)
            self._bom_buf.clear()
            self._bom_checked = True
            events.extend(self.feed(leftover, t_end_ns))
        if self._pending_dispatch is not None:
            ts, ev, sufs, raw = self._pending_dispatch
            self._pending_dispatch = None
            self._pending_cr = False
            events.append(self._emit(ts, ev, sufs, raw, incomplete=False))
        if self._oversized:
            events.append(WireChunk(t_end_ns, None, "", "", framing_error="wire_frame_too_large"))
            self._oversized = False
            self._discard_line = False
        if self._line_buf:
            line = bytes(self._line_buf)
            self._line_buf.clear()
            self._block_raw.extend(line)
            self._handle_line(line)
        # Preserve both unterminated data: blocks AND unterminated event:/field tails as incomplete evidence
        if self._has_data or self._has_meaningful_field:
            events.append(self._emit(t_end_ns, self._event_name, self._data_suffixes, self._block_raw, incomplete=True))
        self._reset_block()
        self._pending_cr = False
        self._discard_next_lf = False
        return events

    def _reset_block(self) -> None:
        self._block_raw = bytearray()
        self._event_name = None
        self._data_suffixes = []
        self._has_data = False
        self._has_meaningful_field = False

    def _handle_line(self, line: bytes) -> None:
        if not line or line.startswith(b":"):
            return
        self._has_meaningful_field = True
        colon = line.find(b":")
        if colon == -1:
            field, suffix = line, b""
        else:
            field, suffix = line[:colon], line[colon + 1 :]
        if field == b"data":
            self._has_data = True
            self._data_suffixes.append(suffix)
        elif field == b"event":
            val = suffix[1:] if suffix.startswith(b" ") else suffix
            dec, _ = _decode_safe(val)
            self._event_name = dec if dec != "" else None

    @staticmethod
    def _emit(
        t_mono_ns: int,
        event: Optional[str],
        suffixes: List[bytes],
        raw_blk: bytearray,
        *,
        incomplete: bool,
    ) -> WireChunk:
        stripped_lines = [s[1:] if s.startswith(b" ") else s for s in suffixes]
        payload_text, bad_p = _decode_safe(b"\n".join(stripped_lines))
        raw_wire, bad_r = _decode_safe(bytes(raw_blk))
        return WireChunk(
            t_mono_ns=t_mono_ns,
            sse_event=event,
            payload_text=payload_text,
            raw_wire=raw_wire,
            is_incomplete=incomplete,
            invalid_utf8=bad_p or bad_r,
        )


class NDJSONFramer:
    """Strict incremental line-delimited JSON byte framer for Ollama /api/chat and /api/generate."""

    def __init__(self, *, max_frame_bytes: int = MAX_WIRE_FRAME_BYTES) -> None:
        self._max_frame_bytes = max_frame_bytes
        self._buf = bytearray()
        self._oversized = False

    def feed(self, chunk: bytes, t_mono_ns: int) -> List[WireChunk]:
        out: List[WireChunk] = []
        start = 0
        while start < len(chunk):
            nl = chunk.find(b"\n", start)
            end = len(chunk) if nl == -1 else nl + 1
            if not self._oversized:
                if len(self._buf) + end - start > self._max_frame_bytes:
                    self._oversized = True
                    self._buf.clear()
                else:
                    self._buf.extend(chunk[start:end])
            if nl == -1:
                break
            start = end
            if self._oversized:
                out.append(WireChunk(t_mono_ns, None, "", "", framing_error="wire_frame_too_large"))
                self._oversized = False
                continue
            raw_line = bytes(self._buf)
            self._buf.clear()
            # Consume exact single LF or CRLF delimiter; reject embedded bare CR (e.g. \r\r\n)
            if raw_line.endswith(b"\r\n"):
                content = raw_line[:-2]
            else:
                content = raw_line[:-1]
            if not content.strip():
                if b"\r" in content:
                    raw_wire, bad_r = _decode_safe(raw_line)
                    out.append(
                        WireChunk(
                            t_mono_ns=t_mono_ns,
                            sse_event=None,
                            payload_text="",
                            raw_wire=raw_wire,
                            is_incomplete=False,
                            invalid_utf8=bad_r,
                            framing_error="invalid_ndjson_cr",
                        )
                    )
                continue
            has_bare_cr = b"\r" in content
            payload_text, bad_p = _decode_safe(content)
            raw_wire, bad_r = _decode_safe(raw_line)
            out.append(
                WireChunk(
                    t_mono_ns=t_mono_ns,
                    sse_event=None,
                    payload_text=payload_text,
                    raw_wire=raw_wire,
                    is_incomplete=False,
                    invalid_utf8=bad_p or bad_r,
                    framing_error="invalid_ndjson_cr" if has_bare_cr else None,
                )
            )
        return out

    def finish(self, t_end_ns: int) -> List[WireChunk]:
        if self._oversized:
            self._oversized = False
            return [WireChunk(t_end_ns, None, "", "", framing_error="wire_frame_too_large")]
        if not self._buf:
            return []
        raw_line = bytes(self._buf)
        self._buf.clear()
        if not raw_line.strip():
            return []
        has_bare_cr = b"\r" in raw_line
        payload_text, bad_p = _decode_safe(raw_line)
        raw_wire, bad_r = _decode_safe(raw_line)
        if has_bare_cr:
            return [
                WireChunk(
                    t_mono_ns=t_end_ns,
                    sse_event=None,
                    payload_text=payload_text,
                    raw_wire=raw_wire,
                    is_incomplete=False,
                    invalid_utf8=bad_p or bad_r,
                    framing_error="invalid_ndjson_cr",
                )
            ]
        # Compatibility choice: accept a valid final JSON object without trailing LF (some Ollama proxies)
        is_inc = False
        try:
            obj = strict_json_loads(payload_text)
            if not isinstance(obj, dict):
                is_inc = True
        except Exception:
            is_inc = True
        return [
            WireChunk(
                t_mono_ns=t_end_ns,
                sse_event=None,
                payload_text=payload_text,
                raw_wire=raw_wire,
                is_incomplete=is_inc,
                invalid_utf8=bad_p or bad_r,
            )
        ]


def _parse_content_length_headers(resp: http.client.HTTPResponse) -> Tuple[Optional[int], bool]:
    """Normalize Content-Length headers per RFC 9112. Returns (expected_len, framing_valid)."""
    raw_headers = resp.headers.get_all("Content-Length") or []
    if not raw_headers:
        return None, True
    values: List[int] = []
    for hdr in raw_headers:
        for part in hdr.split(","):
            tok = part.strip()
            # Reject non-digits or absurdly long integers before int() conversion
            if not tok or not tok.isdigit() or len(tok) > 20:
                return None, False
            try:
                values.append(int(tok))
            except ValueError:
                return None, False
    if not values:
        return None, False
    if len(set(values)) > 1:
        return None, False
    return values[0], True


def _iter_chunked_body_strict(fp: Any, read_size: int = 8192) -> Iterator[Tuple[bytes, bool]]:
    """Strict RFC 9112 §7.1 incremental chunked decoder reading via read1().

    Yields (confirmed_body_bytes, True) incrementally, and yields a final sentinel (b"", clean_eof)
    where clean_eof is True ONLY when 0-chunk AND terminating CRLF after trailers are explicitly observed.
    Never passes HTTP chunk delimiters to the application framer and never raises uncaught LineTooLong.
    """
    buf = bytearray()
    state = "CHUNK_SIZE"
    chunk_rem = 0
    trailer_bytes = 0

    def _fill() -> bool:
        try:
            data = fp.read1(read_size) if hasattr(fp, "read1") else fp.read(read_size)
        except (socket.timeout, TimeoutError, OSError, http.client.HTTPException):
            return False
        if not data:
            return False
        buf.extend(data)
        return True

    while True:
        if state == "CHUNK_SIZE":
            idx = buf.find(b"\r\n")
            if idx == -1:
                if len(buf) - int(buf.endswith(b"\r")) > _MAX_CHUNK_LINE_BYTES:
                    yield b"", False
                    return
                if not _fill():
                    yield b"", False
                    return
                continue
            if idx > _MAX_CHUNK_LINE_BYTES:
                yield b"", False
                return
            size_line = bytes(buf[:idx])
            del buf[: idx + 2]
            semi = size_line.find(b";")
            size_part = (size_line[:semi] if semi != -1 else size_line).strip()
            if (not 0 < len(size_part) <= _MAX_CHUNK_SIZE_DIGITS
                    or any(c not in b"0123456789abcdefABCDEF" for c in size_part)):
                yield b"", False
                return
            chunk_size = int(size_part, 16)
            if chunk_size == 0:
                state = "TRAILER"
            else:
                chunk_rem = chunk_size
                state = "CHUNK_DATA"

        elif state == "CHUNK_DATA":
            if not buf:
                if not _fill():
                    yield b"", False
                    return
            take = min(chunk_rem, len(buf))
            if take > 0:
                out = bytes(buf[:take])
                del buf[:take]
                chunk_rem -= take
                yield out, True
            if chunk_rem == 0:
                state = "CHUNK_CRLF"

        elif state == "CHUNK_CRLF":
            while len(buf) < 2:
                if not _fill():
                    yield b"", False
                    return
            if buf[:2] != b"\r\n":
                yield b"", False
                return
            del buf[:2]
            state = "CHUNK_SIZE"

        elif state == "TRAILER":
            idx = buf.find(b"\r\n")
            if idx == -1:
                if trailer_bytes + len(buf) > _MAX_TRAILER_BYTES:
                    yield b"", False
                    return
                if not _fill():
                    # Missing terminating CRLF after 0\r\n (or truncated trailer)
                    yield b"", False
                    return
                continue
            trailer_bytes += idx + 2
            if trailer_bytes > _MAX_TRAILER_BYTES:
                yield b"", False
                return
            del buf[: idx + 2]
            if idx == 0:
                # Explicitly observed final empty CRLF terminating chunked body!
                yield b"", True
                return


def build_frame_from_chunk(
    chunk: WireChunk,
    *,
    seq: int,
    dialect: str,
    prev_rel_ms: float,
    t0_ns: int,
    sglang_prev_text: str,
) -> Tuple[TraceFrame, str]:
    """Convert one framed WireChunk into a TraceFrame + updated sglang cumulative text."""
    t_rel_ms = round(max(0, chunk.t_mono_ns - t0_ns) / 1_000_000.0, 3)
    dt_ms = round(max(0.0, t_rel_ms - prev_rel_ms), 3) if seq > 0 else t_rel_ms

    empty_norm = dataclasses.asdict(normalize_payload("openai-chat", {}, sse_event=None))
    empty_norm["phase"] = "UNKNOWN"
    empty_norm["usage"] = empty_usage()

    if chunk.framing_error:
        return (
            TraceFrame(
                seq=seq,
                t_rel_ms=t_rel_ms,
                dt_ms=dt_ms,
                sse_event=chunk.sse_event,
                raw_wire=chunk.raw_wire,
                is_done_sentinel=False,
                parse_error=chunk.framing_error,
                norm=empty_norm,
            ),
            sglang_prev_text,
        )

    if chunk.is_incomplete:
        return (
            TraceFrame(
                seq=seq,
                t_rel_ms=t_rel_ms,
                dt_ms=dt_ms,
                sse_event=chunk.sse_event,
                raw_wire=chunk.raw_wire,
                is_done_sentinel=False,
                parse_error="incomplete_event",
                norm=empty_norm,
            ),
            sglang_prev_text,
        )

    if chunk.invalid_utf8:
        return (
            TraceFrame(
                seq=seq,
                t_rel_ms=t_rel_ms,
                dt_ms=dt_ms,
                sse_event=chunk.sse_event,
                raw_wire=chunk.raw_wire,
                is_done_sentinel=False,
                parse_error="invalid_utf8",
                norm=empty_norm,
            ),
            sglang_prev_text,
        )

    if dialect not in ("ollama-ndjson", "anthropic-messages", "gemini-sse") and chunk.payload_text == "[DONE]":
        done_norm = dict(empty_norm)
        done_norm["phase"] = "TERMINAL"
        done_norm["closed_events"] = ["[DONE]"]
        done_norm["is_done_sentinel"] = True
        return (
            TraceFrame(
                seq=seq,
                t_rel_ms=t_rel_ms,
                dt_ms=dt_ms,
                sse_event=chunk.sse_event,
                raw_wire=chunk.raw_wire,
                is_done_sentinel=True,
                parse_error=None,
                norm=done_norm,
            ),
            sglang_prev_text,
        )

    try:
        payload_obj = strict_json_loads(chunk.payload_text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        return (
            TraceFrame(
                seq=seq,
                t_rel_ms=t_rel_ms,
                dt_ms=dt_ms,
                sse_event=chunk.sse_event,
                raw_wire=chunk.raw_wire,
                is_done_sentinel=False,
                parse_error=f"invalid_json: {msg}",
                norm=empty_norm,
            ),
            sglang_prev_text,
        )

    if not isinstance(payload_obj, dict):
        return (
            TraceFrame(
                seq=seq,
                t_rel_ms=t_rel_ms,
                dt_ms=dt_ms,
                sse_event=chunk.sse_event,
                raw_wire=chunk.raw_wire,
                is_done_sentinel=False,
                parse_error="json_not_object",
                norm=empty_norm,
            ),
            sglang_prev_text,
        )

    if has_lone_surrogate(payload_obj):
        return (
            TraceFrame(
                seq=seq,
                t_rel_ms=t_rel_ms,
                dt_ms=dt_ms,
                sse_event=chunk.sse_event,
                raw_wire=chunk.raw_wire,
                is_done_sentinel=False,
                parse_error="invalid_unicode_surrogate",
                norm=empty_norm,
            ),
            sglang_prev_text,
        )

    try:
        norm_obj = normalize_payload(
            dialect,
            payload_obj,
            sse_event=chunk.sse_event,
            prev_text=sglang_prev_text,
        )
    except (ValueError, TypeError, OverflowError, RecursionError) as exc:
        return (
            TraceFrame(
                seq=seq,
                t_rel_ms=t_rel_ms,
                dt_ms=dt_ms,
                sse_event=chunk.sse_event,
                raw_wire=chunk.raw_wire,
                is_done_sentinel=False,
                parse_error=f"normalize_error: {type(exc).__name__}",
                norm=empty_norm,
            ),
            sglang_prev_text,
        )
    new_prev = sglang_prev_text
    if (dialect == "sglang-native" and not norm_obj.protocol_error
            and isinstance(payload_obj.get("text"), str) and payload_obj["text"]):
        new_prev = payload_obj["text"]

    norm_dict = dataclasses.asdict(norm_obj)
    return (
        TraceFrame(
            seq=seq,
            t_rel_ms=t_rel_ms,
            dt_ms=dt_ms,
            sse_event=chunk.sse_event,
            raw_wire=chunk.raw_wire,
            is_done_sentinel=norm_obj.is_done_sentinel,
            parse_error=norm_obj.protocol_error,
            norm=norm_dict,
        ),
        new_prev,
    )


def _probe_payload(hook: Callable[[], Any]) -> dict[str, Any] | None:
    def sanitize(value: Any) -> Any:
        if isinstance(value, dict):
            result = {}
            for key, item in value.items():
                if key in PROBE_URL_FIELDS:
                    if isinstance(item, str) and (url := probe_url(item)) is not None:
                        result[key] = url
                else:
                    result[key] = sanitize(item)
            return result
        if isinstance(value, list):
            return [sanitize(item) for item in value]
        return value

    def collect() -> tuple[dict[str, Any] | None]:
        value = hook()
        validate_backend_probe(value, "recording")
        return (sanitize(value),)

    deadline = time.monotonic() + _PROBE_HOOK_BUDGET
    data = ProbeTask(collect, "inferdiff-probe-metadata").wait_until(deadline)
    return data[0] if data is not None else {"status": "probe_error"}


def record_stream(
    *,
    url: str,
    request_body: Dict[str, Any],
    out_path: Optional[Union[str, Path]] = None,
    headers: Optional[Mapping[str, str]] = None,
    dialect: str = "auto",
    label: str = "",
    timeout: float = 120.0,
    probe: Optional[BackendProbe] = None,
    known_secrets: Sequence[str] = (),
) -> TraceDocument:
    """Send one streaming POST via stdlib http.client and record per-frame flushed .trace.jsonl."""
    parsed = validate_url(url)
    if not (isinstance(timeout, (int, float)) and not isinstance(timeout, bool) and math.isfinite(timeout) and timeout > 0):
        raise RecorderError("Timeout must be a positive finite number.")
    try:
        validate_socket_timeout(timeout)
    except ValueError as exc:
        raise RecorderError(str(exc)) from None

    if not isinstance(request_body, dict):
        raise RecorderError("Request body must be a JSON object.")

    is_gemini = dialect == "gemini-sse" or (dialect == "auto" and detect_dialect(parsed.path) == "gemini-sse")
    outgoing_secrets = [*known_secrets, *extract_url_secret_values(url), *extract_body_secret_values(request_body)]
    query_key = None
    if is_gemini:
        url, query_key = gemini_request_url(url)
        parsed = urlsplit(url)
        query_fields = [field for field in parsed.query.split("&")
                        if field and unquote_plus(field.partition("=")[0]).lower() != "alt"]
        query = "&".join([*query_fields, "alt=sse"])
        parsed = parsed._replace(query=query)
        url = parsed.geturl()

    body = dict(request_body)
    if "stream" in body and body["stream"] is not True:
        raise RecorderError("Request body must have stream=true for streaming capture.")
    if is_gemini:
        # Gemini selects SSE in the URL and has no top-level stream field.
        body.pop("stream", None)
    else:
        body["stream"] = True

    body_bytes = canonical_json_bytes(body)
    req_path = parsed.path or "/"
    if parsed.query:
        req_path = f"{req_path}?{parsed.query}"

    default_headers: Dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream, application/x-ndjson",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    send_headers = validate_and_merge_headers(default_headers, headers)
    if query_key and not any(name.lower() == "x-goog-api-key" for name in send_headers):
        send_headers = validate_and_merge_headers(send_headers, {"x-goog-api-key": query_key})
    if is_gemini and any(name.lower() == "x-goog-api-key" and not value.isascii()
                         for name, value in send_headers.items()):
        raise RecorderError("Gemini API keys must contain only ASCII characters.")

    outgoing_secrets.extend(extract_header_secret_values(send_headers, min_length=1))

    conn: http.client.HTTPConnection
    if parsed.scheme == "https":
        conn = http.client.HTTPSConnection(
            parsed.hostname,
            parsed.port or 443,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
    else:
        conn = http.client.HTTPConnection(
            parsed.hostname,
            parsed.port or 80,
            timeout=timeout,
        )

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    trace_id = f"tr_{now_utc.strftime('%Y%m%dT%H%M%SZ')}_{secrets.token_hex(3)}"
    recorded_at = now_utc.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    if type(probe) is NullProbe:
        probe = None
    probe_topology = None
    probe_pre_ok = False
    if probe is not None:
        probe_topology = _probe_payload(lambda: probe.describe_topology())

        def sample_pre() -> bool:
            probe.sample_pre()
            return True

        deadline = time.monotonic() + _PROBE_HOOK_BUDGET
        probe_pre_ok = ProbeTask(sample_pre, "inferdiff-probe-pre").wait_until(deadline) is True

    try:
        conn.connect()
        t0_ns = time.monotonic_ns()
        conn.request("POST", req_path, body=body_bytes, headers=send_headers)
        resp = conn.getresponse()
        t_headers_ns = time.monotonic_ns()
    except (OSError, http.client.HTTPException, UnicodeError) as exc:
        conn.close()
        endpoint = scrub_report_text(sanitize_url_for_error(url), outgoing_secrets)
        raise RecorderError(
            f"HTTP connection/request failed for {endpoint} ({type(exc).__name__})"
        ) from None
    except BaseException:
        conn.close()
        raise

    fh = None
    frames: List[TraceFrame] = []
    frame_offsets: List[int] = []
    header_size = 0
    written_bytes = 0
    summary_budget = min(MAX_TRACE_LINE_BYTES, MAX_TRACE_BYTES // 2)
    prev_rel_ms = 0.0
    sglang_prev = ""
    bytes_read = 0
    capture_limited = False
    socket_eof_clean = True
    probe_ttft_sampled = False
    ttft_task: ProbeTask[bool] | None = None
    ttft_deadline = 0.0
    summary = None
    interrupted_exc: Optional[BaseException] = None

    try:
        status_code = resp.status
        content_type = resp.getheader("Content-Type") or ""
        resolved_dialect = detect_dialect(parsed.path, content_type) if dialect == "auto" else dialect
        t_headers_ms = round((t_headers_ns - t0_ns) / 1_000_000.0, 3)

        # Streaming capture strictly requires HTTP 200; never expose raw query or response body in errors
        if status_code != 200:
            raise RecorderHTTPError(status_code, url, outgoing_secrets)

        redacted_req_headers = redact_headers(send_headers)
        safe_stored_url = sanitize_url_for_export(url)
        header = TraceHeader(
            trace_id=trace_id,
            label=label,
            recorded_at_utc=recorded_at,
            dialect=resolved_dialect,
            request={
                "method": "POST",
                "url": safe_stored_url,
                "headers_redacted": redacted_req_headers,
                "body_sha256": body_sha256(body),
                "body": body,
                "effective_params": extract_effective_params(body, resolved_dialect),
            },
            response_meta={
                "status_code": status_code,
                "content_type": content_type,
                "t_headers_ms": t_headers_ms,
            },
            backend_probe=probe_topology,
        )
        if outgoing_secrets or is_gemini:
            header.label = scrub_known_secrets(header.label, outgoing_secrets, min_length=1)
            header.request = {key: scrub_report_data(value, outgoing_secrets) for key, value in header.request.items()}
            media_type, separator, parameters = content_type.partition(";")
            if media_type.strip().lower() in {"text/event-stream", "application/x-ndjson"}:
                header.response_meta["content_type"] = media_type + separator + scrub_report_text(parameters, outgoing_secrets)
            else:
                header.response_meta["content_type"] = scrub_report_text(content_type, outgoing_secrets)
            header.backend_probe = scrub_report_data(header.backend_probe, outgoing_secrets)

        media_type = content_type.partition(";")[0].strip().lower()
        ndjson = resolved_dialect == "ollama-ndjson" or (
            resolved_dialect == "sglang-native" and media_type in {"application/x-ndjson", "application/ndjson"}
        )
        framer = NDJSONFramer() if ndjson else SSEFramer()

        expected_len: Optional[int] = None
        cl_valid = True

        def _emit_chunk(wc: WireChunk) -> None:
            nonlocal prev_rel_ms, sglang_prev, probe_ttft_sampled, ttft_task, ttft_deadline, capture_limited, written_bytes
            # Keep protocol control values intact for offline as well as live detection.
            if outgoing_secrets or is_gemini:
                wc = _scrub_wire_chunk(wc, resolved_dialect, outgoing_secrets, ndjson=ndjson)
            tf, sglang_prev = build_frame_from_chunk(
                wc,
                seq=len(frames),
                dialect=resolved_dialect,
                prev_rel_ms=prev_rel_ms,
                t0_ns=t0_ns,
                sglang_prev_text=sglang_prev,
            )
            prev_rel_ms = tf.t_rel_ms
            if outgoing_secrets or is_gemini:
                if tf.parse_error:
                    code, separator, detail = tf.parse_error.partition(": ")
                    tf.parse_error = code + separator + scrub_report_text(detail, outgoing_secrets)
                # Normalized values may decode escaping beyond the wire value's encoding.
                tf.norm = _scrub_normalized_data(tf.norm, resolved_dialect, outgoing_secrets)
            if fh is not None:
                line = canonical_json_line(tf.to_dict()) + "\n"
                if len(line) > MAX_TRACE_LINE_BYTES or written_bytes + len(line) > MAX_TRACE_BYTES - summary_budget:
                    capture_limited = True
                    return
                fh.write(line)
                fh.flush()
                written_bytes += len(line)
                frame_offsets.append(written_bytes)
            frames.append(tf)
            if probe is not None and probe_pre_ok and not probe_ttft_sampled and frame_has_effective_payload(tf.norm):
                probe_ttft_sampled = True
                try:
                    hook = probe.sample_ttft
                    if getattr(hook, "__func__", None) in _NONBLOCKING_TTFT_HOOKS:
                        hook()
                    else:
                        ttft_deadline = time.monotonic() + TTFT_HOOK_BUDGET
                        ttft_task = ProbeTask(lambda: run_ttft_hook(hook), "inferdiff-probe-ttft")
                except Exception:
                    pass  # The frame has already been captured and flushed.

        def _retain_chunks(chunks: List[WireChunk]) -> None:
            nonlocal capture_limited
            for chunk in chunks:
                if len(frames) >= MAX_CAPTURE_FRAMES:
                    capture_limited = True
                    break
                _emit_chunk(chunk)
                if capture_limited:
                    break

        def _capture_body(data: bytes) -> bool:
            nonlocal bytes_read, capture_limited
            remaining = MAX_CAPTURE_BYTES - bytes_read
            bytes_read += len(data)
            _retain_chunks(framer.feed(data[:remaining], time.monotonic_ns()))
            capture_limited = capture_limited or len(data) > remaining
            return not capture_limited

        if not resp.chunked:
            expected_len, cl_valid = _parse_content_length_headers(resp)
            socket_eof_clean = cl_valid
        if out_path is not None:
            line = canonical_json_line(header.to_dict()) + "\n"
            header_size = written_bytes = len(line)
            if header_size > min(MAX_TRACE_LINE_BYTES, MAX_TRACE_BYTES - summary_budget):
                raise RecorderError("The trace header exceeds the saved trace size limit.")
            out_p = Path(out_path)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            fh = out_p.open("w", encoding="utf-8", newline="\n")
            fh.write(line)
            fh.flush()

        try:
            if resp.chunked:
                for body_chunk, ok in _iter_chunked_body_strict(resp.fp, 8192):
                    if not body_chunk:
                        if not ok:
                            socket_eof_clean = False
                        break
                    if not _capture_body(body_chunk):
                        break
            else:
                while True:
                    to_read = 8192
                    if expected_len is not None:
                        rem = expected_len - bytes_read
                        if rem <= 0:
                            break
                        to_read = min(8192, rem)
                    try:
                        raw = resp.fp.read1(to_read) if hasattr(resp.fp, "read1") else resp.read1(to_read)
                    except (http.client.HTTPException, socket.timeout, TimeoutError, OSError):
                        socket_eof_clean = False
                        break
                    if not raw:
                        break
                    if not _capture_body(raw):
                        break

                if expected_len is not None and bytes_read != expected_len:
                    socket_eof_clean = False
        except BaseException as exc:
            socket_eof_clean = False
            interrupted_exc = exc

        # Always finalize trailing partial frames and summary so flushed evidence is never stranded
        t_end_ns = time.monotonic_ns()
        if not capture_limited:
            _retain_chunks(framer.finish(t_end_ns))

        probe_summary = None
        if probe is not None:
            if not probe_pre_ok:
                probe_summary = {"status": "probe_error"}
            elif ttft_task is not None and ttft_task.wait_until(ttft_deadline) is None:
                probe_summary = {"status": "ttft_unavailable"}
            else:
                def sample_eof() -> Any:
                    hook = probe.sample_eof
                    if getattr(hook, "__func__", None) in _EOF_CUTOFF_HOOKS:
                        return hook(cutoff=t_end_ns / 1_000_000_000)
                    return hook()

                probe_summary = _probe_payload(sample_eof)
        total_ms = round((t_end_ns - t0_ns) / 1_000_000.0, 3)
        while True:
            summary = assemble_summary(
                header,
                frames,
                total_ms=total_ms,
                socket_eof_clean=socket_eof_clean and not capture_limited,
                backend_probe_summary=probe_summary,
                ndjson=ndjson,
            )
            summary.capture_limited = capture_limited
            if outgoing_secrets or is_gemini:
                # Reassembled text can recreate a reflected key split over multiple events.
                summary.assembled = _scrub_normalized_data(summary.assembled, resolved_dialect, outgoing_secrets)
                summary.assembled["content_utf8_bytes"] = safe_utf8_len(summary.assembled["content_text"])
                summary.backend_probe = scrub_report_data(summary.backend_probe, outgoing_secrets)
            if fh is None:
                break
            line = canonical_json_line(summary.to_dict()) + "\n"
            if len(line) <= min(MAX_TRACE_LINE_BYTES, MAX_TRACE_BYTES - written_bytes):
                fh.write(line)
                fh.flush()
                break
            capture_limited = True
            # Keep a complete, readable prefix when serialization inflates the retained wire.
            if probe_summary is not None:
                probe_summary = None
            elif frames:
                keep = len(frames) // 2
                del frames[keep:]
                del frame_offsets[keep:]
                written_bytes = frame_offsets[-1] if frame_offsets else header_size
                fh.seek(written_bytes)
                fh.truncate()
            else:
                raise RecorderError("The trace summary exceeds the saved trace size limit.")
    finally:
        try:
            if fh is not None:
                fh.close()
        finally:
            try:
                resp.close()
            except OSError:
                pass
            finally:
                conn.close()

    if interrupted_exc is not None:
        raise interrupted_exc
    if capture_limited:
        raise RecorderError("Recorder stopped at a local capture limit.")

    assert summary is not None
    return TraceDocument(header=header, frames=frames, summary=summary)
