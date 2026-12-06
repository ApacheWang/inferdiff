"""A local HTTP reverse proxy with an in-memory audit of streamed responses."""

from __future__ import annotations

import datetime
import hmac
import http.client
import http.server
import ipaddress
import json
import re
import statistics
import sys
import tempfile
import threading
import time
import uuid
from collections import deque
from contextlib import ExitStack, closing, suppress
from itertools import chain
from pathlib import Path
from urllib.parse import SplitResult, urlsplit

from ._http_server import ManagedHTTPServer
from ._proxy_capture import (
    _DETECTORS,
    _FRAME_LIMIT,
    _STREAM_TYPES,
    _Capture,
    _dashboard_findings,
    _display,
    _display_path,
    _elapsed,
    _frame_metadata,
    _header_secrets,
    _issue_markdown,
    _query_secrets,
    _request_metadata,
)
from ._proxy_http import (
    _HOP_HEADERS,
    _READ_SIZE,
    _RETRYABLE_STATUSES,
    _UPSTREAM_HEADER,
    _IncompleteRequest,
    _UpstreamResponse,
    _body_chunks,
    _encode_chunk,
    _end_to_end,
    _fallback_auth,
    _framing,
    _primary_failure_reason,
    _upstream_path,
)
from ._urls import RecorderError, validate_socket_timeout, validate_url
from .detectors import Finding, audit_trace
from .dialects import detect_dialect
from .metrics import METRICS_PATH, PROMETHEUS_CONTENT_TYPE, ProxyMetrics
from .redact import (
    extract_body_secret_values,
    extract_url_secret_values,
    has_control_chars,
    is_protocol_enum,
    scrub_report_data,
)
from .schema import (
    TraceHeader,
    extract_effective_params,
    write_trace,
)

__all__ = [
    "ProxyServer",
    "create_proxy_server",
    "_Capture",
    "_HOP_HEADERS",
    "_fallback_auth",
    "_query_secrets",
]

_RECENT_EVENT_LIMIT = 100
_CAPTURE_BYTES = 16 * 1024 * 1024
_CAPTURE_FRAMES = 32_768
_REQUEST_METADATA_BYTES = 4 * 1024 * 1024
_DASHBOARD_CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'"
_UI_ROOT = "/_inferdiff"
_UI_PAGES = {_UI_ROOT, _UI_ROOT + "/"}
_UI_STATUS = _UI_ROOT + "/status"
_UI_CLEAR = _UI_ROOT + "/clear"
_UI_EVENT_PREFIX = _UI_ROOT + "/event/"
_UI_ROUTES = _UI_PAGES | {_UI_STATUS, _UI_CLEAR}


def _json_bytes(data: dict) -> bytes:
    return json.dumps(data, allow_nan=False).encode("utf-8")


class ProxyServer(ManagedHTTPServer):
    def __init__(
        self, address: tuple[str, int], upstream: SplitResult, *, save_dir: Path | None,
        only_breaches: bool, timeout: float, max_requests: int, no_color: bool, no_ui: bool = False,
        fallback: SplitResult | None = None, fallback_api_key: str | None = None,
        no_metrics: bool = False, metrics_token: str | None = None,
    ) -> None:
        self.upstream = upstream
        self.fallback = fallback
        self.fallback_api_key = fallback_api_key
        self.save_dir = save_dir
        self.only_breaches = only_breaches
        self.socket_timeout = timeout
        self.max_requests = max_requests
        self.no_color = no_color
        self.ui_enabled = not no_ui
        self.lock = threading.Lock()
        self.requests_total = 0
        self.failovers_total = 0
        self.streaming_requests = 0
        self.p0_breaches = 0
        self.p1_warnings = 0
        self.active = 0
        self.recent_events: deque[dict] = deque(maxlen=_RECENT_EVENT_LIMIT)
        super().__init__(address, _ProxyHandler)
        self.metrics_authorization = f"Bearer {metrics_token}".encode("ascii") if metrics_token is not None else None
        loopback = ipaddress.ip_address(self.server_address[0]).is_loopback
        self.metrics = ProxyMetrics() if not no_metrics and (loopback or self.metrics_authorization) else None

    def handle_error(self, request, client_address) -> None:
        # socketserver's default traceback can include upstream URLs or credentials.
        if isinstance(sys.exc_info()[1], ConnectionError):
            return
        self.log("[PROXY ERROR] Request handler failed")

    def log(self, line: str) -> None:
        try:
            print(line, flush=True)
        except (OSError, UnicodeError, ValueError):
            pass

    def begin(self) -> bool:
        with self.lock:
            if self.max_requests and self.requests_total >= self.max_requests:
                return False
            self.requests_total += 1
            self.active += 1
            return True

    def record_failover(self) -> None:
        with self.lock:
            self.failovers_total += 1

    def update_active_streams(self, change: int) -> None:
        if self.metrics is not None:
            with self.lock:
                self.metrics.active_streams += change

    def render_metrics(self) -> bytes:
        assert self.metrics is not None
        with self.lock:
            return self.metrics.render(failovers_total=self.failovers_total)

    def complete(
        self, event: dict, streaming: bool, findings: list[Finding], line: str, *, dialect: str, upstream: str,
    ) -> None:
        with self.lock:
            if self.metrics is not None:
                self.metrics.record_request(dialect, upstream, streaming, findings, event["ttft_ms"])
            self.log(line)
            if self.ui_enabled:
                event["p0_breaches"] = sum(f.severity == "P0" for f in findings)
                event["p1_warnings"] = sum(f.severity == "P1" for f in findings)
                self.recent_events.appendleft(event)
                self.streaming_requests += streaming
                self.p0_breaches += event["p0_breaches"]
                self.p1_warnings += event["p1_warnings"]
            self.active -= 1
            stop = self.requests_total == self.max_requests and self.active == 0
        if stop:
            self.shutdown()

    def status(self) -> bytes:
        with self.lock:
            events = [{key: value for key, value in event.items() if key not in {"frames", "findings"}}
                      for event in self.recent_events]
            ttfts = [event["ttft_ms"] for event in events if event["ttft_ms"] is not None]
            snapshot = {
                "requests_total": self.requests_total,
                "failovers_total": self.failovers_total,
                "streaming_requests": self.streaming_requests,
                "p0_breaches": self.p0_breaches,
                "p1_warnings": self.p1_warnings,
                "median_ttft_ms": round(statistics.median(ttfts), 3) if ttfts else None,
                "recent_events": events,
            }
        return _json_bytes(snapshot)

    def event(self, event_id: str) -> dict | None:
        with self.lock:
            return next((event for event in self.recent_events if event["id"] == event_id), None)

    def clear_events(self) -> None:
        with self.lock:
            self.recent_events.clear()


class _ProxyHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: ProxyServer
    _upstream_role: str | None = None

    def setup(self) -> None:
        self.request.settimeout(self.server.socket_timeout)
        super().setup()

    def log_message(self, format, *args) -> None:
        # Even parse-time errors in BaseHTTPRequestHandler can include a raw target.
        pass

    def end_headers(self) -> None:
        if self._upstream_role is not None:
            self.send_header(_UPSTREAM_HEADER, self._upstream_role)
        super().end_headers()

    def __getattr__(self, name):
        if name.startswith("do_"):
            return self._forward
        raise AttributeError(name)

    def _local_response(
        self, status: int, data: bytes = b"", *, content_type: str = "application/json; charset=utf-8",
    ) -> None:
        self.close_connection = True
        self.send_response_only(status)
        if status != 204:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
        if status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if content_type.startswith("text/html;"):
            self.send_header("Content-Security-Policy", _DASHBOARD_CSP)
            self.send_header("X-Frame-Options", "DENY")
        self.send_header("Connection", "close")
        self.end_headers()
        if data and self.command != "HEAD":
            self.wfile.write(data)

    def _clear_origin_allowed(self) -> bool:
        origins = self.headers.get_all("Origin", [])
        if not origins:
            return True
        hosts = self.headers.get_all("Host", [])
        if len(origins) != 1 or len(hosts) != 1:
            return False
        origin, host = origins[0].lower(), hosts[0].lower()
        try:
            parsed = urlsplit(origin)
            hostname = parsed.hostname or ""
            loopback = hostname == "localhost" or ipaddress.ip_address(hostname).is_loopback
            name = f"[{hostname}]" if ":" in hostname else hostname
            port = parsed.port
        except ValueError:
            return False
        authority = f"{name}:{port}" if port is not None else name
        host_matches = host == authority or (port in {None, 80} and host in {name, f"{name}:80"})
        return loopback and host_matches and "%" not in hostname and origin == f"http://{authority}"

    def _serve_local(self, path: str) -> None:
        if path == METRICS_PATH:
            if self.command == "GET" and self.server.metrics is not None:
                expected = self.server.metrics_authorization
                authorization = self.headers.get_all("Authorization", [])
                if expected is not None and (
                    len(authorization) != 1 or not hmac.compare_digest(authorization[0].encode("latin-1"), expected)
                ):
                    self._local_response(401, b'{"error":"Unauthorized"}')
                else:
                    self._local_response(200, self.server.render_metrics(), content_type=PROMETHEUS_CONTENT_TYPE)
                return
        elif self.server.ui_enabled:
            if self.command == "GET":
                if path in _UI_PAGES:
                    from .proxy_ui import DASHBOARD_HTML

                    self._local_response(200, DASHBOARD_HTML, content_type="text/html; charset=utf-8")
                    return
                if path == _UI_STATUS:
                    self._local_response(200, self.server.status())
                    return
                if path.startswith(_UI_EVENT_PREFIX):
                    event = self.server.event(path.removeprefix(_UI_EVENT_PREFIX))
                    if event is not None:
                        self._local_response(200, _json_bytes({**event, "issue_markdown": _issue_markdown(event)}))
                        return
            if self.command == "POST" and path == _UI_CLEAR:
                if self._clear_origin_allowed():
                    self.server.clear_events()
                    self._local_response(204)
                else:
                    self._local_response(403, b'{"error":"Forbidden origin"}')
                return
        self._local_response(404, b'{"error":"Not found"}')

    def _forward(self) -> None:
        # BaseHTTPRequestHandler normalizes leading // for redirects. We send origin-form
        # targets to a fixed upstream, so retain the original path from the request line.
        target = self.requestline.split()[1]
        path, query_sep, query = target.partition("?")
        if path == METRICS_PATH or path in _UI_ROUTES or path.startswith(_UI_EVENT_PREFIX):
            self._serve_local(path)
            return
        star = self.command == "OPTIONS" and target == "*"
        if not (star or path.startswith("/")) or "#" in target or self.command == "CONNECT":
            self.send_error(400, "Expected an origin-form request target")
            return
        if not self.server.begin():
            self.send_error(503, "Proxy request limit reached")
            return

        upstream, fallback = self.server.upstream, self.server.fallback
        fallback_key = self.server.fallback_api_key
        secrets = _header_secrets(self.headers) + _query_secrets(query)
        for destination in (upstream, fallback):
            if destination is not None:
                destination_path = "/" if star else _upstream_path(destination, path)
                secrets.extend(_query_secrets(destination.query))
                secrets.extend(extract_url_secret_values(destination._replace(path=destination_path).geturl()))
        if fallback_key is not None:
            secrets.append(fallback_key)
        start = time.monotonic_ns()
        capture = None
        endpoint = None
        header_time = start
        status = 502
        clean = False
        raw_body = bytearray()
        request_spool = None
        response_chunks = None
        first_body_time = None
        response_started = False
        downstream_aborted = False
        primary_failure_reason = None
        try:
            try:
                request_chunked, request_length = _framing(self.headers)
            except ValueError:
                status = 400
                self.send_error(status, "Invalid request body framing")
                return
            if request_chunked:
                # The chunk parser can read ahead. End the downstream connection after this request.
                self.close_connection = True
            if fallback is not None:
                request_spool = tempfile.SpooledTemporaryFile(max_size=_REQUEST_METADATA_BYTES)
            request_body = self._read_request_body(request_chunked, request_length, raw_body, request_spool)
            with ExitStack() as upstream_io:
                self._upstream_role = "primary"
                try:
                    response = self._request_upstream(
                        upstream_io, upstream, target, request_chunked, request_length, request_body,
                    )
                except (OSError, http.client.HTTPException) as error:
                    if fallback is None:
                        raise
                    primary_failure_reason = _primary_failure_reason(error)
                else:
                    header_time = time.monotonic_ns()
                    if fallback is not None and response.status in _RETRYABLE_STATUSES:
                        primary_failure_reason = f"HTTP {response.status}"
                    elif fallback is not None and response.status == 200 and self.command != "HEAD":
                        try:
                            chunked, length = _framing(response.headers)
                        except ValueError:
                            primary_failure_reason = "UpstreamProtocolError"
                        else:
                            media_type = response.getheader("Content-Type", "").partition(";")[0].strip().lower()
                            if chunked or media_type in _STREAM_TYPES:
                                chunks = _body_chunks(response.fp, chunked=chunked, length=length)
                                first = next(chunks)
                                first_body_time = time.monotonic_ns()
                                if not first[0] and not first[1]:
                                    primary_failure_reason = "UpstreamBodyIncomplete"
                                else:
                                    response_chunks = chain((first,), chunks)
                    elif fallback is not None:
                        try:
                            _framing(response.headers)
                        except ValueError:
                            primary_failure_reason = "UpstreamProtocolError"

                # Only the request is replayed. Commit one set of response headers and never retry after that.
                if primary_failure_reason is not None:
                    if self.server.closing:
                        return
                    assert fallback is not None and request_spool is not None
                    upstream_io.close()
                    # A connect/write error can leave some of the client body unread.
                    for _ in request_body:
                        pass
                    self._upstream_role = "fallback"
                    self.server.record_failover()
                    upstream = fallback
                    request_spool.seek(0)
                    replay = iter(lambda: request_spool.read(_READ_SIZE), b"")
                    response = self._request_upstream(
                        upstream_io, upstream, target, request_chunked, request_length, replay, fallback_key,
                    )
                    header_time = time.monotonic_ns()
                    first_body_time = None

                if response.status == 101:
                    self.send_error(status, "Upstream protocol upgrades are unsupported")
                    return
                response_chunked, response_length = _framing(response.headers)
                secrets.extend(_header_secrets(response.headers))
                for name in ("Location", "Content-Location"):
                    for value in response.headers.get_all(name, []):
                        secrets.extend(extract_url_secret_values(value))
                        secrets.extend(_query_secrets(value.partition("?")[2].partition("#")[0]))
                status = response.status
                has_body = self.command != "HEAD" and not (100 <= status < 200 or status in (204, 304))
                if has_body:
                    upstream_path = _upstream_path(upstream, path)
                    endpoint = upstream._replace(path="/" if star else upstream_path, query="")
                    capture = _Capture(upstream_path, response.getheader("Content-Type", ""),
                                       response.getheader("Content-Encoding", "").strip().lower(), response_chunked)
                    if capture.streaming:
                        self.server.update_active_streams(1)
                downstream_chunked = has_body and response_length is None and self.request_version == "HTTP/1.1"
                response_started = True
                try:
                    self._send_headers(response, response_length, downstream_chunked, has_body)
                    if has_body:
                        if response_chunks is None:
                            response_chunks = _body_chunks(response.fp, chunked=response_chunked, length=response_length)
                        clean = self._relay_body(response_chunks, downstream_chunked, capture, first_body_time)
                    else:
                        clean = True
                except OSError:
                    downstream_aborted = True
        except _IncompleteRequest:
            status = 400
            self.send_error(status, "Incomplete request body")
        except (OSError, http.client.HTTPException, ValueError):
            if not response_started:
                status = 502
                self.send_error(status, "Upstream request failed")
        finally:
            if request_spool is not None:
                with suppress(OSError):
                    request_spool.close()
            failover_used = self._upstream_role == "fallback"
            self._upstream_role = None
            if not clean:
                self.close_connection = True
            if capture is not None and capture.streaming:
                self.server.update_active_streams(-1)
            dialect = (capture.detected_dialect if capture is not None
                       else detect_dialect(_upstream_path(upstream, path), default="other"))
            self._complete(capture, endpoint, path, status, start, header_time, clean, secrets, raw_body,
                           failover_used, primary_failure_reason, dialect,
                           downstream_aborted or (not clean and self.server.closing))

    def _read_request_body(self, chunked, length, raw_body, spool):
        for data, clean in _body_chunks(self.rfile, chunked=chunked, length=length or 0):
            if not clean:
                raise _IncompleteRequest()
            if data:
                remaining = _REQUEST_METADATA_BYTES + 1 - len(raw_body)
                if remaining > 0:
                    raw_body.extend(data[:remaining])
                if spool is not None:
                    spool.write(data)
                yield data

    def _request_upstream(self, stack, upstream, target, chunked, length, body, api_key=None):
        if self.server.closing:
            raise ConnectionAbortedError("Proxy listener is closing")
        path, query_sep, query = target.partition("?")
        outgoing_target = _upstream_path(upstream, path)
        outgoing_query = "" if path == "*" else "&".join(part for part in (upstream.query, query) if part)
        headers = _end_to_end(self.headers)
        if api_key is not None:
            outgoing_query = _fallback_auth(headers, outgoing_query, api_key)
        if path != "*" and (outgoing_query or query_sep):
            outgoing_target += "?" + outgoing_query

        conn_class = http.client.HTTPSConnection if upstream.scheme == "https" else http.client.HTTPConnection
        port = upstream.port or (443 if upstream.scheme == "https" else 80)
        conn = stack.enter_context(closing(conn_class(upstream.hostname, port, timeout=self.server.socket_timeout)))
        conn.response_class = _UpstreamResponse
        conn.putrequest(self.command, outgoing_target, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", upstream.netloc)
        for name, value in headers:
            if name.lower() != "host":
                conn.putheader(name, value)
        if chunked:
            conn.putheader("Transfer-Encoding", "chunked")
        elif length is not None:
            conn.putheader("Content-Length", str(length))
        conn.connect()
        assert conn.sock is not None
        stack.enter_context(self.server.track_upstream(conn.sock))
        conn.endheaders()
        for data in body:
            conn.send(_encode_chunk(data) if chunked else data)
        if chunked:
            conn.send(_encode_chunk(b""))
        return stack.enter_context(conn.getresponse())

    def _send_headers(self, response, length, chunked, has_body) -> None:
        self.send_response_only(response.status, response.reason)
        for name, value in _end_to_end(response.headers):
            if name.lower() != _UPSTREAM_HEADER.lower():
                self.send_header(name, value)
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        elif length is not None and (has_body or self.command == "HEAD" or response.status == 304):
            self.send_header("Content-Length", str(length))
        elif has_body:
            self.close_connection = True
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.flush()

    def _relay_body(self, chunks, downstream_chunked, capture: _Capture, first_body_time: int | None) -> bool:
        for data, clean in chunks:
            if not data:
                if clean and downstream_chunked:
                    self.wfile.write(_encode_chunk(b""))
                    self.wfile.flush()
                return clean
            now = first_body_time if first_body_time is not None else time.monotonic_ns()
            first_body_time = None
            try:
                self.wfile.write(_encode_chunk(data) if downstream_chunked else data)
                self.wfile.flush()
            finally:
                # Retain the last bytes read if the client disconnected during the write.
                was_streaming = capture.streaming
                capture.feed(data, now)
                if capture.streaming and not was_streaming:
                    self.server.update_active_streams(1)
        return False

    def _complete(
        self, capture, endpoint, path, status, start, header_time, clean, secrets, raw_body,
        failover_used, primary_failure_reason, dialect, interrupted,
    ) -> None:
        end = time.monotonic_ns()
        event = {"method": "[redacted]", "path": "[redacted]", "status": status, "ttft_ms": None,
                 "total_ms": _elapsed(start, end), "findings_count": 0}
        findings = []
        streaming = capture is not None and capture.streaming
        metadata_limited = len(raw_body) > _REQUEST_METADATA_BYTES
        capture_status = None
        if streaming and interrupted:
            capture_status = "interrupted"
        elif streaming and (capture.limited or metadata_limited):
            capture_status = "limited"
        elif streaming and capture.framer is None:
            capture_status = "unavailable"
        if self.server.ui_enabled:
            event.update(id=f"proxy_{uuid.uuid4().hex}", streaming=streaming, frame_count=0, finish_reason=None,
                         terminal_status=None, dialect=capture.dialect if streaming else None, frames=[], findings=[],
                         failover_used=failover_used, primary_failure_reason=primary_failure_reason,
                         capture_status=capture_status)
        try:
            body = {} if metadata_limited else _request_metadata(raw_body)
            secrets.extend(extract_body_secret_values(body))
            safe_path = _display_path(path, secrets)
            method = _display(self.command, secrets)
            event.update(method=method, path=safe_path)
            line = f"[HTTP {status}] {method} {safe_path}"
            if streaming and capture_status is None:
                trace_id = event.get("id") or f"proxy_{uuid.uuid4().hex}"
                assert endpoint is not None
                url = endpoint._replace(path=_display_path(endpoint.path, secrets)).geturl()
                header = TraceHeader(
                    trace_id, "proxy", datetime.datetime.now(datetime.timezone.utc).isoformat(), capture.dialect,
                    {"method": method, "url": _display(url, secrets), "effective_params": scrub_report_data(
                        extract_effective_params(body, capture.dialect), secrets,
                    )},
                    {"status_code": status, "content_type": _display(capture.media_type, secrets),
                     "t_headers_ms": _elapsed(start, header_time)},
                )
                doc = capture.document(header, secrets, start=start, end=end, clean=clean)
                findings = audit_trace(doc, only=_DETECTORS)
                event["ttft_ms"] = doc.summary.timing["ttft_effective_ms"]
                event["findings_count"] = len(findings)
                line = self._summary_line(event, findings, len(doc.frames))
                should_save = not self.server.only_breaches or any(f.severity in {"P0", "P1"} for f in findings)
                if self.server.save_dir is not None and should_save:
                    try:
                        write_trace(self.server.save_dir / f"{trace_id}.trace.jsonl", doc)
                    except (OSError, ValueError):
                        line += " [TRACE SAVE FAILED]"
                if self.server.ui_enabled:
                    frames = doc.frames
                    if len(frames) > _FRAME_LIMIT:
                        half = _FRAME_LIMIT // 2
                        frames = frames[:half] + frames[-half:]
                    assembled = doc.summary.assembled
                    event.update(frame_count=len(doc.frames), findings=_dashboard_findings(findings),
                                 frames=[_frame_metadata(frame, capture.dialect) for frame in frames])
                    for field in ("finish_reason", "terminal_status"):
                        value = assembled.get(field)
                        if is_protocol_enum(capture.dialect, field, value):
                            event[field] = value
            elif streaming:
                line = f"[CAPTURE {capture_status.upper()}] {method} {safe_path}"
        except (ValueError, TypeError, OverflowError, RecursionError):
            line = "[CAPTURE ERROR] Could not audit request safely"
            if self.server.ui_enabled and streaming:
                event["capture_status"] = "unavailable"
        finally:
            self.server.complete(event, streaming, findings, line, dialect=dialect,
                                 upstream="fallback" if failover_used else "primary")

    def _summary_line(self, event: dict, findings: list[Finding], frames: int) -> str:
        subject = f"{event['method']} {event['path']}"
        if findings:
            finding = findings[0]
            kind = "BREACH" if finding.severity == "P0" else "WARNING"
            tag = f"{finding.severity} {kind} {finding.detector_id}"
            detail = finding.code.lower().replace("_", " ")
            line = f"{subject} -> {detail}"
        else:
            ttft = event["ttft_ms"]
            if event["status"] == 200:
                tag = f"PASS {ttft:.0f}ms TTFT" if ttft is not None else "PASS"
            else:
                tag = f"HTTP {event['status']}"
            line = f"{subject} ({frames} frames)"
        if not self.server.no_color and sys.stdout.isatty():
            color = "31" if findings and findings[0].severity == "P0" else "33" if findings else "32"
            tag = f"\x1b[{color}m{tag}\x1b[0m"
        return f"[{tag}] {line}"


def _validate_upstream_url(url: str) -> SplitResult:
    target = validate_url(url)
    if target.fragment or any(char.isspace() for char in url):
        raise RecorderError("Upstream URL must contain no whitespace or fragment.")
    return target


def create_proxy_server(
    upstream: str, *, host: str = "127.0.0.1", port: int = 8787, save_dir: str | Path | None = None,
    only_breaches: bool = False, timeout: float = 120, max_requests: int = 0, no_color: bool = False,
    no_ui: bool = False, fallback_url: str | None = None, fallback_api_key: str | None = None,
    no_metrics: bool = False, metrics_token: str | None = None,
) -> ProxyServer:
    """Bind a proxy to an address. The caller owns the serving loop and cleanup."""
    target = _validate_upstream_url(upstream)
    fallback = _validate_upstream_url(fallback_url) if fallback_url is not None else None
    if fallback_api_key is not None:
        if fallback is None:
            raise RecorderError("--fallback-api-key requires --fallback-url.")
        if (not isinstance(fallback_api_key, str) or not fallback_api_key.strip()
                or has_control_chars(fallback_api_key) or any(ord(char) > 255 for char in fallback_api_key)):
            raise RecorderError("Invalid fallback API key.")
    if metrics_token is not None and (
        not isinstance(metrics_token, str) or re.fullmatch(r"[!-~]+", metrics_token) is None
    ):
        raise RecorderError("Invalid --metrics-token. Use a nonempty ASCII token without whitespace.")
    if not 0 <= port <= 65535:
        raise RecorderError("Proxy port must be between 0 and 65535.")
    try:
        validate_socket_timeout(timeout)
    except ValueError as error:
        raise RecorderError(str(error)) from None
    if max_requests < 0:
        raise RecorderError("Proxy request limit must be nonnegative.")
    directory = Path(save_dir) if save_dir else None
    if directory is not None:
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError:
            raise RecorderError("Could not create proxy trace directory.") from None
    try:
        return ProxyServer((host, port), target, save_dir=directory, only_breaches=only_breaches,
                           timeout=timeout, max_requests=max_requests, no_color=no_color, no_ui=no_ui,
                           fallback=fallback, fallback_api_key=fallback_api_key,
                           no_metrics=no_metrics, metrics_token=metrics_token)
    except OSError:
        raise RecorderError("Could not bind proxy listener.") from None
