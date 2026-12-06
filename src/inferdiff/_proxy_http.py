"""HTTP wire framing, hop-by-hop filtering, and failover auth helpers for inferdiff proxy."""

from __future__ import annotations

import http.client
import socket
from urllib.parse import SplitResult, quote_plus, unquote_plus

from .recorder import _iter_chunked_body_strict
from .redact import is_sensitive_header

_HOP_HEADERS = {
    "connection", "expect", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}
_READ_SIZE = 8192
_RETRYABLE_STATUSES = {429, 502, 503, 504}
_UPSTREAM_HEADER = "X-Inferdiff-Upstream"
_API_KEY_HEADERS = {"api-key", "api_key", "x-api-key", "x-goog-api-key"}
_SENSITIVE_FALLBACK_QUERY_KEYS = frozenset({
    "key", "api_key", "api-key", "apikey", "x-api-key", "x-goog-api-key",
    "token", "access_token", "auth_token", "secret", "password", "passwd", "sig", "signature", "bearer",
})


class _UpstreamResponse(http.client.HTTPResponse):
    def _read_status(self):
        status_line = super()._read_status()
        # http.client normally skips only 100 Continue before the final response.
        while 100 <= status_line[1] < 200 and status_line[1] != 101:
            http.client.parse_headers(self.fp)
            status_line = super()._read_status()
        return status_line


class _IncompleteRequest(ValueError):
    """The downstream request body ended before its HTTP framing was complete."""


def _end_to_end(headers):
    connection_fields = {
        name.strip().lower()
        for value in headers.get_all("Connection", [])
        for name in value.split(",")
    }
    return [(name, value) for name, value in headers.items()
            if name.lower() not in _HOP_HEADERS | connection_fields | {"content-length"}]


def _framing(headers) -> tuple[bool, int | None]:
    codings = [part.strip().lower() for value in headers.get_all("Transfer-Encoding", [])
               for part in value.split(",")]
    lengths = [part.strip() for value in headers.get_all("Content-Length", []) for part in value.split(",")]
    if codings:
        if codings != ["chunked"] or lengths:
            raise ValueError("Unsupported HTTP transfer framing.")
        return True, None
    if not lengths:
        return False, None
    if any(not length.isascii() or not length.isdecimal() or len(length) > 20 for length in lengths):
        raise ValueError("Invalid HTTP Content-Length.")
    length = int(lengths[0])
    if any(int(value) != length for value in lengths):
        raise ValueError("Conflicting HTTP Content-Length values.")
    return False, length


def _body_chunks(fp, *, chunked: bool, length: int | None):
    if chunked:
        yield from _iter_chunked_body_strict(fp, _READ_SIZE)
        return
    remaining = length
    while remaining != 0:
        size = _READ_SIZE if remaining is None else min(remaining, _READ_SIZE)
        try:
            data = fp.read1(size)
        except (OSError, http.client.HTTPException):
            yield b"", False
            return
        if not data:
            break
        if remaining is not None:
            remaining -= len(data)
        yield data, True
    yield b"", remaining in (None, 0)


def _encode_chunk(data: bytes) -> bytes:
    return f"{len(data):X}\r\n".encode("ascii") + data + b"\r\n"


def _upstream_path(upstream: SplitResult, path: str) -> str:
    return "*" if path == "*" else upstream.path.rstrip("/") + path


def _fallback_auth(headers: list[tuple[str, str]], query: str, key: str) -> str:
    """Replace credentials in their existing carriers, strip leftover primary auth, or use Bearer auth."""
    replaced = False
    cleaned_headers: list[tuple[str, str]] = []
    for name, value in headers:
        low = name.lower()
        if low == "authorization":
            parts = value.split(None, 1)
            key_value = f"{parts[0]} {key}" if len(parts) == 2 else key
            cleaned_headers.append((name, key_value))
            replaced = True
        elif low in _API_KEY_HEADERS:
            cleaned_headers.append((name, key))
            replaced = True
        elif is_sensitive_header(low):
            # Strip other primary credential headers (e.g. Cookie, X-Auth-Token) so they never leak to fallback.
            continue
        else:
            cleaned_headers.append((name, value))
    headers[:] = cleaned_headers

    fields = [field for field in query.split("&") if field]
    cleaned_fields: list[str] = []
    for field in fields:
        name = field.partition("=")[0]
        low_name = unquote_plus(name).lower()
        if low_name in _API_KEY_HEADERS | {"key"}:
            cleaned_fields.append(f"{name}={quote_plus(key)}")
            replaced = True
        elif low_name in _SENSITIVE_FALLBACK_QUERY_KEYS:
            continue
        else:
            cleaned_fields.append(field)
    if not replaced:
        headers.append(("Authorization", f"Bearer {key}"))
    return "&".join(cleaned_fields)


def _primary_failure_reason(error: OSError | http.client.HTTPException) -> str:
    if isinstance(error, ConnectionRefusedError):
        return "ConnectionRefused"
    if isinstance(error, TimeoutError):
        return "Timeout"
    if isinstance(error, socket.gaierror):
        return "DNSFailure"
    if isinstance(error, http.client.RemoteDisconnected):
        return "RemoteDisconnected"
    if isinstance(error, http.client.HTTPException):
        return "UpstreamProtocolError"
    return "SocketError"
