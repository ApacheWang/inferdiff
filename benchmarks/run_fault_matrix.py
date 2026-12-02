"""Run a fixed HTTP 200 fault corpus and measure inferdiff over loopback."""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import platform
import queue
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

SOURCE = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SOURCE))

from inferdiff import record_stream

ENV = {**os.environ, "PYTHONPATH": str(SOURCE)}
CLI = [sys.executable, "-m", "inferdiff"]
CHAT = "openai-chat"
RESPONSES = "openai-responses"
ANTHROPIC = "anthropic-messages"
SGLANG = "sglang-native"
OLLAMA = "ollama-ndjson"
ROUTES = {
    CHAT: "/v1/chat/completions",
    RESPONSES: "/v1/responses",
    ANTHROPIC: "/v1/messages",
    SGLANG: "/generate",
    OLLAMA: "/api/chat",
}
REQUEST = {"model": "fixture", "stream": True, "messages": [{"role": "user", "content": "Hello"}]}
DONE = b"data: [DONE]\n\n"


def json_bytes(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def sse(value: dict, *, named: bool = False) -> bytes:
    prefix = f"event: {value['type']}\n".encode("ascii") if named else b""
    return prefix + b"data: " + json_bytes(value) + b"\n\n"


def event(kind: str, **fields) -> bytes:
    return sse({"type": kind, **fields}, named=True)


def chat(text: str = "", *, finish: str | None = None, **fields) -> bytes:
    choice = {"index": 0, "delta": {"content": text, **fields}, "finish_reason": finish}
    return sse({"choices": [choice]})


def usage(tokens: int) -> bytes:
    return sse({"choices": [], "usage": {"prompt_tokens": 3, "completion_tokens": tokens, "total_tokens": tokens + 3}})


@dataclass
class Reply:
    parts: tuple[bytes, ...]
    content_type: str = "text/event-stream"
    chunked: bool = False
    truncated: bool = False
    stall: bool = False
    gap: float = 0.0
    sent_ns: list[int] = field(default_factory=list)
    requests: list[bytes] = field(default_factory=list)
    authorizations: list[str | None] = field(default_factory=list)


@dataclass(frozen=True)
class Verdict:
    name: str
    dialect: str
    expected: tuple[str, ...]
    expected_exit: int
    actual: tuple[str, ...]
    actual_exit: int
    extra_ok: bool = True

    @property
    def passed(self) -> bool:
        return self.expected == self.actual and self.expected_exit == self.actual_exit and self.extra_ok


@contextmanager
def origin():
    routes: dict[str, Reply] = {}
    release_stalls = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.connection.settimeout(10)

        def log_message(self, format, *args):
            pass

        def do_POST(self):
            request = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            reply = routes.get(self.path)
            if reply is None:
                self.send_error(404)
                return
            reply.requests.append(request)
            reply.authorizations.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.send_header("Content-Type", reply.content_type)
            self.send_header("Connection", "close")
            self.close_connection = True
            if reply.chunked:
                self.send_header("Transfer-Encoding", "chunked")
            else:
                size = sum(map(len, reply.parts))
                self.send_header("Content-Length", str(size + (128 if reply.truncated else 0)))
            self.end_headers()
            if reply.stall:
                release_stalls.wait(10)
                return
            with suppress(ConnectionError):
                for index, part in enumerate(reply.parts):
                    if index and reply.gap:
                        release_stalls.wait(reply.gap)
                    if reply.chunked:
                        part = f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n"
                    reply.sent_ns.append(time.perf_counter_ns())
                    self.wfile.write(part)
                if reply.chunked:
                    self.wfile.write(b"0\r\n\r\n")

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.daemon_threads = False
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.025})
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", routes
        finally:
            release_stalls.set()
            server.shutdown()
            thread.join()


def cli(*args: str, data: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([*CLI, *args], input=data, capture_output=True, env=ENV, timeout=20)


@contextmanager
def post(base: str, path: str):
    url = urlsplit(base)
    with closing(http.client.HTTPConnection(url.hostname, url.port, timeout=10)) as connection:
        connection.request("POST", url.path.rstrip("/") + path, body=json_bytes(REQUEST),
                           headers={"Content-Type": "application/json"})
        with connection.getresponse() as response:
            yield response


def outcome(run: subprocess.CompletedProcess, field: str) -> tuple[str, ...]:
    try:
        findings = json.loads(run.stdout)[field]
    except (ValueError, KeyError, TypeError) as exc:
        raise RuntimeError(f"Unexpected CLI output ({run.returncode}): {run.stderr!r} {run.stdout[:256]!r}") from exc
    return tuple(sorted({finding.get("detector_id") or finding["code"] for finding in findings}))


@dataclass(frozen=True)
class FaultCase:
    name: str
    dialect: str
    reply: Reply
    expected: tuple[str, ...] = ()
    expected_exit: int = 0
    request: dict | None = None
    content: str | None = None
    stdin: bool = False
    reported_completion: int | str | None = None

    @property
    def path(self) -> str:
        return f"/faults/{self.name}{ROUTES[self.dialect]}"


def ndjson(payload: dict) -> bytes:
    return json_bytes(payload) + b"\r\n"


def anthropic_text_stream() -> tuple[bytes, ...]:
    return (
        event("message_start", message={"id": "msg_demo", "role": "assistant", "content": [],
                                        "usage": {"input_tokens": 8}}),
        event("content_block_start", index=0, content_block={"type": "text", "text": ""}),
        event("content_block_delta", index=0, delta={"type": "text_delta", "text": "hello"}),
        event("content_block_stop", index=0),
        event("message_delta", delta={"stop_reason": "end_turn"}, usage={"output_tokens": 1}),
        event("message_stop"),
    )


def fault_cases() -> tuple[FaultCase, ...]:
    fixed_request = {"text": "Generate one item per token.",
                     "sampling_params": {"ignore_eos": True, "max_new_tokens": 64}, "stream": True}
    anthropic = anthropic_text_stream()
    text = "café and snow ☃"
    # Split inside é, including the CRLF SSE delimiters and a separate comment.
    unicode_event = (
        b'data: {"choices":[{"index":0,"delta":{"content":"'
        + text.encode("utf-8")
        + b'"}}]}\r\n\r\n'
    )
    split = unicode_event.index("é".encode("utf-8")) + 1
    fragments = (unicode_event[:split], unicode_event[split:])
    # Simulate a relay decoding each read separately, then re-encoding U+FFFD as valid UTF-8.
    lossy = tuple(part.decode("utf-8", errors="replace").encode("utf-8") for part in fragments)
    ndtype = "application/x-ndjson"
    sglang_text = sse({"text": "hello", "meta_info": {"completion_tokens": 1}})
    ollama_text = ndjson({"message": {"role": "assistant", "content": "hello"}, "done": False})
    ollama_done = ndjson({"message": {"role": "assistant", "content": ""}, "done": True, "done_reason": "stop",
                          "prompt_eval_count": 8, "eval_count": 1})
    return (
        FaultCase(
            "chat-truncated-tool", CHAT,
            Reply((chat(tool_calls=[{"index": 0, "id": "call_demo", "type": "function",
                                    "function": {"name": "configure", "arguments": '{"port":'}}]),
                   chat(finish="stop"), DONE)),
            ("D1",), 2,
        ),
        FaultCase("chat-ghost-usage", CHAT, Reply((chat(finish="stop"), usage(3), DONE)), ("D2",), 2),
        FaultCase(
            "sglang-fixed-budget-short", SGLANG,
            Reply((sse({"text": "short output", "meta_info": {"prompt_tokens": 8, "completion_tokens": 4,
                                                               "finish_reason": {"type": "length"}}}), DONE)),
            ("D3",), 3, request=fixed_request,
        ),
        FaultCase("chat-midstream-tcp-drop", CHAT, Reply((chat("partial"),), truncated=True), ("D4",), 2),
        FaultCase("chat-duplicate-done", CHAT, Reply((chat("hello", finish="stop"), DONE, DONE)), ("D4",), 2),
        FaultCase("chat-missing-done", CHAT, Reply((chat("hello", finish="stop"),)), ("D4",), 2),
        FaultCase(
            "chat-lossy-split-utf8", CHAT, Reply((*lossy, chat(finish="stop"), DONE), chunked=True),
            ("D2",), 2, stdin=True,
        ),
        FaultCase(
            "responses-missing-arguments-done", RESPONSES,
            Reply((event("response.output_item.added", output_index=0,
                         item={"type": "function_call", "id": "fc_demo", "call_id": "call_demo",
                               "name": "configure", "arguments": ""}),
                   event("response.function_call_arguments.delta", output_index=0, item_id="fc_demo",
                         delta='{"port":443}'),
                   event("response.completed", response={"id": "resp_demo", "status": "completed"}))),
            ("D1",), 2,
        ),
        FaultCase(
            "responses-terminal-status-mismatch", RESPONSES,
            Reply((event("response.output_text.delta", delta="hello"),
                   event("response.completed", response={"id": "resp_demo", "status": "incomplete"}))),
            ("D4",), 2,
        ),
        FaultCase(
            "anthropic-truncated-tool", ANTHROPIC,
            Reply((anthropic[0], event("content_block_start", index=0, content_block={
                "type": "tool_use", "id": "tool_demo", "name": "configure", "input": {},
            }), event("content_block_delta", index=0, delta={"type": "input_json_delta", "partial_json": '{"port":'}),
                anthropic[3], event("message_delta", delta={"stop_reason": "tool_use"}, usage={"output_tokens": 2}),
                anthropic[5])),
            ("C9", "D1"), 2,
        ),
        FaultCase("anthropic-missing-message-stop", ANTHROPIC, Reply(anthropic[:-1]), ("D4",), 2),
        FaultCase(
            "sglang-cumulative-rewrite", SGLANG,
            Reply((sglang_text, sse({"text": "world", "meta_info": {"finish_reason": {"type": "stop"}}}), DONE)),
            ("D4",), 2,
        ),
        FaultCase(
            "ollama-ghost-eval-count", OLLAMA,
            Reply((ndjson({"message": {"role": "assistant", "content": ""}, "done": True, "done_reason": "stop",
                           "prompt_eval_count": 8, "eval_count": 3}),), content_type=ndtype),
            ("D2",), 2,
        ),
        FaultCase("ollama-missing-done", OLLAMA, Reply((ollama_text,), content_type=ndtype), ("D4",), 2),
        FaultCase(
            "healthy-chat-split-utf8", CHAT,
            Reply((b": keep-alive\r\n\r\n", *fragments, chat(finish="stop"), usage(4), DONE), chunked=True),
            content=text, reported_completion=4,
        ),
        FaultCase(
            "healthy-responses", RESPONSES,
            Reply((event("response.output_text.delta", delta="hello"),
                   event("response.completed", response={"id": "resp_demo", "status": "completed"}))),
            content="hello", reported_completion="unknown",
        ),
        FaultCase("healthy-anthropic", ANTHROPIC, Reply(anthropic), content="hello"),
        FaultCase(
            "healthy-sglang", SGLANG,
            Reply((sglang_text, sse({"text": "hello", "meta_info": {"prompt_tokens": 8, "completion_tokens": 1,
                                                                   "finish_reason": {"type": "stop"}}}), DONE)),
            content="hello",
        ),
        FaultCase("healthy-ollama", OLLAMA, Reply((ollama_text, ollama_done), content_type=ndtype), content="hello"),
    )


def measure_detection(base: str, routes: dict[str, Reply], directory: Path) -> list[Verdict]:
    verdicts = []
    for case in fault_cases():
        routes[case.path] = case.reply
        if case.stdin:
            with post(base, case.path) as response:
                extra_ok = response.status == 200
                raw = response.read()
            result = cli("audit", "-", "--json", "--strict", data=raw)
        else:
            trace = directory / f"{case.name}.trace.jsonl"
            doc = record_stream(url=base + case.path, request_body=case.request or REQUEST, out_path=trace, timeout=5)
            extra_ok = doc.header.response_meta["status_code"] == 200 and doc.header.dialect == case.dialect
            if case.content is not None:
                extra_ok = extra_ok and doc.summary.assembled["content_text"] == case.content
            if case.reported_completion is not None:
                extra_ok = (extra_ok and doc.summary.assembled["observed_delta_frames"] == 1 and
                            doc.summary.assembled["reported_usage"]["completion_tokens"] == case.reported_completion)
            result = cli("audit", str(trace), "--json", "--strict")
        verdicts.append(Verdict(case.name, case.dialect, case.expected, case.expected_exit,
                                outcome(result, "findings"), result.returncode, extra_ok))

    under_test = "chat-buffered-burst"
    fragments = ("steady ",) * 24
    # This fixture intentionally paces the baseline. The relay re-batches the same bytes
    # into six data events and emits them in one transport write.
    paced = Reply(tuple(chat(piece) for piece in fragments) + (chat(finish="stop"), usage(24), DONE), gap=0.015)
    burst = Reply((b"".join(chat("".join(fragments[i:i + 4])) for i in range(0, len(fragments), 4))
                   + chat(finish="stop") + usage(24) + DONE,))
    traces, outputs, statuses = [], [], []
    for label, reply in (("paced", paced), ("burst", burst)):
        route = f"/faults/{under_test}-{label}{ROUTES[CHAT]}"
        routes[route] = reply
        trace = directory / f"{under_test}-{label}.trace.jsonl"
        doc = record_stream(url=base + route, request_body=REQUEST, out_path=trace, timeout=5)
        traces.append(str(trace))
        outputs.append(doc.summary.assembled["content_text"])
        statuses.append(doc.header.response_meta["status_code"])
    result = cli("diff", *traces, "--json", "--fail-on", "p1")
    verdicts.append(Verdict(under_test, CHAT, ("D5",), 3, outcome(result, "pair_findings"), result.returncode,
                            statuses == [200, 200] and outputs == ["".join(fragments)] * 2
                            and not outcome(result, "before_findings") and not outcome(result, "after_findings")))
    return verdicts


@contextmanager
def proxy(upstream: str, requests: int, *extra: str):
    command = [*CLI, "proxy", "--upstream", upstream, "--port", "0", "--no-ui", "--no-color",
               "--max-requests", str(requests), *extra]
    with subprocess.Popen(command, env=ENV, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          encoding="utf-8", errors="replace") as process:
        output: list[str] = []
        readiness: queue.Queue[int | None] = queue.Queue()

        def read_output():
            assert process.stdout is not None
            for line in process.stdout:
                output.append(line)
                match = re.fullmatch(r"inferdiff proxy listening on port (\d+)\s*", line)
                if match is not None:
                    readiness.put(int(match[1]))
            readiness.put(None)

        reader = threading.Thread(target=read_output, name="proxy-output", daemon=True)
        reader.start()
        try:
            try:
                port = readiness.get(timeout=10)
            except queue.Empty:
                raise RuntimeError("Proxy did not announce its listener") from None
            if port is None:
                raise RuntimeError(f"Proxy exited before listening: {''.join(output)}")
            yield f"http://127.0.0.1:{port}"
            process.wait(timeout=10)
            if process.returncode:
                reader.join(timeout=2)
                raise RuntimeError(f"Proxy exited with status {process.returncode}: {''.join(output)}")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
            reader.join(timeout=2)


def verify_failover(base: str, routes: dict[str, Reply]) -> list[tuple[str, bool]]:
    results = []
    expected = (chat("fallback"), chat(finish="stop"), DONE)
    mechanisms = (
        ("No body bytes before primary TCP close", Reply((), truncated=True)),
        ("No body bytes before primary read timeout", Reply((chat("not emitted"),), stall=True)),
    )
    for name, primary in mechanisms:
        fallback = Reply(expected)
        routes[f"/primary{ROUTES[CHAT]}"] = primary
        routes[f"/fallback{ROUTES[CHAT]}"] = fallback
        with proxy(f"{base}/primary", 1, "--timeout", "0.5", "--fallback-url", f"{base}/fallback",
                   "--fallback-api-key", "benchmark-local-key") as listener:
            with post(listener, ROUTES[CHAT]) as response:
                role = response.getheader("X-Inferdiff-Upstream")
                status, data = response.status, response.read()
        request_body = json_bytes(REQUEST)
        results.append((name, (
            status == 200 and role == "fallback" and data == b"".join(expected)
            and not primary.sent_ns and primary.requests == fallback.requests == [request_body]
            and primary.authorizations == [None] and fallback.authorizations == ["Bearer benchmark-local-key"]
        )))
    return results


def measure_proxy(base: str, routes: dict[str, Reply], frames: int, pairs: int) -> tuple[list[float], float, float]:
    """Match frame indices in alternating direct/proxy runs on the same host clock."""
    payload = tuple(chat(f"frame {index}") for index in range(frames))
    expected = (*payload, chat(finish="stop"), DONE)
    raw_path = f"/throughput{ROUTES[CHAT]}"

    def arrivals(endpoint: str) -> tuple[list[float], int]:
        origin_reply = Reply(expected, chunked=True)
        routes[raw_path] = origin_reply
        received_ns = []
        with post(endpoint, ROUTES[CHAT]) as response:
            if response.status != 200:
                raise RuntimeError(f"Throughput stream returned HTTP {response.status}")
            for index, frame in enumerate(expected):
                data = response.read(len(frame))
                arrival_ns = time.perf_counter_ns()
                if data != frame:
                    raise RuntimeError(f"Throughput stream did not preserve frame {index}")
                received_ns.append(arrival_ns)
            if response.read():
                raise RuntimeError("Throughput stream contained extra bytes")
        sent = origin_reply.sent_ns
        if len(sent) != len(expected):
            raise RuntimeError("Origin did not record a write timestamp for each throughput frame")
        delays = [(received_ns[index] - sent[index]) / 1_000 for index in range(frames)]
        return delays, received_ns[frames - 1] - sent[0]

    added = []
    direct_ns = proxied_ns = 0
    direct_origin = f"{base}/throughput"
    with proxy(direct_origin, pairs) as relayed:
        for pair in range(pairs):
            if pair % 2 == 0:
                direct, direct_elapsed = arrivals(direct_origin)
                proxied, proxied_elapsed = arrivals(relayed)
            else:
                proxied, proxied_elapsed = arrivals(relayed)
                direct, direct_elapsed = arrivals(direct_origin)
            added.extend(proxied_us - direct_us for direct_us, proxied_us in zip(direct, proxied))
            direct_ns += direct_elapsed
            proxied_ns += proxied_elapsed
    numerator = frames * pairs * 1_000_000_000
    return added, numerator / direct_ns, numerator / proxied_ns

def percentiles(values: list[float]) -> str:
    ranked = sorted(values)
    return " / ".join(f"{ranked[math.ceil(len(ranked) * p) - 1]:,.1f}" for p in (0.50, 0.95, 0.99))


def cold_start(samples: int) -> list[float]:
    elapsed = []
    for _ in range(samples):
        start = time.perf_counter_ns()
        result = cli("--help")
        elapsed.append((time.perf_counter_ns() - start) / 1e6)
        if result.returncode or b"usage: inferdiff" not in result.stdout:
            raise RuntimeError(f"CLI help failed ({result.returncode}): {result.stderr!r}")
    return elapsed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", action="store_true", help="Run all verdict checks with fewer timing samples")
    parser.add_argument("--results", type=Path, help="Also write the generated Markdown report to PATH")
    args = parser.parse_args()
    frames, pairs, starts = (100, 2, 3) if args.smoke else (2000, 5, 15)
    with tempfile.TemporaryDirectory(prefix="inferdiff-faults-") as temp, origin() as (base, routes):
        results = measure_detection(base, routes, Path(temp))
        failovers = verify_failover(base, routes)
        overhead, direct_rate, proxy_rate = measure_proxy(base, routes, frames, pairs)
    starts_ms = cold_start(starts)

    positives = [row for row in results if row.expected]
    controls = [row for row in results if not row.expected]
    lines = [
        "# Local HTTP 200 fault matrix", "",
        f"Measured {datetime.now(timezone.utc).date()} UTC on {platform.system()} {platform.release()} "
        f"({platform.machine()}), Python {platform.python_version()}, {'smoke' if args.smoke else 'full'} profile.", "",
        "Reproduce with `python benchmarks/run_fault_matrix.py`. Add `--smoke` for fewer timing samples "
        "or `--results benchmarks/RESULTS.md` to save a new measurement.", "",
        f"Exact matches across detector sets and CLI exit codes: **{sum(row.passed for row in positives)}/{len(positives)} "
        f"faults, {sum(row.passed for row in controls)}/{len(controls)} healthy controls**.", "",
        "| Dialect | HTTP 200 fixture | Expected codes / exit | Measured codes / exit | Match |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in results:
        expected = ", ".join(row.expected) or "none"
        actual = ", ".join(row.actual) or "none"
        lines.append(f"| {row.dialect} | {row.name} | {expected} / {row.expected_exit} | "
                     f"{actual} / {row.actual_exit} | {'yes' if row.passed else 'no'} |")
    lines += [
        "", "The stdlib origin emits fixed fault fixtures. The recorder captures live traffic and the "
        "CLI audits traces and raw stdin captures, then diffs paced and buffered traces for D5. "
        "Usage values come from the fixtures' HTTP bodies.", "",
        "## Pre-body failover", "",
        "The primary emits HTTP 200 headers with a body length, then fails before sending body bytes. "
        "The proxy must replay the request, use the fallback credential only on the fallback, and deliver "
        "the fallback body with `X-Inferdiff-Upstream: fallback`.", "",
        *[f"- {name}: {'recovered' if passed else 'failed'}." for name, passed in failovers],
        "", "## Loopback timings", "",
        "| Measurement | Samples | p50 / p95 / p99 |",
        "| --- | ---: | ---: |",
        f"| Added proxy frame delivery time (µs) | {len(overhead):,} paired frames | {percentiles(overhead)} |",
        f"| Fresh CLI process, `--help` (ms) | {starts} launches | {percentiles(starts_ms)} |", "",
        f"Delivered **{direct_rate:,.0f} frames/s direct** and **{proxy_rate:,.0f} frames/s through the proxy** "
        f"across {pairs} alternating-order pairs of {frames:,}-frame streams.", "",
        "Each frame is timed from the origin's write to the client's complete SSE frame read. Added time "
        "subtracts the direct sample at the same frame index from the proxied sample. This measures end-to-end "
        "loopback delivery, including buffering and scheduling. The proxy audits the stream with UI and trace "
        "persistence disabled. Each CLI sample includes process creation, import, help output and exit with "
        "ordinary OS file caching. Timings are machine-specific and carry no pass threshold.", "",
    ]
    report = "\n".join(lines)
    if args.results is not None:
        args.results.write_text(report, encoding="utf-8", newline="\n")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(report, end="")
    return int(not all(row.passed for row in results) or not all(ok for _, ok in failovers))


if __name__ == "__main__":
    raise SystemExit(main())
