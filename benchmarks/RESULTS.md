# Local HTTP 200 fault matrix

Measured 2026-12-02 UTC on Windows 10 (AMD64), Python 3.12.0, full profile.

Reproduce with `python benchmarks/run_fault_matrix.py`. Add `--smoke` for fewer timing samples or `--results benchmarks/RESULTS.md` to save a new measurement.

Exact matches across detector sets and CLI exit codes: **15/15 faults, 5/5 healthy controls**.

| Dialect | HTTP 200 fixture | Expected codes / exit | Measured codes / exit | Match |
| --- | --- | --- | --- | --- |
| openai-chat | chat-truncated-tool | D1 / 2 | D1 / 2 | yes |
| openai-chat | chat-ghost-usage | D2 / 2 | D2 / 2 | yes |
| sglang-native | sglang-fixed-budget-short | D3 / 3 | D3 / 3 | yes |
| openai-chat | chat-midstream-tcp-drop | D4 / 2 | D4 / 2 | yes |
| openai-chat | chat-duplicate-done | D4 / 2 | D4 / 2 | yes |
| openai-chat | chat-missing-done | D4 / 2 | D4 / 2 | yes |
| openai-chat | chat-lossy-split-utf8 | D2 / 2 | D2 / 2 | yes |
| openai-responses | responses-missing-arguments-done | D1 / 2 | D1 / 2 | yes |
| openai-responses | responses-terminal-status-mismatch | D4 / 2 | D4 / 2 | yes |
| anthropic-messages | anthropic-truncated-tool | C9, D1 / 2 | C9, D1 / 2 | yes |
| anthropic-messages | anthropic-missing-message-stop | D4 / 2 | D4 / 2 | yes |
| sglang-native | sglang-cumulative-rewrite | D4 / 2 | D4 / 2 | yes |
| ollama-ndjson | ollama-ghost-eval-count | D2 / 2 | D2 / 2 | yes |
| ollama-ndjson | ollama-missing-done | D4 / 2 | D4 / 2 | yes |
| openai-chat | healthy-chat-split-utf8 | none / 0 | none / 0 | yes |
| openai-responses | healthy-responses | none / 0 | none / 0 | yes |
| anthropic-messages | healthy-anthropic | none / 0 | none / 0 | yes |
| sglang-native | healthy-sglang | none / 0 | none / 0 | yes |
| ollama-ndjson | healthy-ollama | none / 0 | none / 0 | yes |
| openai-chat | chat-buffered-burst | D5 / 3 | D5 / 3 | yes |

The stdlib origin emits fixed fault fixtures. The recorder captures live traffic and the CLI audits traces and raw stdin captures, then diffs paced and buffered traces for D5. Usage values come from the fixtures' HTTP bodies.

## Pre-body failover

The primary emits HTTP 200 headers with a body length, then fails before sending body bytes. The proxy must replay the request, use the fallback credential only on the fallback, and deliver the fallback body with `X-Inferdiff-Upstream: fallback`.

- No body bytes before primary TCP close: recovered.
- No body bytes before primary read timeout: recovered.

## Loopback timings

| Measurement | Samples | p50 / p95 / p99 |
| --- | ---: | ---: |
| Added proxy frame delivery time (µs) | 10,000 paired frames | 318,614.6 / 593,958.4 / 607,899.9 |
| Fresh CLI process, `--help` (ms) | 15 launches | 385.7 / 678.7 / 678.7 |

Delivered **19,808 frames/s direct** and **5,212 frames/s through the proxy** across 5 alternating-order pairs of 2,000-frame streams.

Each frame is timed from the origin's write to the client's complete SSE frame read. Added time subtracts the direct sample at the same frame index from the proxied sample. This measures end-to-end loopback delivery, including buffering and scheduling. The proxy audits the stream with UI and trace persistence disabled. Each CLI sample includes process creation, import, help output and exit with ordinary OS file caching. Timings are machine-specific and carry no pass threshold.
