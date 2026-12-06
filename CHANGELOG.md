# Changelog

## v0.2.1

- Fixed protocol detector edge cases: `detect_d1` now catches truncated tool calls on `anthropic-messages` (`tool_use`, `end_turn`, `stop_sequence`, `pause_turn`) and legacy OpenAI Chat `function_call`; Ollama `done_reason="length"` now marks `terminal_status="incomplete"` instead of triggering false-positive P0 `D1`; `extract_effective_params` reads Anthropic `stop_sequences`; `detect_d2` catches empty Anthropic `end_turn` and Responses `completed` streams; `assemble_summary` flags trailing frames after Anthropic `message_stop`; live `C9` validates Anthropic `stop_reason` enums.
- Fixed diffing, comparison, audit, waterfall, and exporter edge cases: cross-dialect terminal equivalence for Anthropic and Gemini, falsy-zero `last_seq` and shared-index tool call disambiguation in `differ.py`, Gemini `modelVersion` extraction in `comparison.py`, P0-first hero badge sorting and UTF-8/ghost `D2` deduplication in `audit --html`, `<80 KiB` budget enforcement in `render_replay_html`, balanced code fences in `_enforce_line_budget`, `mooncake.status` JSON export preservation, secret scrubbing in terminal/CI summaries, `--ttft-regress-pct` finite validation, `record` input overwrite protection, and `assert_sse_honest` support for `ollama-ndjson` and thinking-only Gemini usage.
- Hardened live proxy, recorder, redaction, and storage probes: excluded safe query keys (`stream`, `alt`, `api-version`, `version`) from proxy secret scrubbing to prevent false P0 tool JSON corruption; fixed IPv6 default-port connections, `Expect: 100-continue` forwarding, cross-provider fallback header/query stripping, malformed primary framing failover, raw RFC 1951 `deflate` fallback, and indented non-SSE sniffing; disabled Windows `SO_REUSEADDR` port co-binding and added transient Windows `PermissionError` retry on Prometheus textfile writes; fixed multi-line SSE JSON and Ollama `/api/chat` auto-discovery in `canary`, `sglang-native` NDJSON scrubbing and connection cleanup in `recorder`, JSON-quoted/lowercase-percent/space-URL/body-key redaction gaps in `redact`, lazy Prometheus `# TYPE` `first_seen_at_eof`, Mooncake base-path prefixes, and platform socket timeout validation.
- Modularized `canary` (`src/inferdiff/canary/`) and `proxy` (`_proxy_http.py`, `_proxy_capture.py`, `proxy.py`) with 100% backward-compatible imports and zero third-party runtime dependencies.
- Streamlined `README.md` / `README.zh-CN.md`, added `docs/` reference guides, and published live `<80 KiB` CLI-generated interactive HTML frame waterfalls on GitHub Pages.

## v0.2.0

- Added `inferdiff proxy` for live SDK traffic. It forwards stream bytes as they arrive, runs `D1`–`D4`, and shows redacted findings and a frame timeline at `/_inferdiff/`. `--fallback-url` retries eligible HTTP and transport failures once before response commitment, including a timeout before the first body byte of an HTTP 200 stream.
- Added `C9` for Anthropic `/v1/messages` and `C10` for Google Gemini SSE. The canaries check stream termination, token accounting, and provider-specific wire contracts.
- Added optional, non-invasive LMCache MP, Mooncake Store, and Linux `/proc/<pid>/io` sampling. Storage detectors `D6`–`D8` cover page-cache warming, lookup hits with delivery failures, and fragmented reads or storage-backed TTFT regressions.
- Expanded the offline HTML waterfall with `C9` and `C10` protocol badges and `D6`–`D8` storage metrics and severity badges.
- Added A/B canary mode to `compare` alongside request replay. It compares wire contracts, model fingerprints, and timings.
- Added `watch` for scheduled canaries, redacted JSONL logs, and failure and recovery notifications over webhooks. `--prom-out` writes a Prometheus textfile and `--metrics-port` serves a loopback scrape endpoint.
- Added offline `replay` for trace files and directories, with `--baseline` to gate new findings by relative path.
- Added SARIF 2.1.0 and JUnit XML exports. The GitHub Action installs its bundled release by default and accepts `sarif-output` and `junit-output` in live and offline modes.
- Added `inferdiff init` to scaffold GitHub Actions and GitLab CI canaries and offline pre-commit baseline checks.
- Added `inferdiff.testing` for offline stream and live endpoint assertions, the opt-in `inferdiff.pytest_plugin`, and `inferdiff badge` for SVG doctor grade badges.
- Added Prometheus metrics at the proxy's `/_inferdiff/metrics` endpoint, optional Bearer authentication with `--metrics-token`, and a [Grafana dashboard](examples/grafana-inferdiff-dashboard.json).
- Extended `inferdiff audit` to read SSE, NDJSON, and saved traces from files or stdin, with redacted JSON, SARIF, JUnit, and GitHub Issue output.
- Bounded streaming captures and replay inputs, fixed proxy and metrics socket cleanup on shutdown, and hardened protocol detection and credential redaction in saved traces and reports.
- Added a [reproducible HTTP 200 fault matrix](benchmarks/RESULTS.md). The Windows loopback run matched 15/15 faults and 5/5 healthy controls and recovered both pre-body failover cases. The report includes 10,000 paired frame timings under burst load and 15 fresh CLI launches.

## v0.1.1

- Added bounded canary retries for thinking models and improved `C5`, `C7`, and `C8` accuracy for role and index checks, buffered SSE detection, and backend drift.
- Added a GitHub composite Action for live `doctor` or offline `diff` gates with an HTML waterfall artifact.

## v0.1.0

- Introduced the OpenAI Chat and Responses canaries (`C1`–`C8`) for streaming integrity. Added recording and offline analysis for OpenAI Chat, OpenAI Responses, SGLang native SSE, and Ollama NDJSON.
- Added `record`, `audit`, `diff`, and request-mode `compare`, plus self-contained HTML waterfalls and compact, redacted issue exports.
- Established the `inferdiff.trace.v1` format, deterministic CI exit codes, and a zero-dependency Python 3.10+ CLI.
