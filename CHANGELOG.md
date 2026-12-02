# Changelog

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
