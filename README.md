# inferdiff

[![CI](https://github.com/ApacheWang/inferdiff/actions/workflows/ci.yml/badge.svg)](https://github.com/ApacheWang/inferdiff/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/inferdiff?color=3776AB)](https://pypi.org/project/inferdiff/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://github.com/ApacheWang/inferdiff)
[![Zero Dependencies](https://raw.githubusercontent.com/ApacheWang/inferdiff/main/assets/badge-zero-deps.svg)](https://github.com/ApacheWang/inferdiff/blob/main/pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/ApacheWang/inferdiff/blob/main/LICENSE)

**Wireshark & protocol bill-checker for streaming LLM APIs.**

Catch silent `HTTP 200 OK` failures — truncated tool JSON, ghost thinking starvation, buffered nonconformant SSE relays, and illusory benchmark speedups — with **zero third-party runtime dependencies** (Python 3.10+ standard library only).

**[Live Interactive Demo](https://apachewang.github.io/inferdiff/)** · [Browser SSE Inspector](https://apachewang.github.io/inferdiff/#inspect) · [中文文档](https://github.com/ApacheWang/inferdiff/blob/main/README.zh-CN.md) · [PyPI](https://pypi.org/project/inferdiff/) · [Changelog](https://github.com/ApacheWang/inferdiff/blob/main/CHANGELOG.md)

![inferdiff live relay doctor and GitHub Issue export demo](https://raw.githubusercontent.com/ApacheWang/inferdiff/main/assets/hero-demo.gif)

## 5-Second Quickstart (`uvx` or `pip`)

```bash
# 1. Zero-install live wire check on llama-server, vLLM, SGLang, Ollama, or any OpenAI-compatible relay
uvx inferdiff doctor http://127.0.0.1:8080/v1 --html doctor.html

# 2. Wire-tap live SDK traffic with zero buffering, /_inferdiff/ UI, failover & Prometheus metrics
uvx inferdiff proxy --upstream https://api.openai.com --save-dir ./traces --only-breaches

# 3. Audit raw SSE / NDJSON / .trace.jsonl from file or stdin (with SARIF / JUnit / GitHub Issue export)
uvx inferdiff audit capture.sse --dialect openai-chat --expect-usage --strict

# Or install once from PyPI
pip install inferdiff
```

> **Auth & privacy**: `doctor` falls back to `OPENAI_API_KEY` (or `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` for `C9`/`C10`) when no `--api-key` or auth header is supplied. Reflected secrets are automatically redacted from terminal output, saved traces, JSON, SARIF, JUnit, and HTML reports.

## Live Interactive HTML Frame Waterfalls (`<80 KiB`, Zero External Assets)

Every `diff --html`, `audit --html`, `doctor --html`, and `export --format html` outputs a single-file airgap-safe HTML5 + inline SVG report under `80 KiB` with a hash-locked CSP:

- **[Case 1 — Truncated Tool JSON (`llama.cpp #30773`)](https://apachewang.github.io/inferdiff/demos/case1-truncated-tool.html)** — `/v1/responses` omits `arguments.done` and claims `completed` on cut-off JSON (`D1`, Exit `2`).
- **[Case 2 — Ghost Thinking Starvation (`Ollama #17274`)](https://apachewang.github.io/inferdiff/demos/case2-ghost-thinking.html)** — reasoning consumes the budget and leaves empty `content` under `stop` (`D2`, Exit `2`).
- **[Case 3 — 8/8000 Short Generation (`SGLang #53119`)](https://apachewang.github.io/inferdiff/demos/case3-short-gen.html)** — `ignore_eos=true` exits early, producing an illusory benchmark speedup (`D3`/`D5`, Exit `3`).

![inferdiff single-file HTML frame waterfall for llama.cpp #30773](https://raw.githubusercontent.com/ApacheWang/inferdiff/main/assets/case1-waterfall.png)

Reproduce Case 1 locally from a checkout (no GPU or server required):

```bash
inferdiff diff examples/case1_responses_truncated_tool/baseline.trace.jsonl \
  examples/case1_responses_truncated_tool/target.trace.jsonl --html case1-waterfall.html
```

## Why `inferdiff`? (`HTTP 200 OK` != Your Stream Worked)

| Who Gets Burned | What Breaks Silently Under `HTTP 200 OK` | Real-World Bug Anchors | How `inferdiff` Catches It |
| :--- | :--- | :--- | :--- |
| **Agent & App Engineers** | Tool-call JSON arguments are cut off mid-string yet reported as `completed` / `stop`, reasoning starves `content` to empty, or chunk splits emit `U+FFFD`. | [`llama.cpp #30773`](https://github.com/ggml-org/llama.cpp/issues/30773), [`Ollama #17274`](https://github.com/ollama/ollama/issues/17274), [`vLLM #68324`](https://github.com/vllm-project/vllm/issues/68324) | `D1`, `D2` & Canaries `C1`, `C2`, `C6`, `C9`, `C10` validate JSON syntax trees, UTF-8 boundaries, and terminal honesty. |
| **API Relay & Gateway Users** | Proxies buffer non-streaming replies into a fake SSE burst, drop trailing `include_usage`, undercount tool-schema tokens, drop `delta.role`, or route mixed pools. | [`LiteLLM #5803`](https://github.com/BerriAI/litellm/issues/5803), [`#16112`](https://github.com/BerriAI/litellm/issues/16112), [`#24221`](https://github.com/BerriAI/litellm/issues/24221) | `inferdiff doctor --profile relay` runs low-budget probes (`C1`–`C8`) and grades wire health `A+`–`F`. |
| **AI Infra & Perf Engineers** | Benchmark throughput jumps because `ignore_eos` stopped at `8 / 8000` tokens, prefix/page caches polluted runs, or empty handshake frames gamed TTFT. | [`SGLang #53119`](https://github.com/sgl-project/sglang/pull/53119), [`#50443`](https://github.com/sgl-project/sglang/issues/50443) | Separates handshake `ttff_ms` from `ttft_effective_ms`, flags short-gen & cache illusions (`D3`, `D5`), and samples KV/storage telemetry (`D6`–`D8`). |
| **OSS Contributors & CI** | Chunk jitter makes raw `curl` logs unreadable to diff by eye, while noisy dumps get closed upstream. | [rusefi LLM Policy](https://github.com/rusefi/rusefi/wiki/LLM-policy) | Normalizes chunk jitter, pins the exact first divergent frame, and exports `<80 KiB` HTML or a `<=25`-line redacted `curl` reproducer. |

## Core Capabilities & Reference Docs

| Workflow | Command / API | Documentation |
| :--- | :--- | :--- |
| **Live Canary Checks (`C1`–`C10`)** | `inferdiff doctor <url> [--profile quick\|full\|relay] [--protocol anthropic\|gemini]` | [Probes, Detectors & Storage](https://github.com/ApacheWang/inferdiff/blob/main/docs/probes-and-storage.md) |
| **Live Proxy, Failover & Metrics** | `inferdiff proxy --upstream <url> [--fallback-url <url>]` (`/_inferdiff/`, `/_inferdiff/metrics`) | [Proxy, Failover & Watch](https://github.com/ApacheWang/inferdiff/blob/main/docs/proxy-and-observability.md) |
| **Scheduled Watch & Webhooks** | `inferdiff watch --base-url <url> --prom-out watch.prom --webhook-url <url>` | [Proxy, Failover & Watch](https://github.com/ApacheWang/inferdiff/blob/main/docs/proxy-and-observability.md#continuous-canary-monitoring-inferdiff-watch) |
| **Offline Audit, Diff & Replay** | `inferdiff audit -`, `inferdiff diff a.jsonl b.jsonl`, `inferdiff replay ./after --baseline ./before` | [CI, Replay, Compare & pytest](https://github.com/ApacheWang/inferdiff/blob/main/docs/ci-and-testing.md) |
| **A/B Compare & Storage Probes** | `inferdiff compare ...`, `inferdiff record --probe-lmcache / --probe-mooncake-* / --probe-pid` | [Probes & Storage](https://github.com/ApacheWang/inferdiff/blob/main/docs/probes-and-storage.md#non-invasive-kv-and-storage-probes-d6d8) |
| **pytest SDK, CI Scaffold & Action** | `from inferdiff.testing import assert_sse_honest`, `inferdiff init`, `ApacheWang/inferdiff@v0.2.0` | [CI, Replay, Compare & pytest](https://github.com/ApacheWang/inferdiff/blob/main/docs/ci-and-testing.md#python-assertions--pytest-plugin-inferdifftesting) |
| **Local Fault Benchmark (15/15)** | `python benchmarks/run_fault_matrix.py` (5 dialects, 5 healthy controls, 2 pre-body failovers) | [Benchmark Results](https://github.com/ApacheWang/inferdiff/blob/main/benchmarks/RESULTS.md) |

### GitHub Action (One-Step CI Gate)

```yaml
- name: Run inferdiff wire gate
  uses: ApacheWang/inferdiff@v0.2.0
  with:
    url: http://127.0.0.1:8080/v1
    profile: full
    strict: "true"
    html-out: inferdiff-report.html
    sarif-output: reports/inferdiff.sarif
```

Supports live `doctor` or offline `before-trace`/`after-trace` `diff`, SARIF 2.1.0, JUnit XML, and automatic HTML waterfall upload. See [CI & Testing Docs](https://github.com/ApacheWang/inferdiff/blob/main/docs/ci-and-testing.md).

## Wire Health Grades & Deterministic Exit Codes

- **Doctor grades**: `A+` (all executed probes pass, zero skips/warnings), `A` (zero P0/P1 issues; advisory P2 or skip), `B` (1 P1 warning), `C` (2+ P1 warnings), `F` (any P0 silent protocol breach or transport/HTTP error).

| Exit Code | Constant | Meaning |
| :--- | :--- | :--- |
| `0` | `EXIT_OK` | Gate passed (`doctor` grades `A+`–`C` without `--strict`) |
| `1` | `EXIT_USAGE_OR_IO_ERROR` | CLI usage error, malformed/incomplete trace, unreachable endpoint, or non-200 HTTP failure |
| `2` | `EXIT_SILENT_PROTOCOL_BREACH` | Confirmed P0 silent protocol breach (`D1`, `D2`, `D4`, or `doctor` P0 `FAIL`) |
| `3` | `EXIT_SEMANTIC_REGRESSION` | P1 regression (`D3`, `D5`, `D6`–`D8`, terminal/TTFT drift, `--fail-on any-diff`, or `doctor --strict` P1 warn) |

## Positioning & Non-Goals

`inferdiff` is intentionally scoped as a **wire-level surgical knife** — use it alongside semantic evals ([promptfoo](https://github.com/promptfoo/promptfoo)) and throughput benchmarks ([GuideLLM](https://github.com/vllm-project/guidellm), [LLMPerf](https://github.com/ray-project/llmperf)), not instead of them.

- **No LLM-as-a-Judge or capability leaderboards**: every verdict is a deterministic function of raw wire bytes, JSON syntax trees, monotonic frame timestamps, and optional storage counters.
- **Zero runtime dependencies**: core CLI, proxy, testing SDK, and HTML/SVG waterfall stay 100% Python 3.10+ standard library.

## License

[MIT](https://github.com/ApacheWang/inferdiff/blob/main/LICENSE)
