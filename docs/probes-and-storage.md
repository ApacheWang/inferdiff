# Canary Probes (`C1`–`C10`), Detectors (`D1`–`D8`), Storage Probes & Limits

## Canary Probe Matrix (`inferdiff doctor`)

| Probe | Severity | Target Failure Mode | Profiles / Flags | Upstream Anchor |
| :--- | :--- | :--- | :--- | :--- |
| `C1` | P0 | Truncated tool-call JSON claiming `stop`/`completed` (plus `/v1/responses` cross-check in `full`) | `quick`, `full`, `relay` | [`llama.cpp #30773`](https://github.com/ggml-org/llama.cpp/issues/30773) |
| `C2` | P0 | Reasoning swallows budget -> empty visible output claiming `stop` | `full`, `relay` | [`Ollama #17274`](https://github.com/ollama/ollama/issues/17274) |
| `C3` | P1 | `ignore_eos=true` fixed-length budget mismatch (auto-`SKIP` on HTTP 400/422) | `full` | [`SGLang #53119`](https://github.com/sgl-project/sglang/pull/53119) |
| `C4` | P1 | Stripped trailing empty-`choices` `include_usage` chunk or omitted tool-schema tokens | `quick`, `full`, `relay` | [`LiteLLM #16112`](https://github.com/BerriAI/litellm/issues/16112), [`#28553`](https://github.com/BerriAI/litellm/issues/28553) |
| `C5` | P1 / P0 | Missing initial `delta.role`, omitted/invalid raw indices, or parallel tool index collision | `quick`, `full`, `relay` | [`LiteLLM #24221`](https://github.com/BerriAI/litellm/issues/24221) |
| `C6` | P0 | Multi-byte UTF-8 / 4-byte emoji `U+FFFD` corruption or swallowed stream tail | `quick`, `full`, `relay` | [`vLLM #68324`](https://github.com/vllm-project/vllm/issues/68324), [`#47161`](https://github.com/vllm-project/vllm/issues/47161) |
| `C7` | P1 | Buffered non-streaming response dumped as a fake SSE burst | `quick`, `full`, `relay` | [`LiteLLM #5803`](https://github.com/BerriAI/litellm/issues/5803) |
| `C8` | P2 | Randomized-prefix same-seed heterogeneous backend pool drift (advisory) | `full`, `relay` | [vLLM Benchmarking CLI](https://docs.vllm.ai/en/stable/benchmarking/cli/) |
| `C9` | P0 | Anthropic Messages lifecycle, dishonest `max_tokens` termination, and missing output usage | `--only C9` or `--protocol anthropic` | [Anthropic Streaming](https://platform.claude.com/docs/en/build-with-claude/streaming) |
| `C10` | P0 | Gemini SSE truncation honesty, token accounting, and UTF-8 integrity in visible and thinking output | `--only C10` or `--protocol gemini` | [Gemini Streaming](https://ai.google.dev/api/generate-content) |

### Auth Note

If neither `--api-key` nor `-H "Authorization: ..."` is passed to OpenAI probes, `inferdiff doctor` falls back to `OPENAI_API_KEY` and sends it to the target URL (use `https://` for production keys). Reflected secrets are scrubbed from terminal output, saved traces, JSON, and HTML exports.

### Anthropic (`C9`) and Gemini (`C10`) Canaries

```bash
# Anthropic Messages (/v1/messages)
inferdiff doctor https://api.anthropic.com/v1 --model "$CLAUDE_MODEL" \
  --protocol anthropic --anthropic-version 2023-06-01 --json

# Google Gemini SSE
inferdiff doctor https://generativelanguage.googleapis.com --model "$GEMINI_MODEL" \
  --protocol gemini --api-key '$GEMINI_API_KEY' --save-dir ./gemini-traces
```

- **`C9`**: requests a long tool argument under a 32-token budget (falling back to a long text prompt if the server rejects tool use) and validates text, thinking, and tool input deltas. Uses `x-api-key` and falls back to `ANTHROPIC_API_KEY`. Passing `--anthropic-version` alone also selects `C9`; `--only C1,C9` cross-checks both sibling routes on a gateway. HTTP `404` or `405` on `/v1/messages` yields `SKIP`.
- **`C10`**: requests a long response under a 32-token budget and verifies `MAX_TOKENS` honesty, token accounting, and UTF-8 boundaries across visible and thinking parts. Sends `x-goog-api-key` with `GEMINI_API_KEY` or `GOOGLE_API_KEY` fallbacks. HTTP `404`, `405`, or `501` yields `SKIP`.

## Offline & Live Detectors (`D1`–`D8`)

| Rule | Severity | What It Detects |
| :--- | :--- | :--- |
| `D1` | P0 | Invalid/truncated tool-call JSON, payload mismatch, or missing Responses `arguments.done` under a success terminal state |
| `D2` | P0 | Empty visible output and no tool calls after reasoning/token consumption or claiming `stop` |
| `D3` | P1 | Silent short generation under `ignore_eos=true` without an effective stop sequence |
| `D4` | P0 | Premature EOF, missing/out-of-order terminal frame, or unsupported 2xx status |
| `D5` | P1 | Illusory benchmark speedup (>50% latency drop caused by cache pollution, short output, or bursty delivery) |
| `D6` | P1 | Evidence of OS page-cache-warmed reads distorting cold-start storage measurements |
| `D7` | P0 / P1 | KV lookup hits whose data was dropped before delivery |
| `D8` | P1 | Fragmented physical reads or TTFT regression backed by storage I/O telemetry |

## Non-Invasive KV and Storage Probes (`D6`–`D8`)

`record` and request-mode `compare` can sample existing backend metrics before dispatch, at the first effective token, and at stream end:

- `--probe-lmcache <url>`: LMCache MP metrics endpoint
- `--probe-mooncake-master <url>` / `--probe-mooncake-client <url>`: Mooncake Store master and client metrics
- `--probe-pid <pid>`: Linux `/proc/<pid>/io` process I/O counters

`compare` accepts `--before-probe-*` and `--after-probe-*` to sample baseline and candidate targets separately. Telemetry is embedded inside `inferdiff.trace.v1`, so `audit`, `diff`, and `replay` run `D6`–`D8` completely offline.

## Bounded Capture & Replay Limits

Traces keep observed wire frames and monotonic timestamps separate from server-reported token counts (absent usage is reported as `unknown`; frame counts measure observed protocol records).

| Mode | Byte Budget | Frame Budget | Per-Record / File Limit | Behavior on Limit |
| :--- | :--- | :--- | :--- | :--- |
| `record` & raw `audit` | 32 MiB | 32,768 frames | 1 MiB per wire record | Exits `1`, preserves captured prefix when possible; offline gates treat prefix as incomplete evidence |
| Saved `.trace.jsonl` | 64 MiB | 32,768 frames | 16 MiB per JSONL line | Rejects oversized input with exit `1` |
| `replay` | 64 MiB total | 32,768 frames total | Up to 1,024 trace files | Exits `1` if budget exceeded or inputs missing/empty/malformed |
| `proxy` capture | 16 MiB decoded | 32,768 frames | 4 MiB request metadata | Continues forwarding bytes without blocking; marks capture limited without an audit verdict |
