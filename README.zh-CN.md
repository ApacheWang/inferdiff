# inferdiff — 流式大模型接口的「协议验钞机」

[![CI](https://github.com/ApacheWang/inferdiff/actions/workflows/ci.yml/badge.svg)](https://github.com/ApacheWang/inferdiff/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/inferdiff?color=3776AB)](https://pypi.org/project/inferdiff/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://github.com/ApacheWang/inferdiff)
[![零第三方依赖](https://raw.githubusercontent.com/ApacheWang/inferdiff/main/assets/badge-zero-deps.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**HTTP 返回 `200 OK`，不代表你的流式推理真的没坏。**

`inferdiff` 是一款**零第三方运行时依赖**（纯 Python 3.10+ 标准库）的流式线协议体检、实时代理与回归取证 CLI，原生支持 `llama-server`、`vLLM`、`SGLang`、`Ollama`、Anthropic、Gemini 及各类 OpenAI 兼容网关与中转 API。

**[在线交互演示](https://apachewang.github.io/inferdiff/)** · [浏览器本地 SSE 诊断](https://apachewang.github.io/inferdiff/#inspect) · [English README](README.md) · [PyPI](https://pypi.org/project/inferdiff/) · [变更日志](CHANGELOG.md)

![inferdiff 实时中转体检与 25 行 GitHub Issue 导出演示](assets/hero-demo.gif)

## 5 秒零配置上手（`uvx` 或 `pip`）

```bash
# 1. 零安装一键体检本地推理引擎或第三方中转 API（自动生成 <80 KiB 离线 HTML 报告）
uvx inferdiff doctor http://127.0.0.1:8080/v1 --html doctor.html

# 2. 无缓冲实时代理抓包，内置 /_inferdiff/ 仪表盘、首字节前故障切换与 Prometheus 指标
uvx inferdiff proxy --upstream https://api.openai.com --save-dir ./traces --only-breaches

# 3. 离线或 stdin 管道审计 SSE / NDJSON / .trace.jsonl（支持 SARIF / JUnit / GitHub Issue）
uvx inferdiff audit capture.sse --dialect openai-chat --expect-usage --strict

# 或从 PyPI 安装一次
pip install inferdiff
```

> **鉴权与脱敏**：未显式传入 `--api-key` 或鉴权头时，`doctor` 会按协议自动读取 `OPENAI_API_KEY`、`ANTHROPIC_API_KEY` 或 `GEMINI_API_KEY`。服务端反射的凭据会在终端、轨迹文件、JSON、SARIF、JUnit 和 HTML 报告中自动脱敏。

## 在线交互式 `<80 KiB` 离线 HTML 帧瀑布图

`diff --html`、`audit --html`、`doctor --html` 和 `export --format html` 均生成零外链、哈希锁定 CSP 的单文件 HTML5 + 内联 SVG 报告，断网跳板机可直接双击打开。现在也可以在浏览器里一键点开真实案例：

- **[Case 1 — 工具调用 JSON 静默截断（`llama.cpp #30773`）](https://apachewang.github.io/inferdiff/demos/case1-truncated-tool.html)**：`/v1/responses` 漏发 `arguments.done` 且谎报 `completed`（`D1`，退出码 `2`）。
- **[Case 2 — 思维链耗尽预算致正文全空（`Ollama #17274`）](https://apachewang.github.io/inferdiff/demos/case2-ghost-thinking.html)**：推理吃光预算却正常 `stop`（`D2`，退出码 `2`）。
- **[Case 3 — `8/8000` 定长早退假加速（`SGLang #53119`）](https://apachewang.github.io/inferdiff/demos/case3-short-gen.html)**：`ignore_eos=true` 提前结束导致跑分虚高（`D3`/`D5`，退出码 `3`）。

![inferdiff 单文件 HTML 帧瀑布图（llama.cpp #30773 案例）](assets/case1-waterfall.png)

本地克隆仓库即可零 GPU 复现 Case 1：

```bash
inferdiff diff examples/case1_responses_truncated_tool/baseline.trace.jsonl \
  examples/case1_responses_truncated_tool/target.trace.jsonl --html case1-waterfall.html
```

## 为什么需要 `inferdiff`？（专治四类监控全绿的“假正常”）

| 受害角色 | `HTTP 200 OK` 掩盖下的真实线上故障 | 真实上游故障锚点 | `inferdiff` 如何当场抓获 |
| :--- | :--- | :--- | :--- |
| **Agent 与应用开发者** | 工具参数 JSON 被截断一半却谎报 `completed`/`stop`；思维链吃光预算致正文全空；跨包切分吐出 `U+FFFD` 乱码。 | [`llama.cpp #30773`](https://github.com/ggml-org/llama.cpp/issues/30773)、[`Ollama #17274`](https://github.com/ollama/ollama/issues/17274)、[`vLLM #68324`](https://github.com/vllm-project/vllm/issues/68324) | `D1`、`D2` 与探针 `C1`、`C2`、`C6`、`C9`、`C10` 逐帧校验 JSON 语法树、UTF-8 边界与终态诚实性。 |
| **中转 API 与网关用户** | 缓冲非流式结果倾泻成假流脉冲、剥离空 `choices` 尾帧 `usage`、漏算工具 Schema Token、丢失首帧 `role`、并行索引串台或异构池漂移。 | [`LiteLLM #5803`](https://github.com/BerriAI/litellm/issues/5803)、[`#16112`](https://github.com/BerriAI/litellm/issues/16112)、[`#24221`](https://github.com/BerriAI/litellm/issues/24221) | `inferdiff doctor --profile relay` 发送低预算确定性探针（`C1`–`C8`），输出 `A+`–`F` 健康评级。 |
| **AI Infra 与压测工程师** | 升级跑分看似提速，实则 `ignore_eos` 在 `8/8000` 提前早退、前缀/页缓存污染基线，或靠空握手帧刷低首帧延迟。 | [`SGLang #53119`](https://github.com/sgl-project/sglang/pull/53119)、[`#50443`](https://github.com/sgl-project/sglang/issues/50443) | 剥离空握手 `ttff_ms` 与真首字 `ttft_effective_ms`，拦截短生成与假加速（`D3`/`D5`），并支持 KV/存储探针（`D6`–`D8`）。 |
| **开源贡献者与发版 CI** | 流式切块每次位置不同，肉眼滚 `curl` 难以比对；大段原始日志提 Issue 常被维护者关闭。 | [rusefi LLM Policy](https://github.com/rusefi/rusefi/wiki/LLM-policy) | 抹平切块抖动，精准锁定首处分歧帧，一键导出 `<80 KiB` 离线 HTML 或 `<=25` 行脱敏复现工单。 |

## 核心功能与详细文档

| 场景 | 命令 / 接口 | 详细文档（英文参考） |
| :--- | :--- | :--- |
| **在线体检探针（`C1`–`C10`）** | `inferdiff doctor <url> [--profile quick\|full\|relay] [--protocol anthropic\|gemini]` | [docs/probes-and-storage.md](docs/probes-and-storage.md) |
| **实时代理、故障切换与指标** | `inferdiff proxy --upstream <url> [--fallback-url <url>]`（`/_inferdiff/`、`/_inferdiff/metrics`） | [docs/proxy-and-observability.md](docs/proxy-and-observability.md) |
| **定时巡检与告警通知** | `inferdiff watch --base-url <url> --prom-out watch.prom --webhook-url <url>`（支持飞书 / Lark / 通用 Webhook） | [docs/proxy-and-observability.md](docs/proxy-and-observability.md#continuous-canary-monitoring-inferdiff-watch) |
| **离线审计、比对与目录回放** | `inferdiff audit -`、`inferdiff diff a.jsonl b.jsonl`、`inferdiff replay ./after --baseline ./before` | [docs/ci-and-testing.md](docs/ci-and-testing.md) |
| **双端 PK 与非侵入式 KV/存储探针** | `inferdiff compare ...`、`inferdiff record --probe-lmcache / --probe-mooncake-* / --probe-pid` | [docs/probes-and-storage.md](docs/probes-and-storage.md#non-invasive-kv-and-storage-probes-d6d8) |
| **pytest SDK、CI 脚手架与 Action** | `from inferdiff.testing import assert_sse_honest`、`inferdiff init`、`ApacheWang/inferdiff@v0.2.1` | [docs/ci-and-testing.md](docs/ci-and-testing.md#python-assertions--pytest-plugin-inferdifftesting) |
| **本地 HTTP 200 故障基准（15/15）** | `python benchmarks/run_fault_matrix.py`（5 种协议、5 项正常对照、2 项首字节前切换恢复） | [benchmarks/RESULTS.md](benchmarks/RESULTS.md) |

### GitHub Action 一键接入 CI 门禁

```yaml
- name: Run inferdiff wire gate
  uses: ApacheWang/inferdiff@v0.2.1
  with:
    url: http://127.0.0.1:8080/v1
    profile: full
    strict: "true"
    html-out: inferdiff-report.html
    sarif-output: reports/inferdiff.sarif
```

支持在线 `doctor` 与离线 `before-trace`/`after-trace` 回归门禁，可输出 SARIF 2.1.0、JUnit XML 并自动归档 HTML 瀑布图。详见 [docs/ci-and-testing.md](docs/ci-and-testing.md)。

## 健康评级与确定性 CI 退出码

- **Doctor 评级**：`A+`（全通过、零跳过零告警）、`A`（无 P0/P1，仅 P2 或跳过）、`B`（1 项 P1）、`C`（2+ 项 P1）、`F`（任何 P0 静默协议违约或传输/HTTP 硬失败）。

| 退出码 | 枚举常量 | CI 语义 |
| :--- | :--- | :--- |
| `0` | `EXIT_OK` | 门禁通过（`doctor` 为 `A+`–`C` 且未加 `--strict`） |
| `1` | `EXIT_USAGE_OR_IO_ERROR` | CLI 参数错误、轨迹损坏/不完整、目标不可达或非 200 HTTP 硬失败 |
| `2` | `EXIT_SILENT_PROTOCOL_BREACH` | 检出 P0 静默协议违约（`D1` / `D2` / `D4` 或 `doctor` P0 `FAIL`） |
| `3` | `EXIT_SEMANTIC_REGRESSION` | 检出 P1 回归或失真（`D3` / `D5` / `D6`–`D8`、终态/TTFT 退化、`--fail-on any-diff` 或 `doctor --strict` P1 告警） |

## 生态定位与“不做什么”

`inferdiff` 专注做**“流式线协议手术刀”**，与语义评测（[promptfoo](https://github.com/promptfoo/promptfoo)）和高并发压测（[GuideLLM](https://github.com/vllm-project/guidellm)、[LLMPerf](https://github.com/ray-project/llmperf)）上下游互补而非替代：

- **不做裁判模型打分与智商题库**：全部结论 100% 由原始线协议字节、JSON 语法树、单调时间戳与可选存储计数确定性给出。
- **永久零第三方运行时依赖**：核心 CLI、实时代理、测试 SDK 与 HTML/SVG 瀑布图坚持纯 Python 3.10+ 标准库实现。

## License

[MIT](LICENSE)
