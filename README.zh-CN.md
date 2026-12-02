# inferdiff — 流式大模型接口的「协议验钞机」

[![CI](https://github.com/ApacheWang/inferdiff/actions/workflows/ci.yml/badge.svg)](https://github.com/ApacheWang/inferdiff/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://github.com/ApacheWang/inferdiff)
[![零第三方依赖](https://raw.githubusercontent.com/ApacheWang/inferdiff/main/assets/badge-zero-deps.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**HTTP 返回 `200 OK`，不代表你的流式推理真的没坏。**

`inferdiff` 是一款**零第三方运行时依赖**（纯 Python 3.10+ 标准库）的流式线协议体检与回归取证 CLI，原生支持 `llama-server`、`vLLM`、`SGLang`、`Ollama` 及各类 OpenAI 兼容网关与中转 API。

如果把压测工具比作“测水流快慢的水表”，把评测数据集比作“给作文打分的评委”，`inferdiff` 就是抓获底层静默损坏的 **Wireshark + 协议验钞机**。

[English Documentation (README.md)](README.md) · [PyPI (`inferdiff`)](https://pypi.org/project/inferdiff/) · [Releases](https://github.com/ApacheWang/inferdiff/releases)

`v0.2.0` 加入实时流式代理和面板、stdin 审计、CI 报告、Anthropic 和 Gemini 探针，以及可选的 KV 与存储探针。检出源码后可运行 `python -m pip install .` 安装。详见[变更日志](CHANGELOG.md)。

![inferdiff 实时中转体检与 25 行 GitHub Issue 导出演示](assets/hero-demo.gif)

## 为什么需要 `inferdiff`？（专治四类监控全绿的“假正常”痛点）

| 受害角色 | `HTTP 200 OK` 掩盖下的真实线上故障 | 真实上游故障锚点 | `inferdiff` 如何当场抓获 |
| :--- | :--- | :--- | :--- |
| **Agent 与应用开发者** | 升级引擎或换量化模型后，函数调用 JSON 参数被预算截断一半却谎报 `completed` / `stop`；或思维链吃光预算导致正文全空却正常结束；或跨包切分吐出 `U+FFFD` 乱码，引发 Agent 反复重试。 | [`llama.cpp #30773`](https://github.com/ggml-org/llama.cpp/issues/30773)、[`Ollama #17274`](https://github.com/ollama/ollama/issues/17274)、[`vLLM #68324`](https://github.com/vllm-project/vllm/issues/68324) | `D1`、`D2` 与探针 `C1`、`C2`、`C6` 逐帧校验严格 JSON 语法树、多字节 UTF-8 边界与终态诚实性。 |
| **中转 API 与网关用户** | 不规范中转站或配错的 Nginx / LiteLLM 网关把非流式结果缓冲到最后倾泻成假流式脉冲、剥离空 `choices` 尾帧 `usage`、漏算工具 Schema Token、弄丢首帧 `role`、并行工具索引串台，或跨异构池路由。 | [`LiteLLM #5803`](https://github.com/BerriAI/litellm/issues/5803)、[`LiteLLM #16112`](https://github.com/BerriAI/litellm/issues/16112)、[`LiteLLM #24221`](https://github.com/BerriAI/litellm/issues/24221)、[vLLM Streaming Usage](https://docs.vllm.ai/en/latest/serving/online_serving/derenderer/) | `inferdiff doctor --profile relay` 发送轻量确定性探针（`C1–C8`），输出 `A+` 至 `F` 线协议健康评级。 |
| **AI Infra 与压测工程师** | 升级跑分看似“吞吐暴涨、TTFT 大降”，结果是定长 `ignore_eos` 请求提前短生成（如 `8 / 8000`）、前缀缓存未隔离污染基线，或靠提前发空握手帧刷低首帧延迟。 | [`SGLang #53119`](https://github.com/sgl-project/sglang/pull/53119)、[`SGLang #50443`](https://github.com/sgl-project/sglang/issues/50443)、[vLLM Benchmarking CLI](https://docs.vllm.ai/en/stable/benchmarking/cli/) | 严格剥离“空握手 `ttff_ms`”与“真首字 `ttft_effective_ms`”，自动拦截短生成与假加速（`D3`、`D5`）。 |
| **开源贡献者与发版 CI** | 流式输出每次切块位置不同，肉眼滚 `curl` 难以定位分叉帧；贴大段原始日志提 Issue 又常被维护者视为噪音直接关闭。 | [rusefi LLM Policy](https://github.com/rusefi/rusefi/wiki/LLM-policy) | 双层状态机抹平切块抖动，精准锁定**第一处分歧物理帧**，一键导出内网秒开的单文件 `<80 KiB` HTML 瀑布图与 `<=25` 行脱敏复现单。 |

## 5 秒零配置上手

已正式上线 [PyPI](https://pypi.org/project/inferdiff/)，可通过 [`uvx`](https://docs.astral.sh/uv/guides/tools/) 零安装运行，或使用 `pip` 本地安装（Python 3.10+，零第三方运行时依赖）：

```bash
# 1. 无需录制历史包，零安装一键体检本地推理引擎并生成单文件 HTML 瀑布图
uvx inferdiff doctor http://127.0.0.1:8080/v1 --html doctor.html

# 2. 专检第三方 OpenAI 兼容中转站（密钥自动脱敏），生成可截图分享的 HTML 评分卡
OPENAI_API_KEY="$RELAY_API_KEY" uvx inferdiff doctor https://api.your-relay.example/v1 \
  --model qwen3-32b --profile relay --html relay-report.html

# 3. 或通过 PyPI 安装一次
pip install inferdiff

# 无需 GPU，克隆仓库即可直接用内置 Case 1（llama.cpp #30773）体验 diff、HTML 瀑布图与 25 行工单导出
inferdiff diff \
  examples/case1_responses_truncated_tool/baseline.trace.jsonl \
  examples/case1_responses_truncated_tool/target.trace.jsonl \
  --html case1-waterfall.html

inferdiff export \
  examples/case1_responses_truncated_tool/baseline.trace.jsonl \
  examples/case1_responses_truncated_tool/target.trace.jsonl \
  --format github-issue
```

> **鉴权安全提示**：若未显式传入 `--api-key` 或 `-H "Authorization: ..."`，`inferdiff doctor` 会自动读取环境变量 `OPENAI_API_KEY` 发送至目标端点（生产密钥请务必使用 `https://`）。服务端反射回来的已知密钥会自动在终端、落盘轨迹、JSON 与 HTML 报告中脱敏。

## 抓取 SDK 的实时流量

```bash
inferdiff proxy --upstream https://api.openai.com --save-dir ./traces --only-breaches
```

将 OpenAI 兼容客户端的 Base URL 设为 `http://127.0.0.1:8787/v1`。使用 Claude Code 或 Gemini SDK 时，将 `--upstream` 改为对应服务商的 HTTPS 地址。如果客户端会自行拼接带版本号的 API 路径，Base URL 填 `http://127.0.0.1:8787` 即可。密钥照常配置在客户端。代理会转发鉴权信息，并对日志、抓包文件和状态输出脱敏。

代理收到流式数据后立即转发，在流结束时运行 `D1`–`D4`。打开 `http://127.0.0.1:8787/_inferdiff/` 可查看近期请求、帧时间线、审计结果和脱敏后的 Issue 文本。`/_inferdiff/status` 提供 JSON 格式的计数。`--no-ui` 关闭面板和内存中的事件记录。省略 `--only-breaches` 也会保存通过检查的流。

```bash
inferdiff proxy --upstream https://primary.example.com \
  --fallback-url https://fallback.example.com --fallback-api-key env:FALLBACK_API_KEY
```

配置备用上游后，代理在主上游返回 HTTP `429`、`502`、`503`、`504`，或响应前发生符合条件的传输故障时，会向备用上游重放一次请求。对于 HTTP `200` 的流式响应或分块响应，首个正文数据字节抵达前的超时或传输中断也能触发切换。一旦收到正文数据或向客户端发出响应头，就固定本次请求的上游。响应头 `X-Inferdiff-Upstream` 会标明 `primary` 或 `fallback`。

Prometheus 抓取地址为 `http://127.0.0.1:8787/_inferdiff/metrics`，包含请求和切换次数、按检测器和严重级别统计的结果、正在转发的流数量，以及有效 TTFT 直方图。默认在回环地址上开放。用 `--metrics-token env:INFERDIFF_METRICS_TOKEN` 要求 Bearer 鉴权，或在非回环地址上启用带鉴权的抓取。`--no-metrics` 关闭该端点。导入 [Grafana 面板](examples/grafana-inferdiff-dashboard.json) 后选择 Prometheus 数据源。

## 审计抓包文件

```bash
inferdiff audit capture.sse --dialect openai-chat --expect-usage --strict
inferdiff audit - --dialect openai-chat --sarif reports/audit.sarif --junit reports/audit.xml < capture.sse
inferdiff audit traces/run.trace.jsonl --github-issue
```

用 `-` 从 stdin 读取 SSE、NDJSON 或 `.trace.jsonl`。在 PowerShell 中可用 `cmd /c "inferdiff audit - --dialect openai-chat < capture.sse"` 保留文件的原始字节。JSON、SARIF 2.1.0、JUnit XML 和 GitHub Issue 报告会对凭据脱敏。`--html` 从已保存的轨迹生成帧瀑布图。`--expect-usage` 检查响应是否带有请求所要求的用量数据，`--strict` 让 P1 问题以退出码 `3` 返回。

轨迹分别记录实际观测到的协议帧和时间，以及服务端报告的 Token 用量。服务端未提供的统计在轨迹汇总中标记为 `unknown`。帧数只统计观测到的协议记录。

## 内网秒开的单文件 HTML 帧级瀑布图

用 `diff --html`、`audit --html`（已保存的轨迹）、`doctor --html` 或 `export --format html` 生成单文件报告。HTML 和内联 SVG 可离线打开，文件大小控制在 `80 KiB` 以内。

![inferdiff 单文件 HTML 帧瀑布图（llama.cpp #30773 案例）](assets/case1-waterfall.png)

> GitHub Markdown 会过滤页面内联交互脚本；前往 [`v0.1.0` Release 下载 `case1-waterfall.html` 附件](https://github.com/ApacheWang/inferdiff/releases/tag/v0.1.0)，即可离线悬停查看单帧耗时、切换绝对毫秒 / 归一化比例并点击任意帧检查详情。

## Anthropic 与 Gemini 流式探针

```bash
inferdiff doctor https://api.anthropic.com/v1 --model "$CLAUDE_MODEL" \
  --protocol anthropic --anthropic-version 2023-06-01 --json
inferdiff doctor https://generativelanguage.googleapis.com --model "$GEMINI_MODEL" \
  --protocol gemini --save-dir ./gemini-traces
```

- `C9` 检查 Anthropic `/v1/messages` 的事件顺序、`max_tokens` 终止原因和输出 Token 统计。默认读取 `ANTHROPIC_API_KEY`，通过 `x-api-key` 发送。
- `C10` 检查 Gemini SSE 的 `MAX_TOKENS` 终止原因、Token 统计和 UTF-8 完整性。默认读取 `GEMINI_API_KEY` 或 `GOOGLE_API_KEY`，通过 `x-goog-api-key` 发送。

## 对比、持续监测与离线回放

```bash
inferdiff compare \
  --a-url https://api.example.com/v1 --a-key '$KEY_A' --a-model model-id \
  --b-url https://relay.example.com/v1 --b-key '$KEY_B' --b-model model-id \
  --only C1,C4,C7 --out-json compare.json --out-md compare.md --out-html compare.html

inferdiff watch --base-url https://relay.example.com/v1 --model "$MODEL" \
  --profile relay --interval 60 --max-runs 10 --out-jsonl watch.jsonl \
  --prom-out watch.prom --metrics-port 0 --fail-on-breach

inferdiff replay ./after --baseline ./before --out-json replay.json \
  --out-sarif replay.sarif --out-junit replay.xml --out-html replay.html
```

`compare` 并排展示两端的探针结果、终止原因和延迟。也可用 `--before-url`、`--after-url` 和 `--request` 向两端重放同一请求。

`watch` 定时执行体检，省略 `--max-runs` 时持续运行。用 `--webhook-url "$INFERDIFF_WEBHOOK"` 可通过通用 JSON、飞书或 Lark Webhook 接收故障和恢复通知。`--cooldown` 控制重复故障通知的间隔。

`--prom-out` 在每轮检查后原子替换 Prometheus 文本文件。`--metrics-port` 通过回环地址上的 `/metrics` 提供最新快照，使用 `0` 会自动选择可用端口并打印抓取地址。快照记录健康状态、评级、探针结果、有效 TTFT 和最近一次检查时间。

`replay` 可检查单个 `.trace.jsonl` 文件或整个目录。`--baseline` 按相对路径匹配轨迹，兼容 Windows 和 POSIX 路径分隔符，并区分新增、修复与未变化的问题。输入缺失、目录为空或轨迹格式有误时，退出码为 `1`。新增 P0 问题退出码为 `2`。使用 `--strict` 时，新增 P1 问题退出码为 `3`。

`record` 和原始流 `audit` 的上限为 32 MiB 和 32,768 帧，单条协议记录上限为 1 MiB。单份轨迹可包含 64 MiB、32,768 帧，单行 JSONL 上限为 16 MiB。录制达到本地捕获或序列化上限时退出码为 `1`，并尽量保留已捕获的片段。离线检查会将该片段视为证据不足。`replay` 按全部输入合计字节数和帧数，最多接受 1,024 份轨迹。代理捕获超过 16 MiB 解码数据或 32,768 帧时仍会继续转发，并将判定状态标为超出捕获上限。代理最多保留 4 MiB 请求元数据。

## 在 pytest 中检查流式协议

`inferdiff.testing` 只使用标准库。`assert_sse_honest` 检查已捕获的 SSE，`assert_endpoint_honest` 则运行在线探针并检查是否达到指定评级。

```python
from pathlib import Path

from inferdiff.testing import assert_sse_honest

assert_sse_honest(Path("capture.sse").read_text(encoding="utf-8"), dialect="openai-chat")
```

在测试环境中安装 pytest，再通过 `conftest.py` 启用插件。

```python
# conftest.py
pytest_plugins = ["inferdiff.pytest_plugin"]
```

```python
# test_stream.py
from pathlib import Path

def test_saved_stream(assert_sse_honest):
    capture = Path("capture.sse").read_text(encoding="utf-8")
    assert_sse_honest(capture, dialect="openai-chat")
```

插件也提供 `assert_endpoint_honest` fixture。原请求要求返回用量时，可传入 `expect_usage=True`。检查失败会抛出带脱敏报告的 `InferdiffAssertionError`。

## 生成 CI 配置和评级徽章

```bash
inferdiff init --target github-actions --endpoint https://relay.example.com/v1 --model model-id
inferdiff init --target gitlab-ci --stdout
inferdiff init --target pre-commit
inferdiff doctor http://127.0.0.1:8080/v1 --json > doctor.json
inferdiff badge doctor.json --out inferdiff.svg --label "Wire health"
```

`init` 可生成 GitHub Actions 工作流、GitLab CI include 文件或离线回放的 pre-commit hook。需要鉴权时，将密钥配置为 `LLM_API_KEY`。`--stdout` 预览生成的配置，`--output` 指定文件路径，`--force` 覆盖已有文件。`badge` 将 `doctor` 的 JSON 结果转成独立的 SVG 评级徽章，也可用 `-` 从 stdin 读取。

## 本地 HTTP 200 故障基准

在仓库目录运行 `python benchmarks/run_fault_matrix.py`。测试使用本地标准库 HTTP 服务，无需 API 密钥。在 Windows 10、Python 3.12 上，五种协议的 **15/15 个故障**和 **5/5 个正常对照**均符合预期，两种首个正文字节前的故障也都通过备用上游恢复。

对 10,000 个配对 SSE 帧测得的代理交付增量，p50 / p95 / p99 分别为 **318,614.6 / 593,958.4 / 607,899.9 µs**。这次 Windows 回环突发测试使代理达到饱和，直连吞吐为每秒 19,808 帧，经代理为每秒 5,212 帧。交付耗时包含排队和缓冲。启动 15 次新进程运行 `inferdiff --help`，p50 / p95 / p99 为 **385.7 / 678.7 / 678.7 ms**。详见[完整矩阵和测量方法](benchmarks/RESULTS.md)。

## 非侵入式 KV 与存储探针

`record` 和请求重放模式的 `compare` 可在发出请求前、首个有效 Token 到达时和流结束时采样。通过 `--probe-lmcache`、`--probe-mooncake-master`、`--probe-mooncake-client` 或 `--probe-pid` 读取 LMCache MP、Mooncake Store 或 Linux `/proc/<pid>/io` 指标。`D6` 检查页缓存预热，`D7` 检查查找命中后数据未交付，`D8` 检查碎片化物理读取或有存储指标佐证的首 Token 延迟回归。

## GitHub Action 集成（CI 门禁 + 自动上传 HTML 瀑布图）

在工作流中引用 `ApacheWang/inferdiff@v0.2.0`，可执行在线 `doctor` 检查或离线 `diff` 门禁，并归档 HTML 瀑布图。

```yaml
- name: Run inferdiff wire gate
  uses: ApacheWang/inferdiff@v0.2.0
  with:
    url: http://127.0.0.1:8080/v1
    profile: full
    strict: "true"
    html-out: inferdiff-report.html
```

两种模式都可用 `sarif-output` 和 `junit-output` 写入 CI 报告。下面的示例检查两份已保存的轨迹。

```yaml
- name: Run inferdiff wire gate with CI reports
  uses: ApacheWang/inferdiff@v0.2.0
  with:
    before-trace: traces/baseline.trace.jsonl
    after-trace: traces/target.trace.jsonl
    sarif-output: reports/inferdiff.sarif
    junit-output: reports/inferdiff.xml
```

默认的 `version: bundled` 安装 Action 随附的源码。设置 `version: ""` 可安装 PyPI 的最新版本，也可以用 `version: "0.2.0"` 固定版本。`upload-artifact` 控制 HTML 瀑布图的上传，SARIF 和 JUnit 文件可由工作流另行上传。

命令行也支持报告导出。`doctor`、`audit`、`diff` 和 `replay` 可使用 `--out-sarif`（SARIF 2.1.0）和 `--out-junit`（JUnit XML），`compare` 支持 `--out-junit`。

## 健康评级与确定性 CI 退出码

- **Doctor 评级**：`A+`（全部探针通过、零跳过零告警）、`A`（无 P0/P1 问题，含 P2 建议告警或未触发/跳过项）、`B`（1 项 P1 告警）、`C`（2 项及以上 P1 告警）、`F`（检出 P0 静默协议违约或传输/HTTP 硬失败）。

| 退出码 | 枚举常量 | CI 语义 |
| :--- | :--- | :--- |
| `0` | `EXIT_OK` | 门禁通过（`doctor` 评为 `A+` / `A` / `B` / `C` 且未加 `--strict`） |
| `1` | `EXIT_USAGE_OR_IO_ERROR` | CLI 参数错误、轨迹格式损坏、目标不可达或非 200 HTTP 硬失败 |
| `2` | `EXIT_SILENT_PROTOCOL_BREACH` | 检出 P0 静默协议违约（`D1` / `D2` / `D4` 或 `doctor` P0 `FAIL`） |
| `3` | `EXIT_SEMANTIC_REGRESSION` | 检出 P1 回归或失真（`D3` / `D5`、终态漂移、TTFT 退化、`--fail-on any-diff` 或 `doctor --strict` P1 告警） |

## 离线安全与默认脱敏契约

- 单文件 `--html` 瀑布图内置零外链哈希锁定 CSP（`default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-...'; img-src data:;`），自适应帧折叠严格控制在 `80 KiB` 以内，断网跳板机直接双击秒开。
- 默认对外导出（`github-issue` / `json` / `html`）不回显任意 Prompt 正文与原始报文，如需附带原始帧请审阅后显式传入 `--include-body` 或 `--include-wire`。

## 生态定位：`inferdiff` 与现有开源工具的互补边界

`inferdiff` 刻意保持**“流式线协议手术刀”**的克制边界，不做大而全的模型智商排行榜或高并发压测平台，而是与社区成熟工具形成上下游互补：

| 相邻工具类别 | 优秀开源代表 | 什么时候应该用它们？ | 什么时候应该用 `inferdiff`？ |
| :--- | :--- | :--- | :--- |
| **语义评测与提示词回归** | [promptfoo](https://github.com/promptfoo/promptfoo) | 评估提示词改动或换模型后的最终回答准确率、RAG 忠实度与越狱安全性。 | 排查 SDK 拼装之前的**底层流式静默损坏**（`HTTP 200` 下的工具 JSON 半途截断、漏发闭合事件、跨包 `U+FFFD` 乱码）。 |
| **高并发吞吐压测** | [GuideLLM](https://github.com/vllm-project/guidellm)、[LLMPerf](https://github.com/ray-project/llmperf) | 测量高并发下的极限 QPS、TTFT/TPOT 分位数曲线与集群容量水位。 | 在压测前后**挤干跑分水分**（拦截 `ignore_eos` 下的 `8 / 8000` 定长早退、空握手帧刷低首字延迟、前缀缓存串扰与 v0.2 页缓存假高分）。 |
| **综合题库与渠道审计** | [ddalcu/llmprobe](https://github.com/ddalcu/llmprobe)、[lmspeed-audit](https://github.com/nexmoe/lmspeed-audit) | 在 Node.js 环境下用内置固定题库跑 API 覆盖率、GPQA/AIME 推理得分或渠道指纹筛查。 | 在只有 Python 的 GPU 算力容器或跳板机内，**零依赖录制并帧级 `diff` 你自己真实挂掉的生产请求**（平权支持 OpenAI Chat/Responses、SGLang 原生 `/generate` 与 Ollama NDJSON），并一键导出 25 行上游复现工单。 |
| **本地反向代理抓包面板** | [StreamLens](https://github.com/alexandrmotologa/streamlens)、[ForkMind](https://github.com/Medhovarsh/forkmind) | 在本地挂常驻反向代理拦截应用流量，在浏览器面板里交互式查看对话分支。 | 无需改架构挂代理，直接在命令行或 GitHub Actions CI 中跑**确定性回归门禁（退出码 `0/1/2/3`）**并导出小于 `80 KiB` 的内网离线单文件 HTML 帧瀑布图。 |

### 明确“不做什么”（Non-Goals）

- **不做裁判模型打分与智商题库**：不消耗大量 Token 测数学题或代码题；所有告警 100% 基于原始线协议字节、JSON 语法树与单调时钟时间戳确定性给出。
- **不引入重型运行时依赖**：核心 CLI 与 HTML/SVG 瀑布图渲染器永久保持 **Python 3.10+ 标准库零第三方强依赖**，不引入 Node.js、PyTorch 或任何外部 CDN 脚本。

## License

MIT
