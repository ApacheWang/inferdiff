# CI Gates, Auditing, Replay, Compare & pytest SDK

## Audit Captures & Stdin (`inferdiff audit`)

```bash
inferdiff audit capture.sse --dialect openai-chat --expect-usage --strict
inferdiff audit - --dialect openai-chat --sarif reports/audit.sarif --junit reports/audit.xml < capture.sse
inferdiff audit traces/run.trace.jsonl --github-issue
```

- Pass `-` to read SSE, NDJSON, or `.trace.jsonl` from stdin. In PowerShell, use `cmd /c "inferdiff audit - --dialect openai-chat < capture.sse"` to preserve raw bytes.
- JSON, SARIF 2.1.0, JUnit XML, and GitHub Issue outputs redact credentials automatically.
- `--html` accepts a saved trace and writes an offline `<80 KiB` frame waterfall.
- `--expect-usage` checks whether a stream delivered requested usage; `--strict` elevates P1 findings to exit code `3`.

## Offline Trace Replay (`inferdiff replay`)

```bash
inferdiff replay ./traces/run.trace.jsonl
inferdiff replay ./after --baseline ./before \
  --out-json replay.json --out-sarif replay.sarif \
  --out-junit replay.xml --out-html replay.html
```

`replay` evaluates current detectors over saved `.trace.jsonl` files or directories locally. With `--baseline`, it matches traces by relative path across Windows and POSIX separators, runs pair checks, and classifies findings into `NEW_BREACHES`, `FIXED_BREACHES`, and `UNCHANGED`.

- Exit `1`: missing, empty, or malformed input bundles
- Exit `2`: new P0 findings
- Exit `3`: new P1 findings under `--strict`

## Side-by-Side Comparison & Recording (`inferdiff compare` / `record`)

### A/B Canary Comparison

```bash
inferdiff compare \
  --a-url https://api.example.com/v1 --a-key '$KEY_A' --a-model model-id --a-label Baseline \
  --b-url https://relay.example.com/v1 --b-key '$KEY_B' --b-model model-id --b-label Relay \
  --only C1,C4,C7 --out-json compare.json --out-md compare.md --out-html compare.html
```

Use `--markdown` for paste-ready stdout. The verdict prioritizes suspected model mismatch, then contract drift, then latency regression (default threshold: B/A increase >= 50% and >= 20 ms on matched samples).

### Single Request / Suite Record & Replay

```bash
# Record one request or a multi-line .jsonl suite (strict RFC 9112 framing + per-frame flush)
inferdiff record --url http://127.0.0.1:8080/v1/responses -d request.json -o target.trace.jsonl

# Replay the same payload against two endpoints with per-target credentials
inferdiff compare \
  --before-url http://127.0.0.1:8080/v1/chat/completions \
  --after-url  http://127.0.0.1:8081/v1/chat/completions \
  --before-header "Authorization: Bearer $KEY_A" \
  --after-header  "Authorization: Bearer $KEY_B" \
  -d request.json --save-dir ./traces --html compare.html --fail-on p1
```

## Python Assertions & pytest Plugin (`inferdiff.testing`)

`inferdiff.testing` uses only the Python standard library (`assert_sse_honest` for captured SSE and `assert_endpoint_honest` for live doctor grade assertions). Failures raise `InferdiffAssertionError` with a redacted report.

```python
from pathlib import Path
from inferdiff.testing import assert_sse_honest

assert_sse_honest(Path("capture.sse").read_text(encoding="utf-8"), dialect="openai-chat")
```

To use the opt-in pytest fixtures (`assert_sse_honest` and `assert_endpoint_honest`), register the plugin in `conftest.py`:

```python
# conftest.py
pytest_plugins = ["inferdiff.pytest_plugin"]
```

```python
# test_stream.py
from pathlib import Path

def test_saved_stream(assert_sse_honest):
    capture = Path("capture.sse").read_text(encoding="utf-8")
    assert_sse_honest(capture, dialect="openai-chat", expect_usage=True)
```

## CI Scaffolding & Grade Badges (`inferdiff init` / `badge`)

```bash
inferdiff init --target github-actions --endpoint https://relay.example.com/v1 --model model-id
inferdiff init --target gitlab-ci --stdout
inferdiff init --target pre-commit

inferdiff doctor http://127.0.0.1:8080/v1 --json > doctor.json
inferdiff badge doctor.json --out inferdiff.svg --label "Wire health"
```

`init` generates a GitHub Actions canary workflow, a GitLab CI include, or an offline replay pre-commit hook (using `LLM_API_KEY` for authenticated endpoints; pass `--output` or `--force` as needed). `badge` converts doctor JSON (or `-` from stdin) into a self-contained SVG grade badge.

## GitHub Action (`ApacheWang/inferdiff@v0.2.1`)

### Live Canary Gate

```yaml
- name: Run inferdiff wire gate
  uses: ApacheWang/inferdiff@v0.2.1
  with:
    url: http://127.0.0.1:8080/v1
    profile: full
    strict: "true"
    html-out: inferdiff-report.html
```

### Offline Trace Diff with SARIF & JUnit

```yaml
- name: Run inferdiff wire gate with CI reports
  uses: ApacheWang/inferdiff@v0.2.1
  with:
    before-trace: traces/baseline.trace.jsonl
    after-trace: traces/target.trace.jsonl
    sarif-output: reports/inferdiff.sarif
    junit-output: reports/inferdiff.xml
```

- `version: bundled` (default) installs from the Action checkout; `version: ""` installs latest PyPI; `version: "0.2.1"` pins an exact version.
- `upload-artifact` controls uploading the HTML waterfall artifact. Upload SARIF/JUnit separately when needed.
- On the CLI, `--out-sarif` (SARIF 2.1.0) and `--out-junit` (JUnit XML) are supported on `doctor`, `audit`, `diff`, and `replay` (`compare` supports `--out-junit`).

## Airgap-Safe HTML & Privacy Defaults

- Single-file HTML5 + inline SVG waterfalls embed a hash-locked CSP (`default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-...'; img-src data:;`) with zero external scripts, fonts, or stylesheets and adaptive folding under `80 KiB`.
- Shareable exports (`export`, `diff --html`, `audit --html`, `doctor --html`) omit arbitrary request bodies and raw wire payloads by default; pass `--include-body` or `--include-wire` to `export` only after reviewing your trace.
