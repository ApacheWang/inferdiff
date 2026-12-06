# Live Proxy, Failover, Watch & Prometheus Observability

## Streaming Wire-Tap Proxy (`inferdiff proxy`)

```bash
inferdiff proxy --upstream https://api.openai.com --save-dir ./traces --only-breaches
```

Set your OpenAI-compatible client's base URL to `http://127.0.0.1:8787/v1`. For Claude Code or a Gemini SDK, set `--upstream` to the provider's HTTPS origin and use `http://127.0.0.1:8787` as the client's base URL if the SDK appends the versioned API path itself.

Keep API credentials in your client configuration. The proxy forwards them upstream and redacts them from logs, captures, status JSON, and exported issue text.

- **Zero-buffer forwarding**: streamed bytes are forwarded to the client immediately as they arrive; detectors `D1`–`D4` run once the stream finishes.
- **Live dashboard**: open `http://127.0.0.1:8787/_inferdiff/` for recent requests, frame timelines, findings, and redacted GitHub Issue markdown.
- **JSON status**: `http://127.0.0.1:8787/_inferdiff/status` serves dashboard counters as JSON.
- **Headless / save-all modes**: pass `--no-ui` to disable the dashboard and in-memory event history; omit `--only-breaches` to save passing traces alongside breaches.

## Automatic Pre-Body Failover

```bash
inferdiff proxy --upstream https://primary.example.com \
  --fallback-url https://fallback.example.com \
  --fallback-api-key env:FALLBACK_API_KEY
```

With a fallback configured, the proxy retries the request once when the primary returns HTTP `429`, `502`, `503`, or `504`, or hits an eligible pre-response transport failure. For HTTP `200` streaming or chunked responses, it can also recover from a timeout or incomplete transport before the first body byte arrives.

Failover stops once any body byte is received or response headers are committed to the client. Every proxied response carries `X-Inferdiff-Upstream: primary` or `fallback`.

## Prometheus Metrics & Grafana Dashboard

Scrape `http://127.0.0.1:8787/_inferdiff/metrics` for:

- Request and failover counters
- Findings by detector (`D1`–`D4`) and severity
- Active in-flight stream gauge
- Effective TTFT (`ttft_effective_ms`) histogram

Scrapes are enabled by default on loopback binds. Set `--metrics-token env:INFERDIFF_METRICS_TOKEN` to require Bearer authentication (or to enable authenticated scrapes on non-loopback binds). Disable the endpoint with `--no-metrics`.

Import [examples/grafana-inferdiff-dashboard.json](../examples/grafana-inferdiff-dashboard.json) into Grafana and select your Prometheus data source.

## Continuous Canary Monitoring (`inferdiff watch`)

```bash
inferdiff watch --base-url https://relay.example.com/v1 --model "$MODEL" \
  --profile relay --interval 60 --max-runs 10 --out-jsonl watch.jsonl \
  --prom-out watch.prom --metrics-port 0 --fail-on-breach
```

- Omit `--max-runs` for continuous monitoring.
- Add `--webhook-url "$INFERDIFF_WEBHOOK"` for failure and recovery notifications to a generic JSON, Feishu, or Lark webhook (`--cooldown` controls repeat failure alert intervals).
- `--prom-out` atomically replaces a Prometheus textfile after each cycle.
- `--metrics-port` serves the latest snapshot at `/metrics` on loopback (`0` picks an ephemeral port and prints the scrape URL), exposing health, grade, probe statuses, effective TTFT, and last-check timestamp.
