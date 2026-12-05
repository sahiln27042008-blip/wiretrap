# WireTrap

**Adversarial Enterprise Cage & Visual Distributed Systems Debugger** for trapping live AI agents (LangGraph, CrewAI, MCP servers) inside a realistic multi-service topology (`SOC <-> Jira <-> GitHub <-> Stripe <-> Postgres <-> LLM`).

## Zero-CLI Web Control Plane

Run the binary with zero configuration flags and open `http://127.0.0.1:8080`:

```bash
go run ./cmd/wiretrap
```

Everything is controlled from the browser UI:
- **Dynamic Route Manager:** Add, edit, and remove `/trap/<route>/...` targets live without restarting.
- **Conditional Breakpoints:** Auto-pause only on specific methods/paths (e.g. `POST /charge`), letting background health checks pass through.
- **Out-of-Order & Concurrent Replay:** Release Frame #2 before Frame #1, or fire **Concurrent 2x** identical requests at the exact same millisecond.
- **Stale-Read Cache Injection:** Click **Cache & Serve Stale** on any response to feed outdated JSON state to subsequent reads.
- **Bandwidth Throttle & Truncation:** Drip-feed responses (`bytes/sec`) or truncate payloads mid-stream.
- **Container & Clock Nemesis (`internal/nemesis`, `shim/clockskew.c`):** `SIGSTOP` 22s freeze, `SIGKILL`, and live `-60s..+60s` `LD_PRELOAD` clock skew slider.
- **Ground-Truth Postgres Oracle (`internal/oracle`):** Connects directly to Postgres over the v3 wire protocol to assert `NO_DUPLICATE_ORDER_COMMITS`, `NON_NEGATIVE_BALANCE`, `CONSERVATION_OF_MONEY`, and `MONOTONIC_FENCING_TOKEN`.

## Enterprise Cage (`cage/docker-compose.yml`)

```bash
cd cage
docker compose up --build
```
