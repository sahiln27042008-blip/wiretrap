# WireTrap

**Interactive & Seeded Distributed Wire Debugger** for trapping live AI agent runtimes, MCP servers, and multi-hop service workflows (`SOC -> Jira -> Stripe -> AI -> DB`).

## Core Capabilities

- **Two Breakpoints Per Hop (`REQUEST` & `RESPONSE`):** Pause time before a call hits the upstream service *and* after the upstream service commits before the caller receives the reply.
- **Full Wire Control:** `Deliver`, `Delay (e.g. 21s)`, `Duplicate (N)`, `Reorder`, `Custom Body/Status`, `Inject 503`, `Drop (Blackhole)`, and real kernel `TCP RST` (`SetLinger(0)`).
- **Physical Link Presets (Gilbert-Elliott 2-State Markov Chain):** `fiber-healthy`, `fiber-degraded`, `wireless-strong`, `wireless-weak`, and `multipath-ecmp` driven by a deterministic `Mulberry32` PRNG (`--seed`).
- **OS Clock Skew Shim (`shim/clockskew.c`):** `LD_PRELOAD` `clock_gettime()` / `gettimeofday()` override (`WIRETRAP_CLOCK_SKEW_MS`) for Linux containers.
- **Flight Recorder (`wiretrap-trace.jsonl`):** Unified JSONL trace of every hop, phase, status, `Idempotency-Key`, and injected fault.

## Quickstart (via Docker `golang:1.23` or local Go)

```bash
go run ./cmd/wiretrap \
  --addr 127.0.0.1:9000 \
  --mode interactive \
  --routes soc-db=http://127.0.0.1:3001,stripe=http://127.0.0.1:3002
```

Open `http://127.0.0.1:9000/` for the live breakpoint Web UI, and point clients to `http://127.0.0.1:9000/trap/<route>/...`.
