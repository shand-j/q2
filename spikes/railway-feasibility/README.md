# Railway Feasibility Spike (`spikes/railway-feasibility`)

Self-contained Node.js 22+ / TypeScript probe suite pinned to `railway@3.22.1` for
GitHub Issue `shand-j/q2#16` (`RAILWAY-SPIKE`), plus a local Docker network-namespace /
`nftables` / privilege-drop proof harness.

## Layout

- `runner/egress.nft.template` — VM-level `inet qaas_egress` default-deny ruleset template.
  Metadata and Railway control-plane denies precede explicit destination allows; explicit
  allows precede broad RFC1918/loopback denies; IPv6 is default-denied unless explicitly allowed.
  Every rule carries packet/byte counters; `log prefix` is optional and auto-detected at boot.
- `runner/bootstrap-runner.sh` — trusted root entrypoint: loads and verifies `qaas_egress`
  (`policy drop` on `hook output`) before remounting `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`,
  `/lib64` read-only (`--rbind` so `/etc/hosts` and `/etc/resolv.conf` submounts stay visible),
  then drops to `uid=10001` via `setpriv --no-new-privs --inh-caps=-all --ambient-caps=-all
  --bounding-set=-all`. Fails closed with exit `78` if the firewall cannot be established.
- `runner/run-bounded.sh` — POSIX-sh exec supervisor: dedicated process-group `timeout`
  (TERM, then KILL after `QAAS_KILL_AFTER_SEC`), per-stream bounded capture without SIGPIPE,
  full artifact capture into a size-capped tmpfs, exact exit-code preservation, and JSON result.
- `src/cli.ts` — `preflight`, `probe`, and `list-checks` commands emitting machine-readable JSON
  keyed by `SPIKE-01`..`SPIKE-12` and mapped to `AT-002-01` / `AT-004-01..05`.
- `local/` — Docker proof harness (`--cap-add=NET_ADMIN --cap-add=SYS_ADMIN` on disposable
  containers) with committed evidence in `local/evidence/`.

## Usage

```bash
npm ci
npm run build
npm test                 # unit tests (policy, classification, nft renderer, preflight, bounded exec)

# Fail-closed preflight (exit 20 BLOCKED_MISSING_RAILWAY_CREDENTIALS when no token is set)
npm run preflight

# Local Docker proof (requires Docker; cleans up all containers, networks, and image on exit)
npm run local:proof

# Live Railway probes (requires a dedicated synthetic validation environment in coglabs)
export RAILWAY_TOKEN="<project-token-scoped-to-validation-env>"
export SPIKE_ENVIRONMENT_ID="<validation-environment-uuid>"
# Optional: narrowly approved PRIVATE probe + synthetic private target
# export SPIKE_ALLOW_PRIVATE_PROBE=1
# export SPIKE_PRIVATE_TARGET_HOST="synthetic-target.railway.internal"
npm run probe -- --json results/live-report.json
```

## Exit codes

| Code | Status |
| --- | --- |
| `0` | `PASSED` / `READY` |
| `1` | `FAILED` (one or more assertions failed, or orphan/protected-site drift detected) |
| `20` | `BLOCKED_MISSING_RAILWAY_CREDENTIALS` |
| `21` | `BLOCKED_PROTECTED_ENVIRONMENT` (targeting `coglabs` production `a5695c0b-a63c-4b7b-bbae-b5c5e979e70f`) |
| `22` | `BLOCKED_PREFLIGHT` (auth/scope/inventory/baseline verification failure) |

## Safety boundary

The suite never deploys services and refuses to target the protected `coglabs` production
environment (`a5695c0b-a63c-4b7b-bbae-b5c5e979e70f`, web service
`85410636-4536-4368-a968-c1c171ca579a`, baseline deployment
`51b00279-b6f8-407f-9d59-3282afbda4e7`). It records read-only production deployment health before
and after live runs, inventories pre-existing sandboxes, and only destroys sandboxes created by
the current run ID. Exhaustive orphan checks combine `Sandbox.list()` with a paginated GraphQL
`sandboxes` query because `railway@3.22.1`'s `Sandbox.list()` fetches a single page only.
