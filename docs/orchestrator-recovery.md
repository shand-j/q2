# q2-team-orchestrator Recovery and Rollback

This document covers recovery, rollback, and operational runbook procedures for the durable Railway `q2-team-orchestrator` service.

## Deployment boundary

This service is the consultancy-internal delivery control plane. It is deployed
from `services/q2-team-orchestrator/` into its own dedicated Railway project
(approved infrastructure below) and is **not** part of the per-engagement
blueprint (`.railway/railway.ts`): client engagement projects must never receive
the internal orchestrator, the platform GitHub App private key, or the internal
Lark app secret.

## Approved infrastructure

| Resource | Identifier |
| --- | --- |
| Railway project | `802fca7b-64fb-4582-8f76-b8fb15181cfb` |
| Railway environment | `e6c19dd5-6ba7-443a-8caf-507a81937c57` |
| Service | `q2-team-orchestrator` (`363ce8d6-9585-432c-abaf-9770c188307e`) |
| Persistent volume | `79d4aa9a-fc7a-4b0e-899d-685e07213183` mounted at `/var/lib/q2` |

## Required sealed variables

The service stays healthy in `waiting-for-credentials` until all of these are set. Missing names are reported on `/status`; values are never logged or exposed.

- `GITHUB_APP_ID`
- `GITHUB_APP_INSTALLATION_ID`
- `GITHUB_APP_PRIVATE_KEY`
- `LARK_APP_SECRET`

Kimi authentication does **not** use `KIMI_MODEL_API_KEY` or direct Moonshot metered billing. It uses managed subscription OAuth persisted under `/var/lib/q2/kimi`.

Non-secret defaults are already provided: `HOME=/var/lib/q2`,
`Q2_STATE_DIR=/var/lib/q2`, `Q2_REPOSITORY=shand-j/q2`,
`KIMI_CODE_HOME=/var/lib/q2/kimi`, `XDG_CONFIG_HOME=/var/lib/q2/config`,
`KIMI_DISABLE_TELEMETRY=1`, `KIMI_CODE_AGENT_SWARM_MAX_CONCURRENCY=12`.
`LARK_APP_ID` is runtime-only; set it in the Railway dashboard if the Lark
listener is required.

## Kimi managed OAuth setup

1. Deploy the service with the non-Kimi credentials above.
2. `/status` will report `waiting-for-kimi-oauth`.
3. Open a shell in the running service (e.g., Railway shell).
4. Run the Kimi CLI `/login` device-code flow and complete cloud OAuth.
5. The credential is written under `/var/lib/q2/kimi`, which is on the persistent volume and restricted to the service user (`0700`).
6. The service detects the credential, transitions to `ready`, and boots the Lead/TDM.

Never copy an OAuth file from another machine or from a dispatcher session. The credential must be created fresh inside this service.

## Single-writer locking

The orchestrator acquires an advisory lock on
`/var/lib/q2/orchestrator/orchestrator.lock` at startup. A second instance will
retry for ~2 seconds and then exit, preventing split-brain state writes during
rolling deploys or restarts.

## Role lifecycle across restarts and redeploys

The supervisor distinguishes a **fresh service boot** from **in-process completion**:

- **Fresh service boot:** each supervisor process starts with an empty in-memory
  completion set. For each primary role (`technical-lead`, `delivery-manager`),
  the newest persisted session (selected by `startedAt`, never directory order)
  is inspected:
  - `completed` from an earlier boot: the runner **continues the persisted
    session** with `kimi -S <sessionId>` and a new-cycle prompt so prior context
    is preserved without replaying finished work. If the old Kimi session cannot
    be resumed at all (and the failure is not quota exhaustion), it falls back
    once to a **controlled new mission** session.
  - `running`, `paused`, or `blocked`: resumed with `-S <sessionId>` (never a
    duplicate session, #25).
  - `failed` or absent: started as a new mission session.
- **Pre-turn running heartbeat:** before every turn (including the initial
  turn), the runner persists a `running` session record with the active `kimi`
  child `pid`, the supervisor `bootId`, and `lastHeartbeatAt`, and refreshes the
  heartbeat every 2 seconds during long turns. If a supervisor boots while a
  prior boot's `kimi`/runner process is still alive (verified via PID liveness,
  non-zombie state, and `/proc/<pid>/cmdline` on Linux), it does **not** spawn a
  duplicate `kimi -S` against that in-flight session.
- **Same-process completion:** once a role completes its delivery cycle during
  the current supervisor process, it is recorded in memory (and matched against
  the persisted heartbeat from this boot) and is **never relaunched** by the 10s
  supervision tick. Prompts queued on role stdin during a turn are drained
  before the runner exits on `[GOAL_COMPLETED]`. Completed roles remain healthy
  in `/status`; blocked roles report `degraded` and are likewise not hot-looped.
  Roles that exit abnormally (before or after establishing a session) retry with
  bounded exponential backoff (5s base, 60s cap).

## Renewable GitHub App authentication (`git` and `gh`)

GitHub App installation tokens expire after **one hour**, which is shorter than
a long-running Kimi role session. Static `GH_TOKEN` exports or host-specific
`/var/lib/q2/bin` wrappers are not sufficient.

The service ships a portable token broker (`dist/src/github-auth.js`) and `gh`
wrapper (`bin/gh`, on `PATH` via `/app/bin` in the image):

- **Shared cache:** installation tokens are cached in memory and in
  `<stateDir>/orchestrator/github-token.json` (`0600`), scoped to
  `Q2_REPOSITORY`. Callers refresh single-flight when the token is within five
  minutes of its GitHub-reported `expires_at`.
- **`git`:** role children receive `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_*`/
  `GIT_CONFIG_VALUE_*` entries that reset inherited static helpers and set
  `credential.https://github.com.helper` to the broker's `git-credential`
  command (using the absolute Node binary path). Every `git fetch`/`git push`
  obtains a currently valid token on demand without modifying `~/.gitconfig`.
- **`gh`:** `bin/gh` resolves the real `gh` binary (skipping its own directory
  and symlinks to itself), obtains a fresh/cached token from the broker, and
  execs real `gh` with `GH_TOKEN`/`GITHUB_TOKEN` set. Every `gh` call therefore
  renews beyond the first hour.
- **Boot resilience:** role spawn exports an initial `GH_TOKEN` for non-`gh`
  tooling; if the GitHub API is temporarily unreachable at spawn, role boot
  still proceeds and `git`/`bin/gh` mint lazily on first use.

## Graceful shutdown

On `SIGTERM`/`SIGINT` (Railway signals PID 1, `tini`, which forwards the signal
to its direct child, the Node supervisor):

1. Health endpoint returns `shutting-down`.
2. Each child role process receives `SIGTERM` and has 10 seconds to exit. Role
   runners install signal handlers before their initial turn, forward `SIGTERM`
   to the active `kimi` process group (including tool subprocesses), escalate to
   `SIGKILL` after a grace period (`KIMI_KILL_GRACE_MS`, default 3000ms), and
   await child exit before exiting.
3. The Lark consumer's stdin is closed and it receives `SIGTERM` (escalating to
   `SIGKILL` after 3s); in-flight status ticks and Lark callbacks are drained
   before the state lock is released.
4. Health server closes and the state lock is released. Node exits `0`, `tini`
   reaps it, and the container exits with Node's exit status.

All `state.json` writes use unique per-write temp files (`tmp.<pid>.<uuid>`)
with atomic rename, and read-modify-write updates are serialized through an
in-process `updateState` mutex so concurrent status ticks, Lark callbacks, and
quota recovery never clobber each other or crash on `ENOENT`.

## PID 1 init and zombie reaping (`tini`)

### Root cause (#47)

Previously `node dist/src/index.js` ran directly as PID 1. When a role runner or
tool shell spawned grandchildren (`uv`/`tokio` workers, mock CLIs, nested agent
tool calls) and the intermediate parent exited or was `SIGKILL`ed first, those
grandchildren were reparented to PID 1. Node's event loop only `waitpid`s its
own direct `ChildProcess` handles, not adopted orphans, so exited grandchildren
accumulated as `Z` (`ppid=1`) processes. On 2026-12-18 this reached ~700 zombies
against the shared cgroup `pids.max=1000` budget, causing intermittent `EAGAIN`
failures in `uv_thread_create` and `tokio` worker spawns during parallel
specialist/QA waves.

### Container process, UID, and signal model

- **Init:** the runtime stage installs Debian bookworm's `tini` package
  (`0.19.0-1+b3`, `/usr/bin/tini`) via `apt-get --no-install-recommends` in the
  digest-pinned `node:24-slim` image. Apt verifies Debian archive signatures and
  package SHA256 hashes, and `/var/lib/apt/lists/*` is removed in the same
  layer.
- **Entrypoint:** `ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]`
  uses JSON exec form so `tini` is PID 1 with no wrapper shell above it.
- **Privilege drop:** `RAILWAY_RUN_UID=0` lets `docker-entrypoint.sh` `chown -R
  q2:q2 /var/lib/q2` on the root-mounted Railway volume, then `exec gosu q2:q2
  node dist/src/index.js "$@"`. Both `exec`s keep the same direct-child PID, so
  Node (and all role runners) run as `q2` (UID 1001) while `tini` stays root
  PID 1. If the container is started as non-root (`--user 1001`), the entrypoint
  skips `chown` and `exec`s Node directly under `tini`.
- **Cross-UID reaping:** Linux reparents orphaned descendants in a PID namespace
  to PID 1 regardless of UID (PID 1 needs no `PR_SET_CHILD_SUBREAPER`). When an
  adopted orphan exits, `tini`'s `SIGCHLD` loop drains `waitpid(-1, WNOHANG)`
  and reaps it.
- **Signal forwarding (`-g` intentionally omitted):** `tini` forwards
  `SIGTERM`/`SIGINT` to its direct child PID (Node), and exits with Node's exit
  code (`0` after graceful shutdown, or `128+N` if Node dies from signal `N`).
  `tini -g` would broadcast `SIGTERM` to the child's entire process group, which
  includes role runners and the Lark consumer (`detached: false`); a role runner
  could then exit before `supervisor.shutdown()` sets `shutdownInProgress`,
  recording a spurious role failure/backoff and bypassing the supervisor's
  `/healthz` and lock-release ordering. `kimi` is spawned with `detached: true`
  (its own session/process group), so PID-1 group broadcast would never reach
  `kimi` tool shells anyway — role runners forward `SIGTERM`→`SIGKILL` to
  `-kimiPid` explicitly.
- **Regression tests:** `test/container-init.test.ts` statically verifies the
  digest-pinned base, signed `apt` `tini` install, exec-form `ENTRYPOINT`,
  `gosu` drop, `.dockerignore`, and absence of secrets/dev tools.
  `test/pid1-reaper.test.ts` exercises orphan reaping across repeated
  `SIGKILL`ed intermediate parents (`Z` count stays 0), `SIGTERM` forwarding to
  the real `dist/src/index.js` (including lock release), and exit-code
  propagation. It uses host `tini` when installed (passing `-s` to register
  `PR_SET_CHILD_SUBREAPER` outside PID 1; set `Q2_TEST_TINI_BIN=/path/to/tini`
  to test an unpacked binary) and otherwise falls back to a Python
  `prctl(PR_SET_CHILD_SUBREAPER, 1)` + `waitpid(-1, WNOHANG)` + `sigtimedwait`
  harness.

### Residual limitations

- `tini` reaps orphans **when they exit**; it does not terminate live orphaned
  daemons that never exit. Live runaway processes still occupy `pids.current`
  until cleaned up by role process-group shutdown or container stop.
- Direct-child signal forwarding depends on Node's event loop running its
  `SIGTERM` handler. If Node's event loop is permanently wedged, graceful
  forwarding stalls until Railway's stop timeout escalates to `SIGKILL`.
- Unprivileged CI hosts cannot create a nested PID namespace (`unshare` is
  blocked), so host tests prove subreaper semantics with non-PID-1 `tini` or
  `PR_SET_CHILD_SUBREAPER`; in-container PID-1 behavior is verified on
  coordinated redeploy using the checks below.

### Coordinated redeploy procedure (never kill PID 1 mid-turn)

Replacing PID 1 requires a container restart. Never `kill -9 1` or restart the
live orchestrator mid-turn to clear zombies manually: doing so interrupts active
Lead/TDM turns and specialist/QA waves.

1. Announce a redeploy handoff window and pause new dispatches and fan-out waves.
2. Wait for active `technical-lead` and `delivery-manager` turns to reach a clean
   boundary (turn complete or `[GOAL_COMPLETED]`, all subagent/QA waves exited).
   Check `/status` to confirm sessions are persisted and idle; `state.json` and
   role sessions on `/var/lib/q2` retain resume state across restarts.
3. Merge the PR to `main` only after independent peer + QA/security + Technical
   Lead exact-head review and all required checks are green (per #40; Copilot is
   retired).
4. Redeploy `q2-team-orchestrator` from `main` in Railway during the clean
   handoff window. Railway sends `SIGTERM` to PID 1 (`tini`), which forwards it
   to Node so roles and the Lark consumer drain, the state lock is released, and
   the old container exits `0` before the new container boots.
5. Confirm the new deployment passes the verification checks below before
   resuming parallel specialist/QA waves.

### Post-redeploy verification

Run inside the `q2-team-orchestrator` container shell (uses `/proc` directly, so
`procps` is not required):

1. **PID 1 is `tini`, Node runs as `q2`:**

   ```sh
   tr '\0' ' ' < /proc/1/cmdline; echo
   # Expected: /usr/bin/tini -- /usr/local/bin/docker-entrypoint.sh
   grep -E '^(Name|PPid|Uid):' /proc/1/status
   # Expected: Name: tini, PPid: 0, Uid: 0 0 0 0
   ```

2. **Zombie count stays ~0 after subagent waves:**

   ```sh
   python3 - <<'PY'
   import glob
   zombies = []
   for path in glob.glob("/proc/[0-9]*/stat"):
       try:
           raw = open(path).read()
           fields = raw[raw.rfind(")") + 2:].split()
           if fields[0] == "Z":
               zombies.append((int(path.split("/")[2]), int(fields[1])))
       except (FileNotFoundError, ProcessLookupError, PermissionError):
           pass
   print("total_zombies=", len(zombies), "ppid_1_zombies=", sum(1 for _, p in zombies if p == 1))
   PY
   ```

   Run once before a parallel specialist/QA wave and again after it completes.
   `ppid_1_zombies` should remain `0` (a transient `1` is possible only in the
   instant between a child's exit and `tini`'s `SIGCHLD` handler), rather than
   growing monotonically into the hundreds.

3. **Cgroup PID headroom and session continuity:**

   ```sh
   cat /sys/fs/cgroup/pids.current /sys/fs/cgroup/pids.max
   curl -fsS http://localhost:8080/healthz
   curl -fsS http://localhost:8080/status
   ```

   Confirm `pids.current` returns to its pre-wave baseline after the wave,
   `/healthz` is healthy, and Lead/TDM sessions resumed with their prior
   `session_id`s (no duplicate sessions, #25).

## Recovery procedures

### Credentials missing

If `/status` reports `waiting-for-credentials`, set the missing sealed variables
in the Railway dashboard and redeploy. The service remains running; no agents
are launched until all credentials are present.

### Kimi OAuth missing or expired

If `/status` reports `waiting-for-kimi-oauth`, open a shell in the service and
complete a fresh `/login` flow. The new credential persists on the volume. Do
not copy OAuth files from outside the service.

### Persistent state corruption

1. Scale the service to zero replicas.
2. Snapshot or back up `/var/lib/q2`.
3. Remove `/var/lib/q2/orchestrator/state.json` if it is unreadable.
4. Restart the service; a fresh empty state is initialized on first boot.

### Rollback

1. Revert the merge commit on `main` or open a PR that restores the previous
   `services/q2-team-orchestrator/` tree.
2. Railway will rebuild from `main` using the `railway.json` watch patterns.
3. The volume is preserved across rollbacks; Kimi OAuth credentials and session
   state remain intact.

### Quota pause

Quota exhaustion is detected only from CLI-generated signals: the
`quota.pause` meta event, structured CLI error payloads (including Kimi 2.10.0
`turn.step.retrying` with `APIProviderQuotaExhaustedError` and top-level
`type: "error"` messages), the CLI's own `error: failed to run prompt:
provider.api_error: ...` quota diagnostic on stderr, or exit code 6 — assistant
prose never triggers a pause. Transient retryable rate limits (HTTP 429 RPM,
`APIProviderRateLimitError`, bare `rate limit` in `turn.step.retrying`) are
handled inside the Kimi CLI retry loop and never pause the fleet — including
when retries are exhausted (a non-quota failure backs off per role instead).
Retry-event quota markers only pause when the turn actually exits non-zero.
When a primary role pauses (even with no `session.resume_hint` on that turn):

1. The runner checkpoints `status: "paused"` (retaining the prior known
   `sessionId`) without carrying forward a stale `quotaResetAt`. The supervisor
   latches `quotaPaused: true` with a strictly-future `quotaResetAt` parsed from
   the CLI signal, or the default 5-hour Kimi window when no future hint exists.
2. No new role turns are spawned while `quotaPaused` is true.
3. When the reset time passes — including on boot when the persisted reset time
   already expired while the service was down — the quota monitor reconciles
   once: it clears the pause flags, stale reset hints, and paused session
   statuses, then the supervisor restarts each role, which resumes its
   **persisted session** with `kimi -S <sessionId>` — no duplicate session is
   created.
4. If quota is still exhausted at resume, the turn re-pauses with a fresh
   future reset window instead of hot-looping on a past timestamp.

No automatic paid overage is ever enabled. To hold the pause indefinitely,
remove `quotaResetAt` from `/var/lib/q2/orchestrator/state.json`; to resume
immediately, set it to a past timestamp.

### Lark consumer startup failures

The consumer surfaces the CLI's actual error (redacted and compacted to a
single line, including multi-line pretty-printed `lark-cli` JSON) in `/status`
as `lark_error` — for example `lark-cli error: config/not_configured` when the
Lark profile has not been initialized. Startup and mid-run failures retry
automatically with bounded exponential backoff (base 2s, capped at 60s);
`larkConsumerReady` is reset to `false` on every boot and readiness is reported
only on the exact `[event] ready event_key=im.message.receive_v1` marker.

Inbound messages are marked seen in `larkSeenMessageIds` **only after** a
confirmed stdin handoff to every target role (or intentional ignore). When a
target role is down or backing off, the prompt is persisted in
`larkPendingPrompts` and retried until the role is live, so chat commands are
never silently dropped during role downtime or redeploys. The service exposes
only `/healthz` and `/status` on port `8080` (no inbound webhook listener).

`lark-cli` needs an initialized profile; `LARK_APP_ID`/`LARK_APP_SECRET`
environment variables alone are not sufficient. Initialize the profile
non-interactively inside the service shell, then verify:

```sh
lark-cli config init --new
lark-cli auth status
```

Do not mark Lark live-ready until `lark-cli auth status` reports a valid app
token. As of this writing, `auth status` returns `invalid_client` after
profile initialization, so the integration is intentionally reported
`lark_ready: false` until the app credentials are corrected in the Lark
developer console.
