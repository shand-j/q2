# Q2 Lark Router Operations

`ops/lark/start-router.sh` validates `ops/lark/q2-routing.json` and persisted router state, then `exec`s `python -m qaas.lark_router.cli run` in the foreground.

## Supervisor model (`tini` PID 1)

Run the script directly as the supervised command — do not wrap it in `nohup ... &`:

```sh
/usr/bin/tini -- /app/ops/lark/start-router.sh
```

Because the script uses `exec`, the Python daemon keeps the shell's PID, receives `SIGTERM`/`SIGINT` forwarded by `tini`, and exits without leaving detached `nohup` orphans. By default logs are appended to `${HOME}/.local/log/qaas/lark-router.log`; set `Q2_LARK_ROUTER_LOG_TO_STDOUT=1` to send daemon logs to container stdout/stderr for Railway log collection.

## Path configuration

By default the script detects the checkout root from its own location (`<root>/ops/lark/start-router.sh`), which works for both `/app` and `/var/lib/q2/worktrees/...` layouts. Overrides:

- `Q2_REPO_ROOT`: repository root used for `lark-cli` cwd and local git status (default: script-relative checkout root).
- `Q2_WORKTREE_ROOT`: checkout root containing `ops/lark/q2-routing.json` and optional `.venv` (default: `Q2_REPO_ROOT`).
- `QAAS_LARK_ROUTER_PYTHON` / `UV_PROJECT_ENVIRONMENT`: Python interpreter selection (falls back to `<worktree>/.venv/bin/python`, `<repo>/.venv/bin/python`, then `python3`).
- `QAAS_LARK_ROUTER_ROUTING_CONFIG_PATH`, `QAAS_LARK_ROUTER_STATE_DIR`, `QAAS_LARK_ROUTER_KIMI_BIN`, `QAAS_LARK_ROUTER_LARK_CLI_BIN`: standard router settings overrides.
- `Q2_LARK_ROUTER_LOG_DIR` / `Q2_LARK_ROUTER_LOG_FILE`: log destination overrides.

## PID file safety

`${STATE_DIR}/router.pid` is written with `0600` permissions. A live PID in the file only blocks startup when `/proc/<pid>/cmdline` also matches the router daemon (`qaas.lark_router`, `lark_router.daemon`, or `qaas-lark-router`). A recycled PID belonging to any other process is never signaled or trusted; the stale PID file is replaced and startup proceeds.
