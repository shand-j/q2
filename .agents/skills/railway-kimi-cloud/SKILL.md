---
name: railway-kimi-cloud
description: Run, resume, or inspect goal-driven Kimi Code tasks on this project's persistent Railway Cloud Agent while the local machine is offline
type: prompt
whenToUse: When the user asks for unattended agentic coding on Railway, wants to disconnect their laptop while Kimi continues, or needs to reconnect to the project's remote Kimi session
---

# Railway Kimi Cloud

Use the existing persistent Railway Cloud Agent for remote Kimi work. Run sessions from `/app/q-agent-2` so Kimi discovers this project skill.

## Fixed resources

- Agent name: `tranquil-optimism`
- Agent ID: `304ca66c-bd90-4e87-9d5a-7eebc1d84afe`
- Project: `pacific-enjoyment` (`8a13a6bd-2090-4853-830d-a9557fd1284b`)
- Environment: `production` (`3c78da58-6670-4ad0-9d24-f0af9e053b1e`)
- Remote workspace: `/app/q-agent-2`
- Kimi executable: `/root/.kimi-code/bin/kimi`
- Durable terminal session: `console-auto-sm0`

Select the existing agent explicitly. `railway ca ssh` never creates a replacement VM for a mistyped name.

## Before starting work

1. Check the VM and remote Kimi installation:

   ```bash
   railway ca list --json
   railway ca ssh tranquil-optimism -- bash -lc \
     'cd /app/q-agent-2 && /root/.kimi-code/bin/kimi --version'
   ```

   Connecting over SSH wakes a sleeping VM. If Kimi is missing, install it using the official instructions at <https://www.kimi.com/code/docs/en/kimi-code-cli/guides/getting-started.html>.

2. Test authentication with a small read-only prompt. If authentication fails, run `kimi login` on the VM, relay the device-code URL immediately, and leave the login process running until the user authorizes it. Never copy local OAuth credential files or `.env` files to the VM.

3. Treat the remote workspace as authoritative after handoff. Do not overwrite it with a fresh local copy while a goal is active or when it may contain remote edits. If the user asks to transfer newer local changes, compare the named files first and copy only the intended paths.

## Author every unattended task as a goal

For every substantive unattended task, invoke the built-in `write-goal` skill before starting remote work. Follow its authoring and approval workflow.

The approved objective must specify:

- The concrete end state.
- Observable completion evidence, such as test commands, exit codes, generated artifacts, or searches.
- Files and actions in scope, plus relevant boundaries.
- The iteration loop for checks that fail.
- A condition that blocks work and requires a report instead of forced success.

Show the full objective to the user and obtain approval before starting it. Do not add a turn, token, or time budget unless the user chooses one. Do not substitute an ordinary prompt for goal mode to save setup effort.

Do not treat the first assistant response, a plan, or a single completed turn as completion. Continue until the approved evidence passes or the objective's blocked condition is reached, then verify the evidence yourself.

## Interactive durable session

Attach to the durable terminal:

```bash
railway ca ssh tranquil-optimism --session console-auto-sm0
```

Alternatively, use the raw SSH connection:

```bash
ssh -o SetEnv=RAILWAY_DURABLE_SESSION_NAME=console-auto-sm0 \
  agent:3c78da58-6670-4ad0-9d24-f0af9e053b1e:304ca66c-bd90-4e87-9d5a-7eebc1d84afe@ssh.railway.com
```

At the remote shell:

```bash
cd /app/q-agent-2
/root/.kimi-code/bin/kimi --auto
```

Start the approved objective inside Kimi:

```text
/goal <full-approved-objective>
```

Closing the local terminal disconnects the client while the durable terminal and Kimi process remain on the awake VM. Reattach with the same durable-session command. Do not start another Kimi process against the active session.

## Detached noninteractive goal

When an interactive terminal is unavailable, Kimi print mode accepts goal creation and automatically permits regular tool calls:

```bash
cd /app/q-agent-2
/root/.kimi-code/bin/kimi -p "/goal <full-approved-objective>"
```

For an unattended detached run, start that command on the VM with `nohup`, redirect stdin from `/dev/null`, redirect stdout and stderr to a uniquely named `/tmp/kimi-goal-*.log`, and record the PID in a matching `/tmp/kimi-goal-*.pid` file. Then disconnect the SSH client. Preserve the objective as one shell argument and do not reuse another run's log or PID files.

Inspect the final log for the completion summary and `session_id`. The session is persisted under `/root/.kimi-code/sessions/`. Resume a stopped process from `/app/q-agent-2` with:

```bash
/root/.kimi-code/bin/kimi --session <session-id> --auto
```

Use `/goal resume` in the interactive session when the saved goal is paused or blocked and the user has resolved its blocker. Only one process may write a session at a time.

## Offline and lifecycle rules

Railway terminal sessions survive client disconnects while the VM is awake. The VM normally sleeps after five idle minutes; sleeping stops processes but retains files and saved Kimi sessions. Railway documents that an arbitrary detached command does not itself prevent idle sleep.

- Do not keep polling over SSH during an offline test or run; an attached SSH client prevents idle sleep and invalidates the test.
- For long-running work, verify that the remote process and its completion evidence advance after more than five minutes with no client attached.
- If the VM sleeps during active work, reconnect, inspect the last evidence, and report the interruption. Ask the user before adding a keep-awake service or changing lifecycle behavior.
- Never manually sleep or delete the VM while a goal is active. Deletion removes the VM and its disk and requires explicit user confirmation.
- After completion, automatic idle sleep is acceptable. Reconnect later and verify that project files and the Kimi session remain available.

## Completion report

Report the remote goal outcome, evidence checked, changed paths, and any blocker. Include the reconnect command and Kimi session ID when relevant. Clearly distinguish a running goal, a blocked goal, a VM that slept mid-run, and a completed goal.
