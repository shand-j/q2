#!/usr/bin/env node
/**
 * Test fixture that pretends to be the Kimi CLI for `kimi -p ... --output-format stream-json`.
 * It emits a session.resume_hint and a configurable final assistant message based on the prompt.
 */

const args = process.argv.slice(2);
let sessionId = `session_${process.env.Q2_ROLE ?? "role"}_${Date.now()}`;
let prompt = "";

for (let i = 0; i < args.length; i++) {
  if (args[i] === "-S" || args[i] === "--session") {
    sessionId = args[i + 1];
    i++;
  } else if (args[i] === "-p" || args[i] === "--prompt") {
    prompt = args[i + 1] ?? "";
    i++;
  }
}

const lines = [];
lines.push(
  JSON.stringify({
    role: "assistant",
    content: `mock response for: ${prompt}`,
  }),
);

if (prompt.includes("quota")) {
  lines.push(
    JSON.stringify({
      role: "meta",
      type: "quota.pause",
      content: "Quota exhausted. Pause and schedule reset-aware recovery.",
    }),
  );
} else if (prompt.includes("complete")) {
  lines.push(
    JSON.stringify({
      role: "assistant",
      content: "Goal is done. [GOAL_COMPLETED]",
    }),
  );
}

lines.push(
  JSON.stringify({
    role: "meta",
    type: "session.resume_hint",
    session_id: sessionId,
    command: `kimi -S ${sessionId} -p ...`,
    content: `To resume this session: kimi -S ${sessionId} -p ...`,
  }),
);

for (const line of lines) {
  console.log(line);
}
process.exit(0);
