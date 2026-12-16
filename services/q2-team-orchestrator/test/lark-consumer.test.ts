import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { createLarkConsumer, type LarkMessageEvent } from "../src/lark-consumer.js";

async function createMockLarkCli(tmpDir: string): Promise<string> {
  const script = path.join(tmpDir, "lark-cli");
  const body = `#!/usr/bin/env node
console.error("lark consumer ready");
const events = [
  { type: "im.message.receive_v1", message_id: "om_1", chat_id: "oc_1", chat_type: "p2p", sender_id: "ou_user", sender_type: "user", content: "hello" },
  { type: "im.message.receive_v1", message_id: "om_2", chat_id: "oc_2", chat_type: "group", sender_id: "ou_user", sender_type: "user", content: "hello group" },
];
for (const event of events) {
  console.log(JSON.stringify(event));
}
setTimeout(() => process.exit(0), 10);
`;
  await writeFile(script, body, { mode: 0o755 });
  return script;
}

describe("lark consumer", () => {
  it("detects the ready marker and forwards im.message.receive_v1 events", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-lark-"));
    const bin = await createMockLarkCli(tmpDir);
    const events: LarkMessageEvent[] = [];
    let ready = false;
    let error: string | null = null;

    const consumer = createLarkConsumer({
      larkBin: bin,
      appId: "cli_test",
      appSecret: "secret",
      callbacks: {
        onReady: () => {
          ready = true;
        },
        onEvent: (event) => {
          events.push(event);
        },
        onError: (msg) => {
          error = msg;
        },
      },
    });

    await new Promise<void>((resolve) => {
      consumer.child.once("exit", () => resolve());
    });

    assert.equal(error, null);
    assert.equal(ready, true);
    assert.equal(events.length, 2);
    assert.equal(events[0]!.message_id, "om_1");
  });

  it("reports an error when the consumer exits before ready", async () => {
    let error: string | null = null;

    const consumer = createLarkConsumer({
      larkBin: process.execPath,
      appId: "cli_test",
      appSecret: "secret",
      callbacks: {
        onReady: () => {},
        onEvent: () => {},
        onError: (msg) => {
          error = msg;
        },
      },
    });

    await new Promise<void>((resolve) => {
      consumer.child.once("exit", () => resolve());
    });

    assert.notEqual(error, null);
    assert.ok(error!.includes("exited before ready marker"));
  });
});
