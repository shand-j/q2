import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { createLarkConsumer, summarizeLarkError, type LarkMessageEvent } from "../src/lark-consumer.js";

async function createMockLarkCli(
  tmpDir: string,
  body: string,
): Promise<string> {
  const script = path.join(tmpDir, "lark-cli");
  await writeFile(script, `#!/usr/bin/env node\n${body}`, { mode: 0o755 });
  return script;
}

describe("lark consumer", () => {
  it("detects the exact ready marker and forwards im.message.receive_v1 events", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-lark-"));
    const bin = await createMockLarkCli(
      tmpDir,
      `
console.error("[event] ready event_key=im.message.receive_v1");
const events = [
  { type: "im.message.receive_v1", message_id: "om_1", chat_id: "oc_1", chat_type: "p2p", sender_id: "ou_user", sender_type: "user", content: "hello" },
  { type: "im.message.receive_v1", message_id: "om_2", chat_id: "oc_2", chat_type: "group", sender_id: "ou_user", sender_type: "user", content: "hello group" },
];
for (const event of events) {
  console.log(JSON.stringify(event));
}
setTimeout(() => process.exit(0), 10);
`,
    );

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

    // The mock exits shortly after the ready marker; the consumer truthfully
    // reports the post-ready exit so the supervisor can restart the stream.
    assert.notEqual(error, null);
    assert.ok(error!.includes("exited after ready marker"));
    assert.equal(ready, true);
    assert.equal(events.length, 2);
    assert.equal(events[0]!.message_id, "om_1");
  });

  it("does not treat generic listening text as ready", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-lark-"));
    const bin = await createMockLarkCli(
      tmpDir,
      `
console.error("listening on im.message.receive_v1");
console.error("subscribed");
setTimeout(() => process.exit(0), 10);
`,
    );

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
        onEvent: () => {},
        onError: (msg) => {
          error = msg;
        },
      },
    });

    await new Promise<void>((resolve) => {
      consumer.child.once("exit", () => resolve());
    });

    assert.equal(ready, false);
    assert.notEqual(error, null);
    assert.ok(error!.includes("exited before ready marker"));
  });

  it("reports an error when stdin is closed (EOF) before ready", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-lark-"));
    const bin = await createMockLarkCli(
      tmpDir,
      `
process.stdin.on("end", () => process.exit(1));
`,
    );

    let error: string | null = null;

    const consumer = createLarkConsumer({
      larkBin: bin,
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

    // Simulate EOF by closing stdin immediately.
    consumer.child.stdin?.end();

    await new Promise<void>((resolve) => {
      consumer.child.once("exit", () => resolve());
    });

    assert.notEqual(error, null);
    assert.ok(error!.includes("exited before ready marker"));
  });

  it("surfaces the actual structured CLI error when exiting before ready", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-lark-"));
    const bin = await createMockLarkCli(
      tmpDir,
      `
console.error(JSON.stringify({ ok: false, error: { type: "config", subtype: "not_configured", hint: "run lark-cli config init --new" } }));
process.exit(1);
`,
    );

    let error: string | null = null;

    const consumer = createLarkConsumer({
      larkBin: bin,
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
    assert.ok(error!.includes("not_configured"), `error must surface the CLI subtype, got: ${error}`);
    assert.ok(error!.includes("config"), "error must surface the CLI error type");
  });

  it("compacts real multi-line pretty-printed lark-cli JSON errors into lark_error", async () => {
    const pretty = JSON.stringify(
      {
        ok: false,
        identity: "bot",
        error: {
          type: "config",
          subtype: "invalid_client",
          message: "app secret larksecretvalue0123456789abcdefgh is invalid",
          hint: "run lark-cli config init --new",
        },
      },
      null,
      2,
    );
    const lines = pretty.split("\n");
    const summary = summarizeLarkError(lines);
    assert.ok(!summary.includes('{ | "ok"'), `must not join raw JSON lines: ${summary}`);
    assert.ok(!summary.includes("\n"), `summary must be single-line: ${summary}`);
    assert.ok(summary.includes("lark-cli error: config/invalid_client"), summary);
    assert.ok(summary.includes("run lark-cli config init --new"), summary);
    assert.ok(!summary.includes("larksecretvalue0123456789abcdefgh"), `secret leaked: ${summary}`);

    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-lark-"));
    const bin = await createMockLarkCli(tmpDir, `console.error(${JSON.stringify(pretty)});\nprocess.exit(3);\n`);
    let error: string | null = null;
    const consumer = createLarkConsumer({
      larkBin: bin,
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
    await new Promise<void>((resolve) => consumer.child.once("exit", () => resolve()));
    const captured = error as string | null;
    assert.ok(captured !== null);
    assert.ok(captured.includes("lark-cli error: config/invalid_client"), captured);
    assert.ok(!captured.includes('{ | "ok"'), captured);
  });

  it("stops gracefully with SIGTERM", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-lark-"));
    const bin = await createMockLarkCli(
      tmpDir,
      `
console.error("[event] ready event_key=im.message.receive_v1");
process.on("SIGTERM", () => process.exit(0));
`,
    );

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
        onEvent: () => {},
        onError: (msg) => {
          error = msg;
        },
      },
    });

    await new Promise<void>((resolve) => {
      consumer.child.once("exit", () => resolve());
      const check = setInterval(() => {
        if (ready) {
          clearInterval(check);
          consumer.stop();
        }
      }, 10);
    });

    assert.equal(ready, true);
    assert.equal(error, null);
  });
});
