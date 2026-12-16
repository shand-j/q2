import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { LarkEventHandler, verifyLarkSignature } from "../src/lark.js";

function sign(secret: string, timestamp: string, nonce: string, body: string): string {
  const raw = `${timestamp}\n${nonce}\n${body}\n`;
  return crypto.createHmac("sha256", secret).update(raw).digest("hex");
}

describe("lark", () => {
  const secret = "test-secret";
  const handler = new LarkEventHandler({ appId: "app-id", appSecret: secret });

  it("verifies a valid event signature", () => {
    const timestamp = String(Math.floor(Date.now() / 1000));
    const nonce = "nonce-1";
    const body = JSON.stringify({ type: "url_verification", challenge: "ch-1" });
    const signature = sign(secret, timestamp, nonce, body);
    const result = handler.handle(body, {
      "x-lark-request-timestamp": timestamp,
      "x-lark-request-nonce": nonce,
      "x-lark-signature": signature,
    });
    assert.equal(result.status, 200);
    assert.equal((result.body as { challenge: string }).challenge, "ch-1");
  });

  it("rejects an invalid signature", () => {
    const timestamp = String(Math.floor(Date.now() / 1000));
    const body = JSON.stringify({ type: "url_verification" });
    const result = handler.handle(body, {
      "x-lark-request-timestamp": timestamp,
      "x-lark-request-nonce": "n",
      "x-lark-signature": "bad-signature",
    });
    assert.equal(result.status, 401);
  });

  it("rejects stale timestamps", () => {
    const timestamp = String(Math.floor(Date.now() / 1000) - 1000);
    const nonce = "n";
    const body = JSON.stringify({ type: "url_verification" });
    const signature = sign(secret, timestamp, nonce, body);
    const valid = verifyLarkSignature(secret, timestamp, nonce, body, signature);
    assert.equal(valid, false);
  });
});
