import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createLarkRouter, type RoleTarget } from "../src/lark-router.js";
import type { LarkMessageEvent } from "../src/lark-consumer.js";

function makeEvent(overrides: Partial<LarkMessageEvent>): LarkMessageEvent {
  return {
    type: "im.message.receive_v1",
    message_id: "om_test",
    chat_id: "oc_test",
    chat_type: "p2p",
    sender_id: "ou_user",
    sender_type: "user",
    content: "hi",
    ...overrides,
  };
}

describe("lark router", () => {
  it("routes p2p messages to technical-lead and group messages to delivery-manager", () => {
    const routes: Array<{ event: LarkMessageEvent; target: RoleTarget }> = [];
    const ignored: Array<{ event: LarkMessageEvent; reason: string }> = [];
    const router = createLarkRouter({
      allowedChatIds: new Set(["oc_p2p", "oc_group"]),
      callbacks: {
        onRoute: (event, target) => routes.push({ event, target }),
        onIgnored: (event, reason) => ignored.push({ event, reason }),
      },
    });

    router.handle(makeEvent({ chat_id: "oc_p2p", chat_type: "p2p" }));
    router.handle(makeEvent({ chat_id: "oc_group", chat_type: "group" }));

    assert.equal(routes.length, 2);
    assert.equal(routes[0]!.target, "technical-lead");
    assert.equal(routes[1]!.target, "delivery-manager");
    assert.equal(ignored.length, 0);
  });

  it("ignores bot self-messages", () => {
    const ignored: Array<{ event: LarkMessageEvent; reason: string }> = [];
    const router = createLarkRouter({
      allowedChatIds: new Set(["oc_group"]),
      callbacks: {
        onRoute: () => assert.fail("should not route bot message"),
        onIgnored: (event, reason) => ignored.push({ event, reason }),
      },
    });

    router.handle(makeEvent({ chat_id: "oc_group", chat_type: "group", sender_type: "bot" }));
    assert.equal(ignored.length, 1);
    assert.ok(ignored[0]!.reason.includes("self"));
  });

  it("ignores chats outside the allowlist", () => {
    const ignored: Array<{ event: LarkMessageEvent; reason: string }> = [];
    const router = createLarkRouter({
      allowedChatIds: new Set(["oc_allowed"]),
      callbacks: {
        onRoute: () => assert.fail("should not route unallowed chat"),
        onIgnored: (event, reason) => ignored.push({ event, reason }),
      },
    });

    router.handle(makeEvent({ chat_id: "oc_other", chat_type: "p2p" }));
    assert.equal(ignored.length, 1);
    assert.ok(ignored[0]!.reason.includes("not in allowlist"));
  });

  it("ignores all chats when no allowlist is configured", () => {
    const ignored: Array<{ event: LarkMessageEvent; reason: string }> = [];
    const router = createLarkRouter({
      callbacks: {
        onRoute: () => assert.fail("should not route without allowlist"),
        onIgnored: (event, reason) => ignored.push({ event, reason }),
      },
    });

    assert.equal(router.isConfigured, false);
    router.handle(makeEvent({ chat_id: "oc_any", chat_type: "p2p" }));
    assert.equal(ignored.length, 1);
    assert.ok(ignored[0]!.reason.includes("no LARK_ALLOWLIST_CHAT_IDS"));
  });
});
