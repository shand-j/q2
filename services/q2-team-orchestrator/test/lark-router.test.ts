import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  createLarkRouter,
  type RoleTarget,
  CTO_USER_ID,
  Q2_DELIVERY_CHAT_ID,
  Q2_DEV_UPDATES_CHAT_ID,
} from "../src/lark-router.js";
import type { LarkMessageEvent } from "../src/lark-consumer.js";

function makeEvent(overrides: Partial<LarkMessageEvent>): LarkMessageEvent {
  return {
    type: "im.message.receive_v1",
    event_id: "ev_test",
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
  it("routes CTO p2p messages to technical-lead", () => {
    const routes: Array<{ event: LarkMessageEvent; target: RoleTarget }> = [];
    const router = createLarkRouter({
      allowedSenderIds: new Set([CTO_USER_ID]),
      callbacks: {
        onRoute: (event, target) => routes.push({ event, target }),
        onIgnored: () => assert.fail("should not ignore CTO"),
      },
    });

    router.handle(
      makeEvent({
        sender_id: CTO_USER_ID,
        chat_id: "oc_cto_dm",
        chat_type: "p2p",
      }),
    );

    assert.equal(routes.length, 1);
    assert.equal(routes[0]!.target, "technical-lead");
  });

  it("routes Q2 Delivery group by prefix (TDM:/DM:/BOTH:)", () => {
    const routes: Array<{ event: LarkMessageEvent; target: RoleTarget }> = [];
    const router = createLarkRouter({
      allowedChatIds: new Set([Q2_DELIVERY_CHAT_ID]),
      callbacks: {
        onRoute: (event, target) => routes.push({ event, target }),
        onIgnored: () => assert.fail("should not ignore allowed group"),
      },
    });

    router.handle(
      makeEvent({
        chat_id: Q2_DELIVERY_CHAT_ID,
        chat_type: "group",
        content: "TDM: plan the sprint",
      }),
    );
    router.handle(
      makeEvent({
        chat_id: Q2_DELIVERY_CHAT_ID,
        chat_type: "group",
        content: "DM: publish the report",
      }),
    );
    router.handle(
      makeEvent({
        chat_id: Q2_DELIVERY_CHAT_ID,
        chat_type: "group",
        content: "BOTH: sync now",
      }),
    );
    router.handle(
      makeEvent({
        chat_id: Q2_DELIVERY_CHAT_ID,
        chat_type: "group",
        content: "default lead message",
      }),
    );

    assert.deepEqual(
      routes.map((r) => r.target),
      ["technical-lead", "delivery-manager", "technical-lead", "delivery-manager", "technical-lead"],
    );
  });

  it("routes Q2 Dev Updates group to delivery-manager", () => {
    const routes: Array<{ event: LarkMessageEvent; target: RoleTarget }> = [];
    const router = createLarkRouter({
      allowedChatIds: new Set([Q2_DEV_UPDATES_CHAT_ID]),
      callbacks: {
        onRoute: (event, target) => routes.push({ event, target }),
        onIgnored: () => assert.fail("should not ignore allowed group"),
      },
    });

    router.handle(
      makeEvent({
        chat_id: Q2_DEV_UPDATES_CHAT_ID,
        chat_type: "group",
        content: "qa status update",
      }),
    );

    assert.equal(routes.length, 1);
    assert.equal(routes[0]!.target, "delivery-manager");
  });

  it("ignores bot self-messages", () => {
    const ignored: Array<{ event: LarkMessageEvent; reason: string }> = [];
    const router = createLarkRouter({
      allowedChatIds: new Set([Q2_DELIVERY_CHAT_ID]),
      callbacks: {
        onRoute: () => assert.fail("should not route bot message"),
        onIgnored: (event, reason) => ignored.push({ event, reason }),
      },
    });

    router.handle(
      makeEvent({
        chat_id: Q2_DELIVERY_CHAT_ID,
        chat_type: "group",
        sender_type: "bot",
      }),
    );
    assert.equal(ignored.length, 1);
    assert.ok(ignored[0]!.reason.includes("self"));
  });

  it("ignores unauthorized sender/chat", () => {
    const ignored: Array<{ event: LarkMessageEvent; reason: string }> = [];
    const router = createLarkRouter({
      allowedChatIds: new Set([Q2_DELIVERY_CHAT_ID]),
      allowedSenderIds: new Set([CTO_USER_ID]),
      callbacks: {
        onRoute: () => assert.fail("should not route unauthorized"),
        onIgnored: (event, reason) => ignored.push({ event, reason }),
      },
    });

    router.handle(
      makeEvent({
        chat_id: "oc_unknown",
        chat_type: "group",
        sender_id: "ou_unknown",
      }),
    );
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
    router.handle(makeEvent({ chat_id: Q2_DELIVERY_CHAT_ID, chat_type: "group" }));
    assert.equal(ignored.length, 1);
    assert.ok(ignored[0]!.reason.includes("no Lark allowlist"));
  });
});
