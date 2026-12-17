/**
 * Lark message router.
 *
 * Routes allowed im.message.receive_v1 events to the appropriate primary role
 * using chat/sender allowlists and content prefixes:
 *
 *   - CTO user (ou_b4e5e30c9ad1131706598c71c1c25013) -> technical-lead
 *   - Q2 Delivery group (oc_ba42c7c2ea968a629ee06fdb19fcf914):
 *       "TDM:" or no recognised prefix -> technical-lead
 *       "DM:"  -> delivery-manager
 *       "BOTH:" -> both primary roles
 *   - Q2 Dev Updates group (oc_7c067783279822b9d00d5b6cc1ba0b81) -> delivery-manager
 *   - Any other allowed p2p chat -> technical-lead
 *   - Any other allowed group chat -> delivery-manager
 *
 * Bot/self messages, unknown senders/chats, and unconfigured routing are
 * ignored. The consumer is expected to have already deduplicated by message_id.
 */

import type { LarkMessageEvent } from "./lark-consumer.js";

export type RoleTarget = "technical-lead" | "delivery-manager";

export type LarkRouteDecision =
  | { action: "route"; targets: RoleTarget[] }
  | { action: "ignore"; reason: string };

export interface LarkRouterCallbacks {
  onRoute(event: LarkMessageEvent, target: RoleTarget): void;
  onIgnored(event: LarkMessageEvent, reason: string): void;
}

export interface LarkRouterOptions {
  allowedChatIds?: Set<string>;
  allowedSenderIds?: Set<string>;
  callbacks: LarkRouterCallbacks;
}

export const CTO_USER_ID = "ou_b4e5e30c9ad1131706598c71c1c25013";
export const Q2_DELIVERY_CHAT_ID = "oc_ba42c7c2ea968a629ee06fdb19fcf914";
export const Q2_DEV_UPDATES_CHAT_ID = "oc_7c067783279822b9d00d5b6cc1ba0b81";

export function createLarkRouter(opts: LarkRouterOptions) {
  const configured =
    (opts.allowedChatIds !== undefined && opts.allowedChatIds.size > 0) ||
    (opts.allowedSenderIds !== undefined && opts.allowedSenderIds.size > 0);

  function isAuthorized(event: LarkMessageEvent): boolean {
    if (opts.allowedChatIds?.has(event.chat_id)) return true;
    if (opts.allowedSenderIds?.has(event.sender_id)) return true;
    return false;
  }

  function decide(event: LarkMessageEvent): LarkRouteDecision {
    if (event.sender_type === "bot") {
      return { action: "ignore", reason: "sender is bot (self)" };
    }
    if (!configured) {
      return { action: "ignore", reason: "no Lark allowlist configured" };
    }
    if (!isAuthorized(event)) {
      return { action: "ignore", reason: "sender/chat not in allowlist" };
    }

    if (event.sender_id === CTO_USER_ID) {
      return { action: "route", targets: ["technical-lead"] };
    }

    if (event.chat_id === Q2_DELIVERY_CHAT_ID) {
      const content = event.content.trim();
      if (content.startsWith("DM:")) {
        return { action: "route", targets: ["delivery-manager"] };
      }
      if (content.startsWith("BOTH:")) {
        return { action: "route", targets: ["technical-lead", "delivery-manager"] };
      }
      // TDM: prefix or no recognised prefix defaults to Lead.
      return { action: "route", targets: ["technical-lead"] };
    }

    if (event.chat_id === Q2_DEV_UPDATES_CHAT_ID) {
      return { action: "route", targets: ["delivery-manager"] };
    }

    if (event.chat_type === "p2p") {
      return { action: "route", targets: ["technical-lead"] };
    }

    return { action: "route", targets: ["delivery-manager"] };
  }

  function handle(event: LarkMessageEvent): void {
    const decision = decide(event);
    if (decision.action === "ignore") {
      opts.callbacks.onIgnored(event, decision.reason);
      return;
    }
    for (const target of decision.targets) {
      opts.callbacks.onRoute(event, target);
    }
  }

  return {
    decide,
    handle,
    get isConfigured() {
      return configured;
    },
  };
}
