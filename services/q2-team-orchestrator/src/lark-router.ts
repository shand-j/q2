/**
 * Lark message router.
 *
 * Routes allowed im.message.receive_v1 events to the appropriate primary role:
 *   - p2p messages -> technical-lead
 *   - group messages -> delivery-manager
 *
 * Ignores bot self-messages, unallowlisted chats, and unknown chat types. The
 * consumer is expected to have already deduplicated by message_id.
 */

import type { LarkMessageEvent } from "./lark-consumer.js";

export type RoleTarget = "technical-lead" | "delivery-manager";

export interface LarkRouterCallbacks {
  onRoute(event: LarkMessageEvent, target: RoleTarget): void;
  onIgnored(event: LarkMessageEvent, reason: string): void;
}

export interface LarkRouterOptions {
  allowedChatIds?: Set<string>;
  callbacks: LarkRouterCallbacks;
}

export function createLarkRouter(opts: LarkRouterOptions) {
  const configured = opts.allowedChatIds !== undefined && opts.allowedChatIds.size > 0;

  function handle(event: LarkMessageEvent): void {
    if (event.sender_type === "bot") {
      opts.callbacks.onIgnored(event, "sender is bot (self)");
      return;
    }
    if (!configured) {
      opts.callbacks.onIgnored(event, "no LARK_ALLOWLIST_CHAT_IDS configured");
      return;
    }
    if (!opts.allowedChatIds!.has(event.chat_id)) {
      opts.callbacks.onIgnored(event, `chat ${event.chat_id} not in allowlist`);
      return;
    }

    const target: RoleTarget = event.chat_type === "group" ? "delivery-manager" : "technical-lead";
    opts.callbacks.onRoute(event, target);
  }

  return {
    handle,
    get isConfigured() {
      return configured;
    },
  };
}
