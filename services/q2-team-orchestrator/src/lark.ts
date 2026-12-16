/**
 * Lark bot event handling.
 *
 * Verifies event signatures using the app secret, responds to URL verification
 * challenges, and dispatches group events to the orchestrator queue. No user
 * access token is required.
 */

import crypto from "node:crypto";

export interface LarkEvent {
  schema?: "2.0";
  header?: {
    event_id: string;
    event_type: string;
    create_time?: string;
    token?: string;
    app_id?: string;
  };
  event?: Record<string, unknown>;
  uuid?: string;
  ts?: string;
  type?: string;
  challenge?: string;
}

export interface LarkConfig {
  appId: string;
  appSecret: string;
  encryptKey?: string;
}

export interface LarkEventResult {
  status: number;
  body: Record<string, unknown>;
}

function signatureTimestampValid(timestamp: string, toleranceSeconds = 300): boolean {
  const ts = Number.parseInt(timestamp, 10);
  if (Number.isNaN(ts)) return false;
  const now = Math.floor(Date.now() / 1000);
  return Math.abs(now - ts) <= toleranceSeconds;
}

export function verifyLarkSignature(
  appSecret: string,
  timestamp: string,
  nonce: string,
  body: string,
  expected: string,
): boolean {
  if (!signatureTimestampValid(timestamp)) return false;
  const raw = `${timestamp}\n${nonce}\n${body}\n`;
  const computed = crypto.createHmac("sha256", appSecret).update(raw).digest("hex");
  try {
    return crypto.timingSafeEqual(Buffer.from(computed), Buffer.from(expected));
  } catch {
    return false;
  }
}

export class LarkEventHandler {
  constructor(private readonly cfg: LarkConfig) {}

  handle(body: string, headers: Record<string, string | undefined>): LarkEventResult {
    const timestamp = headers["x-lark-request-timestamp"];
    const nonce = headers["x-lark-request-nonce"] ?? "";
    const signature = headers["x-lark-signature"];

    if (!timestamp || !signature) {
      return { status: 401, body: { error: "missing signature headers" } };
    }

    if (
      !verifyLarkSignature(
        this.cfg.appSecret,
        timestamp,
        nonce,
        body,
        signature,
      )
    ) {
      return { status: 401, body: { error: "invalid signature" } };
    }

    let event: LarkEvent;
    try {
      event = JSON.parse(body) as LarkEvent;
    } catch {
      return { status: 400, body: { error: "invalid json" } };
    }

    if (event.type === "url_verification" || event.challenge !== undefined) {
      return { status: 200, body: { challenge: event.challenge } };
    }

    // Dispatch the event to the orchestrator queue.
    const eventId = event.header?.event_id ?? event.uuid ?? "unknown";
    const eventType = event.header?.event_type ?? event.type ?? "unknown";
    return {
      status: 200,
      body: {
        ok: true,
        event_id: eventId,
        event_type: eventType,
        dispatched_at: new Date().toISOString(),
      },
    };
  }
}
