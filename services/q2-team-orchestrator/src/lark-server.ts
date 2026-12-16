/**
 * Private Lark event webhook server.
 *
 * Listens on a configurable port (default 8081) for Lark platform callbacks,
 * verifies signatures, and dispatches events to the orchestrator. This server
 * is separate from the health server so webhook failures cannot affect the
 * health probe.
 */

import http from "node:http";
import type { LarkConfig } from "./lark.js";
import { LarkEventHandler } from "./lark.js";

export interface LarkServerOptions {
  port: number;
  host?: string;
  cfg: LarkConfig;
}

export function createLarkServer(opts: LarkServerOptions): http.Server {
  const handler = new LarkEventHandler(opts.cfg);
  return http.createServer(async (req, res) => {
    if (req.method !== "POST" || req.url !== "/lark/events") {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "not found" }));
      return;
    }

    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    const body = Buffer.concat(chunks).toString("utf8");

    const headers: Record<string, string | undefined> = {
      "x-lark-request-timestamp": req.headers["x-lark-request-timestamp"] as string | undefined,
      "x-lark-request-nonce": req.headers["x-lark-request-nonce"] as string | undefined,
      "x-lark-signature": req.headers["x-lark-signature"] as string | undefined,
    };

    const result = handler.handle(body, headers);
    res.writeHead(result.status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(result.body));
  });
}
