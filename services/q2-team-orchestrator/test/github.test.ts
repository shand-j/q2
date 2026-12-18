import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { createGitHubTokenClient } from "../src/github.js";

async function generateKeyPair(): Promise<{ privateKey: string; publicKey: string }> {
  return new Promise((resolve, reject) => {
    crypto.generateKeyPair(
      "rsa",
      { modulusLength: 2048, publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } },
      (err, publicKey, privateKey) => {
        if (err) reject(err);
        else resolve({ privateKey, publicKey });
      },
    );
  });
}

describe("github token client", () => {
  let server: http.Server;
  let baseUrl: string;
  let privateKey: string;
  let capturedToken: string | null = null;

  before(async () => {
    const keys = await generateKeyPair();
    privateKey = keys.privateKey;

    server = http.createServer((req, res) => {
      const auth = req.headers["authorization"] as string | undefined;
      if (!auth?.startsWith("Bearer ")) {
        res.writeHead(401);
        res.end();
        return;
      }
      const appJwt = auth.slice(7);
      try {
        jwt.verify(appJwt, keys.publicKey, { algorithms: ["RS256"] });
      } catch {
        res.writeHead(403);
        res.end();
        return;
      }
      capturedToken = "ghs_installation_token_123";
      res.writeHead(201, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ token: capturedToken }));
    });

    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address();
        const port = typeof addr === "object" && addr !== null ? addr.port : 0;
        baseUrl = `http://127.0.0.1:${port}`;
        resolve();
      });
    });
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("mints an installation token with a valid JWT", async () => {
    const originalFetch = globalThis.fetch;
    // @ts-expect-error override fetch for the test
    globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString().replace("https://api.github.com", baseUrl);
      return originalFetch(url, init);
    };

    try {
      const client = createGitHubTokenClient({
        appId: "123",
        installationId: "456",
        privateKey,
      });
      const token = await client.mintInstallationToken("shand-j/q2");
      assert.equal(token, "ghs_installation_token_123");
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
