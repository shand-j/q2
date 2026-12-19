import { createHash, randomBytes } from "node:crypto";

export interface TaskCredentialScope {
  executionId: string;
  shardKey: string;
  attempt: number;
  instanceId: string;
  destinationHost: string;
  purpose: "artifact_store";
}

export interface TaskCredential {
  credential_id: string;
  env_var: "QAAS_ARTIFACT_UPLOAD_TOKEN_REF";
  secret_ref: string;
  destination_host: string;
  purpose: "artifact_store";
  expires_at: string;
  revoked_at: string | null;
}

export interface TaskCredentialBroker {
  mint(scope: TaskCredentialScope, ttlSeconds?: number): Promise<TaskCredential>;
  revoke(credentialId: string): Promise<boolean>;
  revokeForExecution(executionId: string): Promise<number>;
  activeCount(): number;
}

export class InMemoryTaskCredentialBroker implements TaskCredentialBroker {
  readonly #entries = new Map<
    string,
    { scope: TaskCredentialScope; tokenHash: string; expiresAtMs: number; revokedAt: string | null }
  >();

  mint(scope: TaskCredentialScope, ttlSeconds = 900): Promise<TaskCredential> {
    const ttl = Math.min(Math.max(ttlSeconds, 30), 3600);
    const id = `tc_${randomBytes(12).toString("hex")}`;
    const token = `taskcred_${randomBytes(24).toString("hex")}`;
    const expiresAtMs = Date.now() + ttl * 1000;
    this.#entries.set(id, {
      scope: structuredClone(scope),
      tokenHash: createHash("sha256").update(token).digest("hex"),
      expiresAtMs,
      revokedAt: null,
    });
    return Promise.resolve({
      credential_id: id,
      env_var: "QAAS_ARTIFACT_UPLOAD_TOKEN_REF",
      secret_ref: `secret://broker/task-credentials/${id}`,
      destination_host: scope.destinationHost,
      purpose: scope.purpose,
      expires_at: new Date(expiresAtMs).toISOString(),
      revoked_at: null,
    });
  }

  revoke(credentialId: string): Promise<boolean> {
    const entry = this.#entries.get(credentialId);
    if (!entry) return Promise.resolve(false);
    if (!entry.revokedAt) {
      entry.revokedAt = new Date().toISOString();
    }
    return Promise.resolve(true);
  }

  revokeForExecution(executionId: string): Promise<number> {
    let count = 0;
    for (const [id, entry] of this.#entries) {
      if (entry.scope.executionId === executionId && !entry.revokedAt) {
        entry.revokedAt = new Date().toISOString();
        count += 1;
      }
    }
    return Promise.resolve(count);
  }

  activeCount(): number {
    const now = Date.now();
    let count = 0;
    for (const entry of this.#entries.values()) {
      if (!entry.revokedAt && entry.expiresAtMs > now) count += 1;
    }
    return count;
  }
}
