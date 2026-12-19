import { createHash, timingSafeEqual } from "node:crypto";

export function constantTimeTokenEquals(actual: string, expected: string): boolean {
  const actualDigest = createHash("sha256").update(actual, "utf8").digest();
  const expectedDigest = createHash("sha256").update(expected, "utf8").digest();
  return timingSafeEqual(actualDigest, expectedDigest);
}

export function verifyBearerAuthorization(
  authorizationHeader: string | string[] | undefined,
  expectedToken: string,
): boolean {
  if (typeof authorizationHeader !== "string") {
    return false;
  }
  const match = /^Bearer ([^\s]+)$/.exec(authorizationHeader);
  if (!match || !match[1]) {
    return false;
  }
  return constantTimeTokenEquals(match[1], expectedToken);
}
