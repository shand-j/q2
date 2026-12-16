export type ErrorClassification =
  | "provider_throttle"
  | "malformed_response"
  | "infrastructure_failure"
  | "product_failure"
  | "test_failure"
  | "missing_context"
  | "security_signal"
  | "unknown";

export type BrokerErrorCode =
  | "UNAUTHENTICATED"
  | "VALIDATION_FAILED"
  | "POLICY_REJECTED"
  | "CROSS_ENGAGEMENT"
  | "PROFILE_NOT_FOUND"
  | "PROFILE_SIGNATURE_INVALID"
  | "MUTABLE_IMAGE"
  | "ARBITRARY_COMMAND"
  | "HOST_MOUNT_FORBIDDEN"
  | "PRIVILEGED_FORBIDDEN"
  | "PUBLIC_DOMAIN_FORBIDDEN"
  | "UNAPPROVED_TARGET"
  | "PRIVATE_NETWORK_UNAPPROVED"
  | "PLAINTEXT_CREDENTIAL"
  | "WORKLOAD_CEILING_EXCEEDED"
  | "EXECUTION_NOT_FOUND"
  | "IDEMPOTENCY_CONFLICT"
  | "RETRY_NOT_PERMITTED"
  | "PROVIDER_THROTTLE"
  | "INFRASTRUCTURE_FAILURE"
  | "MALFORMED_RESPONSE"
  | "UNKNOWN_OUTCOME"
  | "STATE_UNAVAILABLE"
  | "STATE_LOCK_HELD";

const STATUS_BY_CODE: Record<BrokerErrorCode, number> = {
  UNAUTHENTICATED: 401,
  VALIDATION_FAILED: 422,
  POLICY_REJECTED: 403,
  CROSS_ENGAGEMENT: 403,
  PROFILE_NOT_FOUND: 404,
  PROFILE_SIGNATURE_INVALID: 403,
  MUTABLE_IMAGE: 403,
  ARBITRARY_COMMAND: 403,
  HOST_MOUNT_FORBIDDEN: 403,
  PRIVILEGED_FORBIDDEN: 403,
  PUBLIC_DOMAIN_FORBIDDEN: 403,
  UNAPPROVED_TARGET: 403,
  PRIVATE_NETWORK_UNAPPROVED: 403,
  PLAINTEXT_CREDENTIAL: 403,
  WORKLOAD_CEILING_EXCEEDED: 429,
  EXECUTION_NOT_FOUND: 404,
  IDEMPOTENCY_CONFLICT: 409,
  RETRY_NOT_PERMITTED: 409,
  PROVIDER_THROTTLE: 429,
  INFRASTRUCTURE_FAILURE: 502,
  MALFORMED_RESPONSE: 502,
  UNKNOWN_OUTCOME: 202,
  STATE_UNAVAILABLE: 503,
  STATE_LOCK_HELD: 503,
};

const CLASSIFICATION_BY_CODE: Record<BrokerErrorCode, ErrorClassification> = {
  UNAUTHENTICATED: "security_signal",
  VALIDATION_FAILED: "product_failure",
  POLICY_REJECTED: "security_signal",
  CROSS_ENGAGEMENT: "security_signal",
  PROFILE_NOT_FOUND: "missing_context",
  PROFILE_SIGNATURE_INVALID: "security_signal",
  MUTABLE_IMAGE: "security_signal",
  ARBITRARY_COMMAND: "security_signal",
  HOST_MOUNT_FORBIDDEN: "security_signal",
  PRIVILEGED_FORBIDDEN: "security_signal",
  PUBLIC_DOMAIN_FORBIDDEN: "security_signal",
  UNAPPROVED_TARGET: "security_signal",
  PRIVATE_NETWORK_UNAPPROVED: "security_signal",
  PLAINTEXT_CREDENTIAL: "security_signal",
  WORKLOAD_CEILING_EXCEEDED: "provider_throttle",
  EXECUTION_NOT_FOUND: "missing_context",
  IDEMPOTENCY_CONFLICT: "product_failure",
  RETRY_NOT_PERMITTED: "product_failure",
  PROVIDER_THROTTLE: "provider_throttle",
  INFRASTRUCTURE_FAILURE: "infrastructure_failure",
  MALFORMED_RESPONSE: "malformed_response",
  UNKNOWN_OUTCOME: "unknown",
  STATE_UNAVAILABLE: "infrastructure_failure",
  STATE_LOCK_HELD: "infrastructure_failure",
};

const SENSITIVE_VALUE_PATTERN =
  /(-----BEGIN [A-Z ]*PRIVATE KEY-----|\bghp_[A-Za-z0-9]{16,}\b|\bsk-[A-Za-z0-9_-]{16,}\b|\bAKIA[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\brailway_[A-Za-z0-9]{16,}\b|\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b|\b[0-9a-f]{64}\b)/gi;

export function redactSensitive(text: string): string {
  return text.replace(SENSITIVE_VALUE_PATTERN, "[REDACTED]");
}

export function safeErrorMessage(error: unknown, maxLength = 500): string {
  const raw = error instanceof Error ? error.message : String(error);
  return redactSensitive(raw).slice(0, maxLength);
}

export class BrokerError extends Error {
  readonly code: BrokerErrorCode;
  readonly status: number;
  readonly retryable: boolean;
  readonly classification: ErrorClassification;
  readonly outcomeUnknown: boolean;

  constructor(
    code: BrokerErrorCode,
    message: string,
    options?: { retryable?: boolean; outcomeUnknown?: boolean; cause?: unknown },
  ) {
    super(redactSensitive(message), options?.cause === undefined ? undefined : { cause: options.cause });
    this.name = "BrokerError";
    this.code = code;
    this.status = STATUS_BY_CODE[code];
    this.retryable = options?.retryable ?? defaultRetryable(code);
    this.classification = CLASSIFICATION_BY_CODE[code];
    this.outcomeUnknown = options?.outcomeUnknown ?? code === "UNKNOWN_OUTCOME";
  }

  toJSON(): {
    error: {
      code: BrokerErrorCode;
      message: string;
      retryable: boolean;
      classification: ErrorClassification;
      error_class: ErrorClassification;
      outcome_unknown: boolean;
    };
  } {
    return {
      error: {
        code: this.code,
        message: this.message,
        retryable: this.retryable,
        classification: this.classification,
        error_class: this.classification,
        outcome_unknown: this.outcomeUnknown,
      },
    };
  }
}

function defaultRetryable(code: BrokerErrorCode): boolean {
  switch (code) {
    case "WORKLOAD_CEILING_EXCEEDED":
    case "PROVIDER_THROTTLE":
    case "INFRASTRUCTURE_FAILURE":
    case "STATE_UNAVAILABLE":
    case "STATE_LOCK_HELD":
      return true;
    default:
      return false;
  }
}
