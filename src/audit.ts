import type { Principal } from "./types.js";

/**
 * A minimal, data-minimized record of an authorization decision.
 * Resource contents and credentials are deliberately excluded.
 */
export interface AuthorizationAuditEvent {
  readonly principalId: string;
  readonly tenantId: string;
  readonly action: string;
  readonly allowed: boolean;
  readonly reason:
    | "POLICY_ALLOWED"
    | "NO_POLICY"
    | "POLICY_DENIED"
    | "POLICY_ERROR";
  readonly timestamp: string;
}

/** Receives decisions for logging or forwarding to an audit sink. */
export type AuthorizationAuditHook = (
  event: AuthorizationAuditEvent,
) => void | Promise<void>;

export function createAuthorizationAuditEvent(
  principal: Principal,
  action: string,
  decision: {
    readonly allowed: boolean;
    readonly reason: AuthorizationAuditEvent["reason"];
  },
  timestamp: Date = new Date(),
): AuthorizationAuditEvent {
  return Object.freeze({
    principalId: principal.id,
    tenantId: principal.tenantId,
    action,
    allowed: decision.allowed,
    reason: decision.reason,
    timestamp: timestamp.toISOString(),
  });
}
