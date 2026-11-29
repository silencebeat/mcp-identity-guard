import type {
  AuthorizationAuditEvent,
  Principal,
} from "./types.js";

/** Creates an immutable, data-minimized authorization audit event. */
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
