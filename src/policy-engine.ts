import type {
  AuthorizationAuditHook,
  AuthorizationDecision,
  AuthorizationPolicy,
  AuthorizationRequest,
} from "./types.js";
import { createAuthorizationAuditEvent } from "./audit.js";

/**
 * A small, framework-independent authorization engine.
 *
 * Security properties:
 * - deny when no policy is registered;
 * - deny when a policy throws;
 * - one policy per action to avoid ambiguous policy composition;
 * - emit a data-minimized audit event for every authorization decision.
 */
export class PolicyEngine {
  private readonly policies = new Map<
    string,
    AuthorizationPolicy<unknown>
  >();

  constructor(
    private readonly auditHook?: AuthorizationAuditHook,
  ) {}

  register<TResource>(policy: AuthorizationPolicy<TResource>): void {
    if (!policy.action.trim()) {
      throw new Error("Policy action must not be empty");
    }

    if (this.policies.has(policy.action)) {
      throw new Error(`A policy is already registered for "${policy.action}"`);
    }

    this.policies.set(
      policy.action,
      policy as AuthorizationPolicy<unknown>,
    );
  }

  async authorize<TResource>(
    request: AuthorizationRequest<TResource>,
  ): Promise<AuthorizationDecision> {
    const policy = this.policies.get(request.action);
    let decision: AuthorizationDecision;

    if (!policy) {
      decision = { allowed: false, reason: "NO_POLICY" };
    } else {
      try {
        const allowed = await policy.authorize(
          request as AuthorizationRequest<unknown>,
        );

        decision = allowed
          ? { allowed: true, reason: "POLICY_ALLOWED" }
          : { allowed: false, reason: "POLICY_DENIED" };
      } catch {
        // Do not expose internal policy errors to the tool caller.
        decision = { allowed: false, reason: "POLICY_ERROR" };
      }
    }

    await this.emitAuditEvent(request, decision);
    return decision;
  }

  hasPolicy(action: string): boolean {
    return this.policies.has(action);
  }

  private async emitAuditEvent<TResource>(
    request: AuthorizationRequest<TResource>,
    decision: AuthorizationDecision,
  ): Promise<void> {
    if (!this.auditHook) return;

    const event = createAuthorizationAuditEvent(
      request.principal,
      request.action,
      decision,
    );

    try {
      await this.auditHook(event);
    } catch {
      // Audit hook failures must not expose internals or alter authorization.
      // Applications requiring guaranteed audit delivery should use a durable sink.
    }
  }
}

export function createPolicyEngine(
  options: { readonly auditHook?: AuthorizationAuditHook } = {},
): PolicyEngine {
  return new PolicyEngine(options.auditHook);
}
