import type {
  AuthorizationDecision,
  AuthorizationPolicy,
  AuthorizationRequest,
} from "./types.js";

/**
 * A small, framework-independent authorization engine.
 *
 * Security properties:
 * - deny when no policy is registered;
 * - deny when a policy throws;
 * - one policy per action to avoid ambiguous policy composition.
 */
export class PolicyEngine {
  private readonly policies = new Map<
    string,
    AuthorizationPolicy<unknown>
  >();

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

    if (!policy) {
      return { allowed: false, reason: "NO_POLICY" };
    }

    try {
      const allowed = await policy.authorize(
        request as AuthorizationRequest<unknown>,
      );

      return allowed
        ? { allowed: true, reason: "POLICY_ALLOWED" }
        : { allowed: false, reason: "POLICY_DENIED" };
    } catch {
      // Do not expose internal policy errors to the tool caller.
      return { allowed: false, reason: "POLICY_ERROR" };
    }
  }

  hasPolicy(action: string): boolean {
    return this.policies.has(action);
  }
}

export function createPolicyEngine(): PolicyEngine {
  return new PolicyEngine();
}
