/**
 * A verified identity established by trusted server-side authentication.
 *
 * Never construct this object from MCP tool arguments or other AI-controlled input.
 */
export interface Principal {
  readonly id: string;
  readonly tenantId: string;
  readonly roles: readonly string[];
  readonly permissions: readonly string[];
}

export interface AuthorizationRequest<TResource = unknown> {
  /** The verified identity making the request. */
  readonly principal: Principal;
  /** An application-defined action, e.g. "invoice:read". */
  readonly action: string;
  /** A resource loaded by trusted application code. */
  readonly resource: TResource;
}

export type AuthorizationDecision =
  | { readonly allowed: true; readonly reason: "POLICY_ALLOWED" }
  | {
      readonly allowed: false;
      readonly reason: "NO_POLICY" | "POLICY_DENIED" | "POLICY_ERROR";
    };

export interface AuthorizationPolicy<TResource = unknown> {
  readonly action: string;
  readonly authorize: (
    request: AuthorizationRequest<TResource>,
  ) => boolean | Promise<boolean>;
}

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

/** Receives authorization decisions for logging or forwarding to an audit sink. */
export type AuthorizationAuditHook = (
  event: AuthorizationAuditEvent,
) => void | Promise<void>;
