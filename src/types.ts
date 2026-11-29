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
      readonly reason:
        | "NO_POLICY"
        | "POLICY_DENIED"
        | "POLICY_ERROR";
    };

export interface AuthorizationPolicy<TResource = unknown> {
  readonly action: string;
  readonly authorize: (
    request: AuthorizationRequest<TResource>,
  ) => boolean | Promise<boolean>;
}
