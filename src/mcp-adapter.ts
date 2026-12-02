import { resolveTrustedPrincipal } from "./principal-resolver.js";
import type { PrincipalResolver } from "./principal-resolver.js";
import type { PolicyEngine } from "./policy-engine.js";
import type { AuthorizationDecision, Principal } from "./types.js";

/**
 * Minimal MCP-compatible tool error result.
 * This shape is accepted by MCP SDK tool handlers.
 */
export interface McpToolAuthorizationError {
  readonly isError: true;
  readonly content: [
    { readonly type: "text"; readonly text: string },
  ];
}

export interface McpToolGuardOptions<
  TArgs,
  TContext,
  TResource,
  TResult,
> {
  readonly engine: PolicyEngine;
  readonly action: string;
  /**
   * Resolve a principal only from trusted server-side context.
   * For MCP SDK v2 HTTP, this may inspect context.http?.authInfo and
   * resolve the application user/tenant from your own identity store.
   */
  readonly resolvePrincipal: PrincipalResolver<TContext>;
  /**
   * Load the actual resource using trusted application data access.
   * Use the principal to scope database queries by tenant where possible.
   */
  readonly loadResource: (
    args: TArgs,
    context: TContext,
    principal: Principal,
  ) => TResource | Promise<TResource>;
  /**
   * The protected tool implementation. It receives the exact resource
   * instance that was loaded and authorized.
   */
  readonly handler: (
    args: TArgs,
    context: TContext,
    resource: TResource,
    principal: Principal,
  ) => TResult | Promise<TResult>;
  readonly unauthorizedMessage?: string;
  readonly forbiddenMessage?: string;
  readonly resourceErrorMessage?: string;
  /** Optional observer invoked after authorization; failures are isolated. */
  readonly onAuthorizationDecision?: (event: {
    readonly principal: Principal;
    readonly action: string;
    readonly resource: TResource;
    readonly decision: AuthorizationDecision;
  }) => void | Promise<void>;
}

function toolError(message: string): McpToolAuthorizationError {
  return {
    isError: true,
    content: [{ type: "text", text: message }],
  };
}

/**
 * Wrap an MCP SDK tool handler with trusted identity and resource authorization.
 *
 * Compatible with the callback shape used by MCP TypeScript SDK v2:
 * server.registerTool(name, config, withMcpAuthorization({...}))
 *
 * This adapter does not authenticate tokens. The supplied resolver must map
 * trusted server context to an application Principal.
 */
export function withMcpAuthorization<
  TArgs,
  TContext,
  TResource,
  TResult,
>(
  options: McpToolGuardOptions<TArgs, TContext, TResource, TResult>,
): (
  args: TArgs,
  context: TContext,
) => Promise<TResult | McpToolAuthorizationError> {
  if (
    typeof options.action !== "string" ||
    options.action.trim().length === 0 ||
    options.action.trim() !== options.action
  ) {
    throw new Error("MCP tool authorization action must be a non-empty, trimmed string");
  }

  return async (args, context) => {
    const identity = await resolveTrustedPrincipal(
      options.resolvePrincipal,
      context,
    );

    if (!identity.resolved) {
      return toolError(
        options.unauthorizedMessage ?? "Unauthorized",
      );
    }

    let resource: TResource;

    try {
      resource = await options.loadResource(
        args,
        context,
        identity.principal,
      );
    } catch {
      return toolError(
        options.resourceErrorMessage ?? "Unable to load the requested resource",
      );
    }

    const decision = await options.engine.authorize({
      principal: identity.principal,
      action: options.action,
      resource,
    });

    if (options.onAuthorizationDecision) {
      try {
        await options.onAuthorizationDecision({
          principal: identity.principal,
          action: options.action,
          resource,
          decision,
        });
      } catch {
        // Security observers must not change authorization outcomes.
      }
    }

    if (!decision.allowed) {
      return toolError(
        options.forbiddenMessage ?? "Forbidden",
      );
    }

    return options.handler(
      args,
      context,
      resource,
      identity.principal,
    );
  };
}
