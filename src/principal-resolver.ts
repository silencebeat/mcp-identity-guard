import type { Principal } from "./types.js";

/**
 * Resolves a principal from a context created by trusted server-side code.
 *
 * The context must not be built from AI-controlled MCP tool arguments.
 * Authentication and token verification remain the host application's job.
 */
export type PrincipalResolver<TContext> = (
  context: TContext,
) => Principal | null | Promise<Principal | null>;

export type PrincipalResolution =
  | { readonly resolved: true; readonly principal: Principal }
  | {
      readonly resolved: false;
      readonly reason: "IDENTITY_NOT_FOUND" | "IDENTITY_RESOLUTION_ERROR";
    };

/**
 * Executes a trusted principal resolver and fails closed.
 *
 * Resolver exceptions are converted into a stable result so internal
 * authentication details are not exposed to the tool caller.
 */
export async function resolveTrustedPrincipal<TContext>(
  resolver: PrincipalResolver<TContext>,
  context: TContext,
): Promise<PrincipalResolution> {
  try {
    const principal = await resolver(context);

    if (!principal) {
      return { resolved: false, reason: "IDENTITY_NOT_FOUND" };
    }

    return { resolved: true, principal };
  } catch {
    return { resolved: false, reason: "IDENTITY_RESOLUTION_ERROR" };
  }
}
