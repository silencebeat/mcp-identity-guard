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

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isStringClaims(value: unknown): value is string[] {
  return (
    Array.isArray(value) &&
    Array.from(value).every(isNonEmptyString)
  );
}

/**
 * Validate and snapshot a principal at the trust boundary.
 *
 * Copying and freezing the object prevents later mutation of the resolver's
 * original identity object from changing authorization claims mid-request.
 */
function snapshotPrincipal(value: unknown): Principal | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }

  const candidate = value as Record<string, unknown>;

  if (
    !isNonEmptyString(candidate.id) ||
    !isNonEmptyString(candidate.tenantId) ||
    !isStringClaims(candidate.roles) ||
    !isStringClaims(candidate.permissions)
  ) {
    return null;
  }

  return Object.freeze({
    id: candidate.id,
    tenantId: candidate.tenantId,
    roles: Object.freeze([...candidate.roles]),
    permissions: Object.freeze([...candidate.permissions]),
  });
}

/**
 * Executes a trusted principal resolver and fails closed.
 *
 * Resolver exceptions and malformed identity data are converted into a stable
 * result so internal authentication details are not exposed to the tool caller.
 */
export async function resolveTrustedPrincipal<TContext>(
  resolver: PrincipalResolver<TContext>,
  context: TContext,
): Promise<PrincipalResolution> {
  try {
    const resolved = await resolver(context);

    if (!resolved) {
      return { resolved: false, reason: "IDENTITY_NOT_FOUND" };
    }

    const principal = snapshotPrincipal(resolved);

    if (!principal) {
      return { resolved: false, reason: "IDENTITY_RESOLUTION_ERROR" };
    }

    return { resolved: true, principal };
  } catch {
    return { resolved: false, reason: "IDENTITY_RESOLUTION_ERROR" };
  }
}
