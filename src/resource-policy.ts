import type { Principal } from "./types.js";

/**
 * A reusable check over a trusted principal and an application-loaded resource.
 */
export type ResourcePredicate<TResource> = (
  principal: Principal,
  resource: TResource,
) => boolean;

/**
 * Safely evaluates an identifier accessor. Malformed values and accessor
 * failures deny access instead of escaping into application code.
 */
function matchesIdentifier(
  expected: string,
  getActual: () => string,
): boolean {
  try {
    if (typeof expected !== "string" || expected.trim().length === 0) {
      return false;
    }

    const actual = getActual();
    return (
      typeof actual === "string" &&
      actual.trim().length > 0 &&
      expected === actual
    );
  } catch {
    return false;
  }
}

/**
 * Creates a check that the resource belongs to the principal's tenant.
 *
 * The resource must be loaded by trusted application code. Never pass a
 * tenant ID taken directly from MCP tool arguments as the resource tenant.
 * Missing, malformed, or inaccessible identifiers deny access.
 */
export function sameTenant<TResource>(
  getResourceTenantId: (resource: TResource) => string,
): ResourcePredicate<TResource> {
  return (principal, resource) =>
    matchesIdentifier(principal.tenantId, () =>
      getResourceTenantId(resource),
    );
}

/**
 * Creates a check that the principal is the owner of the resource.
 *
 * The owner ID must come from the application-loaded resource, not tool input.
 * Missing, malformed, or inaccessible identifiers deny access.
 */
export function isResourceOwner<TResource>(
  getResourceOwnerId: (resource: TResource) => string,
): ResourcePredicate<TResource> {
  return (principal, resource) =>
    matchesIdentifier(principal.id, () =>
      getResourceOwnerId(resource),
    );
}

/**
 * Combines resource checks with logical AND.
 * An empty list or a check that throws denies by default.
 */
export function allResourceChecks<TResource>(
  ...checks: ResourcePredicate<TResource>[]
): ResourcePredicate<TResource> {
  return (principal, resource) => {
    if (checks.length === 0) return false;

    try {
      return checks.every((check) => check(principal, resource) === true);
    } catch {
      return false;
    }
  };
}
