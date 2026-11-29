import type { Principal } from "./types.js";

/**
 * A reusable check over a trusted principal and an application-loaded resource.
 */
export type ResourcePredicate<TResource> = (
  principal: Principal,
  resource: TResource,
) => boolean;

/**
 * Creates a check that the resource belongs to the principal's tenant.
 *
 * The resource must be loaded by trusted application code. Never pass a
 * tenant ID taken directly from MCP tool arguments as the resource tenant.
 */
export function sameTenant<TResource>(
  getResourceTenantId: (resource: TResource) => string,
): ResourcePredicate<TResource> {
  return (principal, resource) => {
    const principalTenantId = principal.tenantId;
    const resourceTenantId = getResourceTenantId(resource);

    return (
      principalTenantId.trim().length > 0 &&
      resourceTenantId.trim().length > 0 &&
      principalTenantId === resourceTenantId
    );
  };
}

/**
 * Creates a check that the principal is the owner of the resource.
 *
 * The owner ID must come from the application-loaded resource, not tool input.
 */
export function isResourceOwner<TResource>(
  getResourceOwnerId: (resource: TResource) => string,
): ResourcePredicate<TResource> {
  return (principal, resource) => {
    const ownerId = getResourceOwnerId(resource);

    return (
      principal.id.trim().length > 0 &&
      ownerId.trim().length > 0 &&
      principal.id === ownerId
    );
  };
}

/**
 * Combines resource checks with logical AND.
 * Every supplied check must pass; an empty list denies by default.
 */
export function allResourceChecks<TResource>(
  ...checks: ResourcePredicate<TResource>[]
): ResourcePredicate<TResource> {
  return (principal, resource) =>
    checks.length > 0 &&
    checks.every((check) => check(principal, resource));
}
