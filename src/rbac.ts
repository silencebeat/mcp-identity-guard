import type { Principal } from "./types.js";

/** A reusable predicate that evaluates a trusted principal. */
export type PrincipalPredicate = (principal: Principal) => boolean;

/**
 * Returns true when the principal has the specified role.
 *
 * Role names are matched exactly and are case-sensitive.
 */
export function hasRole(principal: Principal, role: string): boolean {
  return principal.roles.includes(role);
}

/** Returns true when the principal has at least one of the supplied roles. */
export function hasAnyRole(
  principal: Principal,
  roles: readonly string[],
): boolean {
  return roles.some((role) => hasRole(principal, role));
}

/** Returns true when the principal has every supplied role. */
export function hasAllRoles(
  principal: Principal,
  roles: readonly string[],
): boolean {
  return roles.every((role) => hasRole(principal, role));
}

/** Returns true when the principal has the specified permission. */
export function hasPermission(
  principal: Principal,
  permission: string,
): boolean {
  return principal.permissions.includes(permission);
}

/** Returns true when the principal has every supplied permission. */
export function hasAllPermissions(
  principal: Principal,
  permissions: readonly string[],
): boolean {
  return permissions.every((permission) =>
    hasPermission(principal, permission),
  );
}

/**
 * Creates a predicate that allows a principal with any one of the roles.
 *
 * Example: allowRole("admin", "owner")(principal)
 */
export function allowRole(...roles: string[]): PrincipalPredicate {
  return (principal) => hasAnyRole(principal, roles);
}

/**
 * Creates a predicate that requires every supplied permission.
 *
 * Example: requirePermission("invoice:read")(principal)
 */
export function requirePermission(
  ...permissions: string[]
): PrincipalPredicate {
  return (principal) => hasAllPermissions(principal, permissions);
}
