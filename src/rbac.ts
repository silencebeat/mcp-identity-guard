import type { Principal } from "./types.js";

/** A reusable predicate that evaluates a trusted principal. */
export type PrincipalPredicate = (principal: Principal) => boolean;

/** Role names are matched exactly and are case-sensitive. */
export function hasRole(principal: Principal, role: string): boolean {
  return role.trim().length > 0 && principal.roles.includes(role);
}

/** Returns true when the principal has at least one supplied role. */
export function hasAnyRole(
  principal: Principal,
  roles: readonly string[],
): boolean {
  return (
    roles.length > 0 &&
    roles.every((role) => role.trim().length > 0) &&
    roles.some((role) => hasRole(principal, role))
  );
}

/**
 * Returns true when the principal has every supplied role.
 * Empty or malformed requirements are rejected to avoid accidental access.
 */
export function hasAllRoles(
  principal: Principal,
  roles: readonly string[],
): boolean {
  return (
    roles.length > 0 &&
    roles.every((role) => role.trim().length > 0 && hasRole(principal, role))
  );
}

/** Returns true when the principal has the specified permission. */
export function hasPermission(
  principal: Principal,
  permission: string,
): boolean {
  return (
    permission.trim().length > 0 &&
    principal.permissions.includes(permission)
  );
}

/**
 * Returns true when the principal has every supplied permission.
 * Empty or malformed requirements fail closed.
 */
export function hasAllPermissions(
  principal: Principal,
  permissions: readonly string[],
): boolean {
  return (
    permissions.length > 0 &&
    permissions.every(
      (permission) =>
        permission.trim().length > 0 &&
        hasPermission(principal, permission),
    )
  );
}

/**
 * Creates a predicate that allows a principal with any one of the roles.
 * Example: allowRole("admin", "owner")(principal)
 */
export function allowRole(...roles: string[]): PrincipalPredicate {
  return (principal) => hasAnyRole(principal, roles);
}

/**
 * Creates a predicate that requires every supplied permission.
 * An empty or malformed permission list always denies.
 * Example: requirePermission("invoice:read")(principal)
 */
export function requirePermission(
  ...permissions: string[]
): PrincipalPredicate {
  return (principal) => hasAllPermissions(principal, permissions);
}
