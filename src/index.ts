export { createPolicyEngine, PolicyEngine } from "./policy-engine.js";
export {
  resolveTrustedPrincipal,
} from "./principal-resolver.js";
export type {
  PrincipalResolution,
  PrincipalResolver,
} from "./principal-resolver.js";
export {
  allowRole,
  hasAllPermissions,
  hasAllRoles,
  hasAnyRole,
  hasPermission,
  hasRole,
  requirePermission,
} from "./rbac.js";
export type { PrincipalPredicate } from "./rbac.js";
export type {
  AuthorizationDecision,
  AuthorizationPolicy,
  AuthorizationRequest,
  Principal,
} from "./types.js";
