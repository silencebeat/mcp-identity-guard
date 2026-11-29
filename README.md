# MCP Identity Guard

Identity-aware authorization for Model Context Protocol (MCP) tools.

> Early development — APIs are not stable yet. Do not use in production.

MCP Identity Guard helps MCP server developers enforce authorization using a **trusted, authenticated principal** and an application-loaded resource.

## Design principles

- **Default deny:** an action without a registered policy is denied.
- **Trusted identity:** identity must come from verified server-side authentication, never from AI-controlled tool arguments.
- **Resource-aware:** authorization evaluates the actual resource loaded by the application.
- **Tenant isolation:** policies can enforce tenant boundaries.
- **Fail closed:** policy and identity resolution errors result in denial.

## Installation

Not published to npm yet.

## Current status

- [x] Framework-independent policy engine
- [x] Default-deny behavior
- [x] Fail-closed policy evaluation
- [x] Duplicate action policy protection
- [x] Policy engine unit tests
- [x] Framework-independent trusted principal resolver
- [x] Principal resolver unit tests
- [x] RBAC helpers for roles and permissions
- [x] RBAC unit tests
- [ ] Resource and tenant policy helpers
- [ ] Audit decision hooks
- [ ] MCP SDK adapter
- [ ] Documentation and security review

## Quick example

```ts
import {
  allowRole,
  createPolicyEngine,
  requirePermission,
  resolveTrustedPrincipal,
} from "mcp-identity-guard";

const policies = createPolicyEngine();

// This context must come from verified server-side authentication.
const identity = await resolveTrustedPrincipal(
  (authContext: { userId: string; tenantId: string; roles: string[]; permissions: string[] }) => ({
    id: authContext.userId,
    tenantId: authContext.tenantId,
    roles: authContext.roles,
    permissions: authContext.permissions,
  }),
  verifiedAuthContext,
);

if (!identity.resolved) {
  throw new Error("Unauthenticated");
}

policies.register({
  action: "invoice:read",
  authorize: ({ principal, resource }) =>
    principal.tenantId === resource.tenantId &&
    allowRole("admin", "billing-admin")(principal) &&
    requirePermission("invoice:read")(principal),
});

const decision = await policies.authorize({
  principal: identity.principal,
  action: "invoice:read",
  // Load this resource from your database before authorization.
  resource: invoiceFromDatabase,
});

if (!decision.allowed) {
  throw new Error("Forbidden");
}
```

## RBAC helper semantics

- `allowRole("admin", "billing-admin")`: allows if the principal has **any one** of the listed roles.
- `requirePermission("invoice:read", "invoice:update")`: requires **all** listed permissions.
- `hasRole`, `hasAnyRole`, `hasAllRoles`, `hasPermission`, and `hasAllPermissions` are lower-level boolean helpers.
- Empty role or permission requirements fail closed for the `hasAll*`, `allowRole()`, and `requirePermission()` checks.

Role and permission names are exact and case-sensitive. These helpers only evaluate claims on the supplied principal; the host application must ensure those claims come from a trusted identity source.

## Trusted identity boundary

The resolver accepts a context supplied by trusted server-side application code. It does not parse or verify bearer tokens, sessions, or MCP authentication metadata. The host application must authenticate the caller first and pass only verified context to the resolver.

Never trust `principal`, `tenantId`, roles, or permissions supplied in MCP tool arguments. The application is also responsible for loading the target resource from its own data source.

MCP Identity Guard evaluates authorization decisions; it does not authenticate users or replace application-level data access controls.

## Development

```bash
npm install
npm run typecheck
npm test
npm run build
```

## License

MIT
