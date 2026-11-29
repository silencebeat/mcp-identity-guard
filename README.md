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
- [x] Resource-level ownership and tenant checks
- [x] Resource policy unit tests
- [x] Authorization decision audit hooks
- [x] Audit hook unit tests
- [ ] MCP SDK adapter
- [ ] Documentation and security review

## Quick example

```ts
import {
  allowRole,
  createPolicyEngine,
  requirePermission,
  resolveTrustedPrincipal,
  sameTenant,
} from "mcp-identity-guard";

const policies = createPolicyEngine({
  auditHook: async (event) => {
    // Forward this minimal event to your structured logger or audit service.
    await auditService.write(event);
  },
});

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

const invoiceBelongsToActorTenant = sameTenant(
  (invoice: { tenantId: string }) => invoice.tenantId,
);

policies.register({
  action: "invoice:read",
  authorize: ({ principal, resource }) =>
    invoiceBelongsToActorTenant(principal, resource) &&
    allowRole("admin", "billing-admin")(principal) &&
    requirePermission("invoice:read")(principal),
});

const decision = await policies.authorize({
  principal: identity.principal,
  action: "invoice:read",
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
- Empty or malformed role and permission requirements fail closed.

Role and permission names are exact and case-sensitive. These helpers only evaluate claims on the supplied principal; the host application must ensure those claims come from a trusted identity source.

## Resource policy helpers

- `sameTenant(getResourceTenantId)`: checks that the loaded resource belongs to the principal's tenant.
- `isResourceOwner(getResourceOwnerId)`: checks that the principal owns the loaded resource.
- `allResourceChecks(...checks)`: combines resource checks with logical AND. An empty check list denies.

The accessor functions let applications use their own resource shapes and ORM models. The resource passed to these checks must be loaded by trusted application code, never built from MCP tool arguments.

## Audit decision hooks

Pass an `auditHook` when creating the engine:

```ts
const policies = createPolicyEngine({
  auditHook: async (event) => auditService.write(event),
});
```

Each authorization attempt emits an immutable, data-minimized event containing:

- `principalId` and `tenantId`
- `action`
- `allowed` and `reason`
- ISO-8601 `timestamp`

Events are emitted for allowed, denied, missing-policy, and policy-error decisions. Raw resource data, credentials, and internal exception details are not included.

**Delivery semantics:** the hook is awaited, but hook errors are swallowed and do not change the authorization decision. This avoids turning an audit outage into an authorization behavior change, but it does not guarantee durable audit delivery. If audit records are mandatory, connect a durable queue or audit service and monitor its delivery failures. Avoid logging sensitive resource contents.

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
