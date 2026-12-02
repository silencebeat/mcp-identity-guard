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
- [x] MCP SDK v2-compatible tool handler adapter
- [x] MCP adapter unit tests
- [x] MCP SDK v2 client/server protocol integration tests (in-memory transport)
- [x] Initial security hardening and regression tests
- [x] Cross-tenant denial anomaly monitoring
- [x] Configurable alert threshold and rolling time window
- [x] Data-minimized security alerts
- [x] Cross-tenant monitor unit tests added
- [x] Pluggable cross-tenant storage interface
- [x] In-memory storage implementation
- [x] Optional Redis storage adapter (node-redis eval interface)
- [x] Redis adapter unit tests added
- [x] Unified MCP security configuration facade
- [x] Automatic cross-tenant monitoring from authorization decisions
- [x] Unified facade unit tests added
- [ ] Live Redis integration test
- [ ] Independent security review

## Unified security configuration

For new integrations, use `createMcpSecurity` to configure identity resolution, policies, audit logging, and optional anomaly monitoring in one place. Each protected tool then uses `security.protect`; confirmed cross-tenant denials are sent to monitoring automatically. You do not need to call `monitor.record()` from policy callbacks.

```ts
import { createClient } from "redis";
import {
  createMcpSecurity,
  RedisCrossTenantStorage,
  sameTenant,
} from "mcp-identity-guard";

const redis = createClient({ url: process.env.REDIS_URL });
await redis.connect();

const security = createMcpSecurity({
  resolvePrincipal: async (ctx) => {
    const authInfo = ctx.http?.authInfo;
    return authInfo
      ? identityService.resolvePrincipal(authInfo)
      : null;
  },
  configurePolicies: (policies) => {
    policies.register<Invoice>({
      action: "invoice:read",
      authorize: ({ principal, resource }) =>
        sameTenant((invoice) => invoice.tenantId)(principal, resource),
    });
  },
  auditHook: async (event) => auditService.write(event),
  monitoring: {
    storage: new RedisCrossTenantStorage(redis),
    threshold: 5,
    windowMs: 60_000,
    onAlert: async (alert) => securityAlertService.notify(alert),
  },
});

server.registerTool(
  "read-invoice",
  { description: "Read an invoice", inputSchema: invoiceInputSchema },
  security.protect({
    action: "invoice:read",
    loadResource: async (args, _ctx, principal) => {
      const invoice = await db.invoice.findFirst({
        where: { id: args.invoiceId },
      });
      if (!invoice) throw new Error("Invoice not found");
      // The guard checks invoice.tenantId before the handler can see the invoice.
      return invoice;
    },
    getResourceTenantId: (invoice) => invoice.tenantId,
    handler: async (_args, _ctx, invoice) => ({
      content: [{ type: "text", text: JSON.stringify(invoice) }],
    }),
  }),
);
```

The `getResourceTenantId` accessor must read the tenant ID from the actual resource loaded by trusted application code. It is used only to classify a denied decision as cross-tenant; it does not grant access. The policy engine remains the sole authorization authority. If monitoring storage or alert delivery fails, the denial remains a denial and the protected handler is never called.

Omit `monitoring` to disable anomaly monitoring. Omit `getResourceTenantId` on an individual tool when that resource has no tenant ownership concept. The existing `createPolicyEngine` and `withMcpAuthorization` APIs remain available for lower-level integrations.

## Quick example

```ts
import {
  allowRole,
  createPolicyEngine,
  requirePermission,
  resolveTrustedPrincipal,
  sameTenant,
  withMcpAuthorization,
} from "mcp-identity-guard";

const policies = createPolicyEngine({
  auditHook: async (event) => {
    await auditService.write(event);
  },
});

const invoiceBelongsToActorTenant = sameTenant(
  (invoice: Invoice) => invoice.tenantId,
);

policies.register({
  action: "invoice:read",
  authorize: ({ principal, resource }) =>
    invoiceBelongsToActorTenant(principal, resource) &&
    allowRole("admin", "billing-admin")(principal) &&
    requirePermission("invoice:read")(principal),
});

// Compatible with the callback shape of MCP TypeScript SDK v2 registerTool.
// Authentication must already have happened at the HTTP/authentication layer.
server.registerTool(
  "read-invoice",
  {
    description: "Read an invoice",
    inputSchema: invoiceInputSchema,
  },
  withMcpAuthorization({
    engine: policies,
    action: "invoice:read",
    resolvePrincipal: async (ctx) => {
      const authInfo = ctx.http?.authInfo;
      if (!authInfo) return null;

      // Map verified auth context to your application's principal.
      // Do not assume OAuth clientId is automatically an end-user ID.
      return identityService.resolvePrincipal(authInfo);
    },
    loadResource: async (args, _ctx, principal) => {
      // Scope the database lookup by the authenticated tenant.
      const invoice = await db.invoice.findFirst({
        where: {
          id: args.invoiceId,
          tenantId: principal.tenantId,
        },
      });

      if (!invoice) throw new Error("Invoice not found");
      return invoice;
    },
    handler: async (_args, _ctx, invoice) => ({
      content: [{ type: "text", text: JSON.stringify(invoice) }],
    }),
  }),
);
```

The adapter resolves identity from the trusted handler context, loads the resource through application code, authorizes that exact object, and passes the same object to the protected handler. It never accepts a principal or tenant ID from tool arguments.

For MCP SDK v2 HTTP servers, the SDK exposes verified authentication as `ctx.http?.authInfo`. This field is absent on stdio unless the application supplies trusted context through its own integration. The adapter does not authenticate tokens or derive end-user identity from OAuth client metadata.

## Security boundaries and hardening

The principal resolver validates the runtime shape of identity data and creates a frozen snapshot of the principal and its role/permission arrays. This prevents malformed claims and later mutation of the resolver-owned object from changing the identity used by the current authorization flow.

Policies grant access only when they return the literal boolean `true`. Truthy non-boolean values are denied. Policy action names must be non-empty and have no surrounding whitespace.

The host application remains responsible for:
- authenticating callers and verifying tokens/sessions before resolving a principal;
- deriving the principal from trusted server-side context, never tool arguments;
- loading resources from its own data store and scoping queries by the trusted principal's tenant;
- ensuring authorization policy callbacks are trusted, deterministic, and free of side effects;
- applying authorization to every sensitive tool and protecting direct application/database access paths too.

These controls reduce common integration mistakes; they are not a substitute for a threat-model review, application-level authorization tests, dependency review, or an independent security audit.

## MCP protocol integration tests

The integration suite connects an actual MCP SDK v2 `Client` and `McpServer` using the SDK's linked in-memory transport. It exercises tool calls through the MCP protocol and verifies same-tenant access, cross-tenant denial, missing-identity rejection, and that caller-supplied `principal` or `tenantId` fields cannot override the principal resolved by trusted server code. The MCP SDK is a development-only dependency; it is not included in the published runtime dependency graph.

## MCP tool adapter behavior

- Missing or failed identity resolution returns an MCP tool error result and skips resource loading.
- Resource loading failures return a generic tool error and skip the protected handler.
- Missing or denying policies return a generic forbidden tool error.
- The protected handler runs only after authorization succeeds.
- The exact resource instance loaded before authorization is passed to the handler, avoiding a second read and reducing TOCTOU risk.

The adapter is SDK-compatible by callback shape and does not add a runtime dependency on the MCP SDK. The example targets the v2 `registerTool(name, config, handler)` API.

## RBAC helper semantics

- `allowRole("admin", "billing-admin")`: allows if the principal has **any one** of the listed roles.
- `requirePermission("invoice:read", "invoice:update")`: requires **all** listed permissions.
- `hasRole`, `hasAnyRole`, `hasAllRoles`, `hasPermission`, and `hasAllPermissions` are lower-level boolean helpers.
- Empty or malformed role and permission requirements fail closed.

Role and permission names are exact and case-sensitive. These helpers only evaluate claims on the supplied principal; the host application must ensure those claims come from a trusted identity source.

## Resource policy helpers

- `sameTenant(getResourceTenantId)`: checks that the loaded resource belongs to the principal's tenant.
- `isResourceOwner(getResourceOwnerId)`: checks that the principal owns the loaded resource.
- `allResourceChecks(...checks)`: combines resource checks with logical AND. An empty check list denies. Missing/malformed identifiers and accessor/check exceptions also deny rather than granting access.

The accessor functions let applications use their own resource shapes and ORM models. The resource passed to these checks must be loaded by trusted application code, never built from MCP tool arguments.

## Audit decision hooks

Pass an `auditHook` when creating the engine:

```ts
const policies = createPolicyEngine({
  auditHook: async (event) => auditService.write(event),
});
```

Each authorization attempt emits an immutable, data-minimized event containing `principalId`, `tenantId`, `action`, `allowed`, `reason`, and an ISO-8601 `timestamp`. Events are emitted for allowed, denied, missing-policy, and policy-error decisions. Raw resource data, credentials, and internal exception details are not included.

**Delivery semantics:** the hook is awaited, but hook errors are swallowed and do not change the authorization decision. This avoids turning an audit outage into an authorization behavior change, but it does not guarantee durable audit delivery. If audit records are mandatory, connect a durable queue or audit service and monitor its delivery failures.

## Cross-tenant denial monitoring

Use `createCrossTenantAccessMonitor` to detect repeated, confirmed cross-tenant denials. Events are grouped by authenticated principal ID and the principal's trusted tenant ID within a rolling time window.

```ts
import {
  createCrossTenantAccessMonitor,
  sameTenant,
} from "mcp-identity-guard";

const crossTenantMonitor = createCrossTenantAccessMonitor({
  threshold: 5,
  windowMs: 60_000,
  onAlert: async (alert) => {
    await securityAlertService.notify(alert);
  },
});

const belongsToPrincipalTenant = sameTenant(
  (invoice: Invoice) => invoice.tenantId,
);

policies.register({
  action: "invoice:read",
  authorize: async ({ principal, resource }) => {
    const allowed = belongsToPrincipalTenant(principal, resource);

    if (!allowed) {
      await crossTenantMonitor.record({
        principalId: principal.id,
        tenantId: principal.tenantId,
        resourceTenantId: resource.tenantId,
        action: "invoice:read",
      });
    }

    return allowed;
  },
});
```

The example records a signal only after the trusted application-loaded resource has been confirmed to belong to a different tenant. Do not call the monitor for generic authorization denials.

Alerts include the principal ID, principal tenant ID, denial count, configured threshold, time window, and action names. They deliberately exclude the target tenant ID, resource IDs, resource contents, credentials, and tokens.

The default monitor storage is in-memory and process-local. For multiple application instances, pass a Redis storage adapter. The adapter uses one Lua script to atomically prune expired events, record a denial, count the rolling window, collect action names, and deduplicate the threshold alert. It stores only principal/tenant grouping keys, timestamps, and encoded action names; resource IDs, target tenant IDs, and resource contents are not stored. Redis storage supports the node-redis v4/v5 `eval(script, { keys, arguments })` interface and does not add a Redis package dependency; pass an already-connected client. Alert delivery errors and storage errors are swallowed so monitoring failures do not change authorization outcomes. This is a monitoring trade-off: configure operational health checks for Redis and alert delivery.

### Redis storage

```ts
import { createClient } from "redis";
import {
  createCrossTenantAccessMonitor,
  RedisCrossTenantStorage,
} from "mcp-identity-guard";

const redis = createClient({ url: process.env.REDIS_URL });
await redis.connect();

const monitor = createCrossTenantAccessMonitor({
  storage: new RedisCrossTenantStorage(redis, {
    keyPrefix: "my-service:mcp-guard",
  }),
  threshold: 5,
  windowMs: 60_000,
  onAlert: async (alert) => securityAlertService.notify(alert),
});
```

Install and manage the Redis client in your application; Redis is an optional integration and is not bundled as a dependency of this library. The adapter currently targets the node-redis `eval(script, { keys, arguments })` API. The Lua operation is atomic across application instances. Use a shared Redis deployment and appropriate access controls, TLS, and persistence settings for your environment.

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
