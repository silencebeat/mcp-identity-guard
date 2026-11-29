# MCP Identity Guard

Identity-aware authorization for Model Context Protocol (MCP) tools.

> Early development — APIs are not stable yet. Do not use in production.

MCP Identity Guard is being built to help MCP server developers enforce authorization using a **trusted, authenticated principal** and an application-loaded resource.

## Design principles

- **Default deny:** an action without a registered policy is denied.
- **Trusted identity:** identity must come from verified server-side authentication, never from AI-controlled tool arguments.
- **Resource-aware:** authorization should evaluate the actual resource loaded by the application.
- **Tenant isolation:** policies can enforce tenant boundaries.
- **Fail closed:** policy errors result in denial.

## Installation

Not published to npm yet.

## Current status

- [x] Framework-independent policy engine
- [x] Default-deny behavior
- [x] Fail-closed policy evaluation
- [x] Duplicate action policy protection
- [x] Initial unit tests
- [ ] Principal resolver contract
- [ ] RBAC helpers
- [ ] Resource and tenant policy helpers
- [ ] Audit decision hooks
- [ ] MCP SDK adapter
- [ ] Documentation and security review

## Quick example

```ts
import { createPolicyEngine } from "mcp-identity-guard";

const policies = createPolicyEngine();

policies.register({
  action: "invoice:read",
  authorize: ({ principal, resource }) =>
    principal.tenantId === resource.tenantId &&
    principal.permissions.includes("invoice:read"),
});

const decision = await policies.authorize({
  // Must come from verified server-side authentication.
  principal: authenticatedPrincipal,
  action: "invoice:read",
  // Load this resource from your database before authorization.
  resource: invoiceFromDatabase,
});

if (!decision.allowed) {
  throw new Error("Forbidden");
}
```

## Important security boundary

Never trust `principal`, `tenantId`, roles, or permissions supplied in MCP tool arguments. The application integrating this library is responsible for authenticating the caller and constructing the trusted principal. It is also responsible for loading the target resource from its own data source.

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
