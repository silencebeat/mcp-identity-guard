import { describe, expect, it, vi } from "vitest";
import { createMcpSecurity } from "../src/mcp-security.js";
import type { Principal } from "../src/types.js";

interface Context {
  readonly userId: string;
}

const actor: Principal = {
  id: "user-1",
  tenantId: "tenant-a",
  roles: ["member"],
  permissions: ["invoice:read"],
};

const invoice = {
  id: "invoice-1",
  tenantId: "tenant-b",
};

describe("createMcpSecurity unified configuration", () => {
  it("automatically monitors confirmed cross-tenant denials", async () => {
    const onAlert = vi.fn();
    const handler = vi.fn();
    const security = createMcpSecurity<Context>({
      resolvePrincipal: (context) => context.userId === "user-1" ? actor : null,
      configurePolicies: (engine) => {
        engine.register({
          action: "invoice:read",
          authorize: ({ principal, resource }) =>
            principal.tenantId === resource.tenantId,
        });
      },
      monitoring: {
        threshold: 1,
        windowMs: 60_000,
        onAlert,
      },
    });

    const protectedTool = security.protect({
      action: "invoice:read",
      loadResource: () => invoice,
      getResourceTenantId: (resource) => resource.tenantId,
      handler,
    });

    const result = await protectedTool({}, { userId: "user-1" });

    expect(result).toMatchObject({ isError: true });
    expect(handler).not.toHaveBeenCalled();
    expect(onAlert).toHaveBeenCalledOnce();
    expect(onAlert).toHaveBeenCalledWith(
      expect.objectContaining({
        type: "REPEATED_CROSS_TENANT_DENIALS",
        principalId: "user-1",
        tenantId: "tenant-a",
        denialCount: 1,
      }),
    );
    expect(JSON.stringify(onAlert.mock.calls[0]?.[0])).not.toContain("tenant-b");
  });

  it("does not alert for same-tenant denials", async () => {
    const onAlert = vi.fn();
    const security = createMcpSecurity<Context>({
      resolvePrincipal: () => actor,
      configurePolicies: (engine) => {
        engine.register({
          action: "invoice:read",
          authorize: () => false,
        });
      },
      monitoring: {
        threshold: 1,
        windowMs: 60_000,
        onAlert,
      },
    });

    const protectedTool = security.protect({
      action: "invoice:read",
      loadResource: () => ({ ...invoice, tenantId: "tenant-a" }),
      getResourceTenantId: (resource) => resource.tenantId,
      handler: async () => ({ content: [] }),
    });

    await protectedTool({}, { userId: "user-1" });
    expect(onAlert).not.toHaveBeenCalled();
  });

  it("does not require monitoring configuration", async () => {
    const security = createMcpSecurity<Context>({
      resolvePrincipal: () => actor,
      configurePolicies: (engine) => {
        engine.register({ action: "invoice:read", authorize: () => true });
      },
    });

    const protectedTool = security.protect({
      action: "invoice:read",
      loadResource: () => invoice,
      handler: async () => ({ content: [{ type: "text" as const, text: "ok" }] }),
    });

    await expect(protectedTool({}, { userId: "user-1" })).resolves.toEqual({
      content: [{ type: "text", text: "ok" }],
    });
  });
});
