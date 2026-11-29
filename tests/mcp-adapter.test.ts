import { describe, expect, it, vi } from "vitest";
import { createPolicyEngine } from "../src/policy-engine.js";
import { withMcpAuthorization } from "../src/mcp-adapter.js";
import type { Principal } from "../src/types.js";

interface TestContext {
  readonly authenticatedUserId?: string;
}

const principal: Principal = {
  id: "user-1",
  tenantId: "tenant-a",
  roles: ["member"],
  permissions: ["invoice:read"],
};

const invoice = {
  id: "invoice-1",
  tenantId: "tenant-a",
  ownerId: "user-1",
};

describe("MCP tool authorization adapter", () => {
  it("runs the protected handler after authorization", async () => {
    const engine = createPolicyEngine();
    engine.register({
      action: "invoice:read",
      authorize: ({ principal: actor, resource }) =>
        actor.tenantId === resource.tenantId,
    });

    const handler = vi.fn(async (_args, _context, resource) => ({
      content: [{ type: "text" as const, text: resource.id }],
    }));

    const guarded = withMcpAuthorization({
      engine,
      action: "invoice:read",
      resolvePrincipal: (context: TestContext) =>
        context.authenticatedUserId === "user-1" ? principal : null,
      loadResource: () => invoice,
      handler,
    });

    const result = await guarded(
      { invoiceId: "invoice-1" },
      { authenticatedUserId: "user-1" },
    );

    expect(handler).toHaveBeenCalledOnce();
    expect(result).toEqual({
      content: [{ type: "text", text: "invoice-1" }],
    });
    expect(handler.mock.calls[0]?.[2]).toBe(invoice);
  });

  it("does not call the handler when identity is missing", async () => {
    const engine = createPolicyEngine();
    const handler = vi.fn();

    const guarded = withMcpAuthorization({
      engine,
      action: "invoice:read",
      resolvePrincipal: () => null,
      loadResource: () => invoice,
      handler,
    });

    const result = await guarded({}, {});

    expect(result).toMatchObject({
      isError: true,
      content: [{ text: "Unauthorized" }],
    });
    expect(handler).not.toHaveBeenCalled();
  });

  it("does not call the handler when policy denies", async () => {
    const engine = createPolicyEngine();
    engine.register({
      action: "invoice:read",
      authorize: () => false,
    });
    const handler = vi.fn();

    const guarded = withMcpAuthorization({
      engine,
      action: "invoice:read",
      resolvePrincipal: () => principal,
      loadResource: () => invoice,
      handler,
    });

    const result = await guarded({}, {});

    expect(result).toMatchObject({
      isError: true,
      content: [{ text: "Forbidden" }],
    });
    expect(handler).not.toHaveBeenCalled();
  });

  it("does not call the handler when no policy is registered", async () => {
    const engine = createPolicyEngine();
    const handler = vi.fn();

    const guarded = withMcpAuthorization({
      engine,
      action: "invoice:read",
      resolvePrincipal: () => principal,
      loadResource: () => invoice,
      handler,
    });

    const result = await guarded({}, {});

    expect(result).toMatchObject({ isError: true });
    expect(handler).not.toHaveBeenCalled();
  });

  it("passes the same loaded resource instance to authorization and handler", async () => {
    const engine = createPolicyEngine();
    let authorizedResource: unknown;

    engine.register({
      action: "invoice:read",
      authorize: ({ resource }) => {
        authorizedResource = resource;
        return true;
      },
    });

    const handler = vi.fn(async () => ({ content: [] }));
    const guarded = withMcpAuthorization({
      engine,
      action: "invoice:read",
      resolvePrincipal: () => principal,
      loadResource: () => invoice,
      handler,
    });

    await guarded({}, {});

    expect(handler.mock.calls[0]?.[2]).toBe(authorizedResource);
    expect(authorizedResource).toBe(invoice);
  });

  it("uses the principal when loading the resource", async () => {
    const engine = createPolicyEngine();
    engine.register({ action: "invoice:read", authorize: () => true });
    const loadResource = vi.fn(() => invoice);

    const guarded = withMcpAuthorization({
      engine,
      action: "invoice:read",
      resolvePrincipal: () => principal,
      loadResource,
      handler: async () => ({ content: [] }),
    });

    await guarded({}, {});

    expect(loadResource).toHaveBeenCalledWith({}, {}, principal);
  });

  it("returns a generic error when resource loading fails", async () => {
    const engine = createPolicyEngine();
    const handler = vi.fn();
    const guarded = withMcpAuthorization({
      engine,
      action: "invoice:read",
      resolvePrincipal: () => principal,
      loadResource: () => {
        throw new Error("database password leaked");
      },
      handler,
    });

    const result = await guarded({}, {});

    expect(result).toMatchObject({
      isError: true,
      content: [{ text: "Unable to load the requested resource" }],
    });
    expect(JSON.stringify(result)).not.toContain("database password");
    expect(handler).not.toHaveBeenCalled();
  });

  it.each(["", " ", " invoice:read", "invoice:read "])(
    "rejects invalid action %j during adapter creation",
    (action) => {
      const engine = createPolicyEngine();

      expect(() =>
        withMcpAuthorization({
          engine,
          action,
          resolvePrincipal: () => principal,
          loadResource: () => invoice,
          handler: async () => ({ content: [] }),
        }),
      ).toThrow("MCP tool authorization action must be a non-empty, trimmed string");
    },
  );
});
