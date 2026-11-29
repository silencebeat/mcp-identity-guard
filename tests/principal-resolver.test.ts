import { describe, expect, it } from "vitest";
import {
  resolveTrustedPrincipal,
  type Principal,
} from "../src/index.js";

const principal: Principal = {
  id: "user-1",
  tenantId: "tenant-a",
  roles: ["member"],
  permissions: ["invoice:read"],
};

describe("resolveTrustedPrincipal", () => {
  it("returns a validated snapshot resolved from trusted context", async () => {
    const resolver = (context: { userId: string }) =>
      context.userId === "user-1" ? principal : null;

    const result = await resolveTrustedPrincipal(resolver, { userId: "user-1" });

    expect(result).toEqual({ resolved: true, principal });
    if (result.resolved) {
      expect(result.principal).not.toBe(principal);
      expect(Object.isFrozen(result.principal)).toBe(true);
      expect(Object.isFrozen(result.principal.roles)).toBe(true);
      expect(Object.isFrozen(result.principal.permissions)).toBe(true);
    }
  });

  it("returns IDENTITY_NOT_FOUND when no authenticated identity exists", async () => {
    const resolver = () => null;

    await expect(resolveTrustedPrincipal(resolver, {})).resolves.toEqual({
      resolved: false,
      reason: "IDENTITY_NOT_FOUND",
    });
  });

  it("fails closed when the resolver throws", async () => {
    const resolver = () => {
      throw new Error("Sensitive authentication detail");
    };

    await expect(resolveTrustedPrincipal(resolver, {})).resolves.toEqual({
      resolved: false,
      reason: "IDENTITY_RESOLUTION_ERROR",
    });
  });

  it("supports asynchronous resolvers", async () => {
    const resolver = async () => principal;

    const result = await resolveTrustedPrincipal(resolver, {});
    expect(result.resolved).toBe(true);
  });

  it.each([
    [{ id: "", tenantId: "tenant-a", roles: [], permissions: [] }],
    [{ id: "user-1", tenantId: " ", roles: [], permissions: [] }],
    [{ id: "user-1", tenantId: "tenant-a", roles: "admin", permissions: [] }],
    [{ id: "user-1", tenantId: "tenant-a", roles: [""], permissions: [] }],
    [{ id: "user-1", tenantId: "tenant-a", roles: Array(1), permissions: [] }],
    [{ id: "user-1", tenantId: "tenant-a", roles: [], permissions: [null] }],
    [{ id: "user-1", tenantId: "tenant-a", roles: [], permissions: {} }],
  ])("rejects malformed principal data", async (malformed) => {
    const resolver = () => malformed as unknown as Principal;

    await expect(resolveTrustedPrincipal(resolver, {})).resolves.toEqual({
      resolved: false,
      reason: "IDENTITY_RESOLUTION_ERROR",
    });
  });

  it("does not expose mutable resolver-owned claims", async () => {
    const mutable = {
      id: "user-1",
      tenantId: "tenant-a",
      roles: ["member"],
      permissions: ["invoice:read"],
    };
    const result = await resolveTrustedPrincipal(() => mutable, {});

    mutable.tenantId = "tenant-b";
    mutable.roles.push("admin");
    mutable.permissions.push("invoice:delete");

    expect(result.resolved).toBe(true);
    if (result.resolved) {
      expect(result.principal.tenantId).toBe("tenant-a");
      expect(result.principal.roles).toEqual(["member"]);
      expect(result.principal.permissions).toEqual(["invoice:read"]);
    }
  });
});
