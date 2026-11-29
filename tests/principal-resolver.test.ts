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
  it("returns the principal resolved from trusted context", async () => {
    const resolver = (context: { userId: string }) =>
      context.userId === "user-1" ? principal : null;

    await expect(
      resolveTrustedPrincipal(resolver, { userId: "user-1" }),
    ).resolves.toEqual({ resolved: true, principal });
  });

  it("returns IDENTITY_NOT_FOUND when no authenticated identity exists", async () => {
    const resolver = () => null;

    await expect(
      resolveTrustedPrincipal(resolver, {}),
    ).resolves.toEqual({
      resolved: false,
      reason: "IDENTITY_NOT_FOUND",
    });
  });

  it("fails closed when the resolver throws", async () => {
    const resolver = () => {
      throw new Error("Sensitive authentication detail");
    };

    await expect(
      resolveTrustedPrincipal(resolver, {}),
    ).resolves.toEqual({
      resolved: false,
      reason: "IDENTITY_RESOLUTION_ERROR",
    });
  });

  it("supports asynchronous resolvers", async () => {
    const resolver = async () => principal;

    await expect(
      resolveTrustedPrincipal(resolver, {}),
    ).resolves.toEqual({ resolved: true, principal });
  });
});
