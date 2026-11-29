import { describe, expect, it } from "vitest";
import { createPolicyEngine } from "../src/index.js";
import type { Principal } from "../src/index.js";

const principal: Principal = {
  id: "user-1",
  tenantId: "tenant-a",
  roles: ["member"],
  permissions: ["invoice:read"],
};

const invoice = {
  id: "invoice-1",
  tenantId: "tenant-a",
  total: 150,
};

describe("PolicyEngine", () => {
  it("denies by default when no policy exists", async () => {
    const engine = createPolicyEngine();

    await expect(
      engine.authorize({ principal, action: "invoice:read", resource: invoice }),
    ).resolves.toEqual({ allowed: false, reason: "NO_POLICY" });
  });

  it("allows a request when its policy returns true", async () => {
    const engine = createPolicyEngine();
    engine.register<{ tenantId: string }>({
      action: "invoice:read",
      authorize: ({ principal: actor, resource }) =>
        actor.tenantId === resource.tenantId,
    });

    await expect(
      engine.authorize({ principal, action: "invoice:read", resource: invoice }),
    ).resolves.toEqual({ allowed: true, reason: "POLICY_ALLOWED" });
  });

  it("denies cross-tenant access", async () => {
    const engine = createPolicyEngine();
    engine.register<{ tenantId: string }>({
      action: "invoice:read",
      authorize: ({ principal: actor, resource }) =>
        actor.tenantId === resource.tenantId,
    });

    await expect(
      engine.authorize({
        principal,
        action: "invoice:read",
        resource: { ...invoice, tenantId: "tenant-b" },
      }),
    ).resolves.toEqual({ allowed: false, reason: "POLICY_DENIED" });
  });

  it("fails closed when a policy throws", async () => {
    const engine = createPolicyEngine();
    engine.register<{ tenantId: string }>({
      action: "invoice:read",
      authorize: () => {
        throw new Error("database credentials leaked");
      },
    });

    await expect(
      engine.authorize({ principal, action: "invoice:read", resource: invoice }),
    ).resolves.toEqual({ allowed: false, reason: "POLICY_ERROR" });
  });

  it("denies when a policy returns a truthy non-boolean value", async () => {
    const engine = createPolicyEngine();
    engine.register({
      action: "invoice:read",
      authorize: () => "false" as unknown as boolean,
    });

    await expect(
      engine.authorize({ principal, action: "invoice:read", resource: invoice }),
    ).resolves.toEqual({ allowed: false, reason: "POLICY_DENIED" });
  });

  it("rejects empty or whitespace-padded policy actions", () => {
    const engine = createPolicyEngine();

    expect(() =>
      engine.register({ action: " ", authorize: () => true }),
    ).toThrow("Policy action must be a non-empty, trimmed string");

    expect(() =>
      engine.register({ action: " invoice:read", authorize: () => true }),
    ).toThrow("Policy action must be a non-empty, trimmed string");
  });

  it("rejects duplicate policies for the same action", () => {
    const engine = createPolicyEngine();
    engine.register({ action: "invoice:read", authorize: () => true });

    expect(() =>
      engine.register({ action: "invoice:read", authorize: () => false }),
    ).toThrow('A policy is already registered for "invoice:read"');
  });
});
