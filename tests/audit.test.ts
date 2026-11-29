import { describe, expect, it } from "vitest";
import { createPolicyEngine } from "../src/index.js";
import type { AuthorizationAuditEvent, Principal } from "../src/index.js";

const principal: Principal = {
  id: "user-1",
  tenantId: "tenant-a",
  roles: ["member"],
  permissions: ["invoice:read"],
};

const invoice = { id: "invoice-1", tenantId: "tenant-a" };

describe("authorization audit hooks", () => {
  it("emits an audit event when a policy allows", async () => {
    const events: AuthorizationAuditEvent[] = [];
    const engine = createPolicyEngine({
      auditHook: (event) => { events.push(event); },
    });
    engine.register({
      action: "invoice:read",
      authorize: () => true,
    });

    const decision = await engine.authorize({
      principal, action: "invoice:read", resource: invoice,
    });

    expect(decision).toEqual({ allowed: true, reason: "POLICY_ALLOWED" });
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      principalId: "user-1",
      tenantId: "tenant-a",
      action: "invoice:read",
      allowed: true,
      reason: "POLICY_ALLOWED",
    });
    expect(events[0].timestamp).toBeTruthy();
    expect(events[0]).not.toHaveProperty("resource");
  });

  it("emits an event when no policy exists", async () => {
    const events: AuthorizationAuditEvent[] = [];
    const engine = createPolicyEngine({
      auditHook: (event) => { events.push(event); },
    });

    await engine.authorize({ principal, action: "invoice:delete", resource: invoice });

    expect(events[0]).toMatchObject({
      action: "invoice:delete",
      allowed: false,
      reason: "NO_POLICY",
    });
  });

  it("emits an event when a policy denies", async () => {
    const events: AuthorizationAuditEvent[] = [];
    const engine = createPolicyEngine({
      auditHook: (event) => { events.push(event); },
    });
    engine.register({ action: "invoice:read", authorize: () => false });

    await engine.authorize({ principal, action: "invoice:read", resource: invoice });

    expect(events[0]).toMatchObject({
      allowed: false,
      reason: "POLICY_DENIED",
    });
  });

  it("emits an event when a policy throws", async () => {
    const events: AuthorizationAuditEvent[] = [];
    const engine = createPolicyEngine({
      auditHook: (event) => { events.push(event); },
    });
    engine.register({
      action: "invoice:read",
      authorize: () => { throw new Error("sensitive internal detail"); },
    });

    await engine.authorize({ principal, action: "invoice:read", resource: invoice });

    expect(events[0]).toMatchObject({
      allowed: false,
      reason: "POLICY_ERROR",
    });
    expect(JSON.stringify(events[0])).not.toContain("sensitive internal detail");
  });

  it("does not change the decision when the audit hook throws", async () => {
    const engine = createPolicyEngine({
      auditHook: () => { throw new Error("audit unavailable"); },
    });
    engine.register({ action: "invoice:read", authorize: () => true });

    await expect(
      engine.authorize({ principal, action: "invoice:read", resource: invoice }),
    ).resolves.toEqual({ allowed: true, reason: "POLICY_ALLOWED" });
  });

  it("supports asynchronous audit hooks", async () => {
    const events: AuthorizationAuditEvent[] = [];
    const engine = createPolicyEngine({
      auditHook: async (event) => { events.push(event); },
    });
    engine.register({ action: "invoice:read", authorize: () => true });

    await engine.authorize({ principal, action: "invoice:read", resource: invoice });

    expect(events).toHaveLength(1);
  });

  it("provides immutable audit events", async () => {
    let captured: AuthorizationAuditEvent | undefined;
    const engine = createPolicyEngine({
      auditHook: (event) => { captured = event; },
    });
    engine.register({ action: "invoice:read", authorize: () => true });

    await engine.authorize({ principal, action: "invoice:read", resource: invoice });

    expect(Object.isFrozen(captured)).toBe(true);
  });
});
