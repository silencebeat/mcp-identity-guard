import { describe, expect, it, vi } from "vitest";
import { createCrossTenantAccessMonitor } from "../src/cross-tenant-monitor.js";
import type { CrossTenantSecurityAlert } from "../src/cross-tenant-monitor.js";

const denial = {
  principalId: "user-1",
  tenantId: "tenant-a",
  resourceTenantId: "tenant-b",
  action: "invoice:read",
};

describe("CrossTenantAccessMonitor", () => {
  it("alerts when the configured threshold is reached", async () => {
    const onAlert = vi.fn((_alert: CrossTenantSecurityAlert) => undefined);
    const monitor = createCrossTenantAccessMonitor({
      threshold: 3,
      windowMs: 60_000,
      onAlert,
    });

    await monitor.record({ ...denial, occurredAt: 1_000 });
    await monitor.record({ ...denial, action: "invoice:update", occurredAt: 2_000 });
    expect(onAlert).not.toHaveBeenCalled();

    await monitor.record({ ...denial, occurredAt: 3_000 });

    expect(onAlert).toHaveBeenCalledTimes(1);
    expect(onAlert).toHaveBeenCalledWith(
      expect.objectContaining({
        type: "REPEATED_CROSS_TENANT_DENIALS",
        principalId: "user-1",
        tenantId: "tenant-a",
        denialCount: 3,
        threshold: 3,
        windowMs: 60_000,
        actions: ["invoice:read", "invoice:update"],
      }),
    );
  });

  it("does not expose target tenant or resource details in alerts", async () => {
    const onAlert = vi.fn((_alert: CrossTenantSecurityAlert) => undefined);
    const monitor = createCrossTenantAccessMonitor({
      threshold: 1,
      windowMs: 10_000,
      onAlert,
    });

    await monitor.record({
      ...denial,
      occurredAt: 1_000,
    });

    const alert = onAlert.mock.calls[0][0] as Record<string, unknown>;
    expect(alert).not.toHaveProperty("resourceTenantId");
    expect(alert).not.toHaveProperty("resourceId");
    expect(alert).not.toHaveProperty("resource");
    expect(JSON.stringify(alert)).not.toContain("tenant-b");
  });

  it("groups events independently by principal and tenant", async () => {
    const onAlert = vi.fn((_alert: CrossTenantSecurityAlert) => undefined);
    const monitor = createCrossTenantAccessMonitor({
      threshold: 2,
      windowMs: 60_000,
      onAlert,
    });

    await monitor.record({ ...denial, occurredAt: 1_000 });
    await monitor.record({
      ...denial,
      principalId: "user-2",
      occurredAt: 2_000,
    });
    expect(onAlert).not.toHaveBeenCalled();

    await monitor.record({ ...denial, occurredAt: 3_000 });
    expect(onAlert).toHaveBeenCalledTimes(1);
    expect(onAlert.mock.calls[0][0]).toMatchObject({
      principalId: "user-1",
      tenantId: "tenant-a",
    });
  });


  it("keeps the same principal's tenant groups separate", async () => {
    const onAlert = vi.fn((_alert: CrossTenantSecurityAlert) => undefined);
    const monitor = createCrossTenantAccessMonitor({
      threshold: 2,
      windowMs: 60_000,
      onAlert,
    });

    await monitor.record({ ...denial, occurredAt: 1_000 });
    await monitor.record({
      ...denial,
      tenantId: "tenant-c",
      resourceTenantId: "tenant-d",
      occurredAt: 2_000,
    });

    expect(onAlert).not.toHaveBeenCalled();

    await monitor.record({ ...denial, occurredAt: 3_000 });
    expect(onAlert).toHaveBeenCalledTimes(1);
    expect(onAlert.mock.calls[0][0]).toMatchObject({
      principalId: "user-1",
      tenantId: "tenant-a",
      denialCount: 2,
    });
  });

  it("ignores same-tenant events and malformed input", async () => {
    const onAlert = vi.fn((_alert: CrossTenantSecurityAlert) => undefined);
    const monitor = createCrossTenantAccessMonitor({
      threshold: 1,
      windowMs: 60_000,
      onAlert,
    });

    await monitor.record({ ...denial, resourceTenantId: "tenant-a" });
    await monitor.record({ ...denial, principalId: " " });
    await monitor.record({ ...denial, action: "" });

    expect(onAlert).not.toHaveBeenCalled();
  });

  it("uses a rolling time window and drops expired events", async () => {
    const onAlert = vi.fn((_alert: CrossTenantSecurityAlert) => undefined);
    const monitor = createCrossTenantAccessMonitor({
      threshold: 2,
      windowMs: 1_000,
      onAlert,
    });

    await monitor.record({ ...denial, occurredAt: 1_000 });
    await monitor.record({ ...denial, occurredAt: 2_001 });

    expect(onAlert).not.toHaveBeenCalled();

    await monitor.record({ ...denial, occurredAt: 2_002 });
    expect(onAlert).toHaveBeenCalledTimes(1);
  });

  it("does not repeatedly alert while a threshold breach remains active", async () => {
    const onAlert = vi.fn((_alert: CrossTenantSecurityAlert) => undefined);
    const monitor = createCrossTenantAccessMonitor({
      threshold: 2,
      windowMs: 60_000,
      onAlert,
    });

    await monitor.record({ ...denial, occurredAt: 1_000 });
    await monitor.record({ ...denial, occurredAt: 2_000 });
    await monitor.record({ ...denial, occurredAt: 3_000 });

    expect(onAlert).toHaveBeenCalledTimes(1);
  });

  it("swallows alert delivery failures", async () => {
    const monitor = createCrossTenantAccessMonitor({
      threshold: 1,
      windowMs: 60_000,
      onAlert: () => {
        throw new Error("alert provider unavailable");
      },
    });

    await expect(
      monitor.record({ ...denial, occurredAt: 1_000 }),
    ).resolves.toBeUndefined();
  });

  it("rejects invalid configuration", () => {
    expect(() =>
      createCrossTenantAccessMonitor({
        threshold: 0,
        windowMs: 1_000,
        onAlert: () => undefined,
      }),
    ).toThrow("Cross-tenant alert threshold must be a positive integer");

    expect(() =>
      createCrossTenantAccessMonitor({
        threshold: 1,
        windowMs: 0,
        onAlert: () => undefined,
      }),
    ).toThrow("Cross-tenant alert window must be a positive number");
  });
});
