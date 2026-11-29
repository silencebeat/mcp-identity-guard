import { describe, expect, it } from "vitest";
import {
  allResourceChecks,
  isResourceOwner,
  sameTenant,
} from "../src/resource-policy.js";
import type { Principal } from "../src/types.js";

const principal: Principal = {
  id: "user-1",
  tenantId: "tenant-a",
  roles: ["member"],
  permissions: ["invoice:read"],
};

const invoice = {
  id: "invoice-1",
  tenant: { id: "tenant-a" },
  createdBy: { userId: "user-1" },
  total: 150,
};

describe("resource policy helpers", () => {
  it("allows a resource from the principal's tenant", () => {
    const check = sameTenant((resource: typeof invoice) => resource.tenant.id);

    expect(check(principal, invoice)).toBe(true);
  });

  it("denies a resource from another tenant", () => {
    const check = sameTenant((resource: typeof invoice) => resource.tenant.id);

    expect(
      check(principal, {
        ...invoice,
        tenant: { id: "tenant-b" },
      }),
    ).toBe(false);
  });

  it("denies malformed tenant identifiers and accessor failures", () => {
    const malformed = sameTenant(
      (resource: { tenantId?: string }) => resource.tenantId as string,
    );
    const throwing = sameTenant((_resource: { tenantId: string }) => {
      throw new Error("resource accessor failed");
    });

    expect(malformed(principal, {})).toBe(false);
    expect(throwing(principal, { tenantId: "tenant-a" })).toBe(false);
  });

  it("denies empty tenant identifiers", () => {
    const check = sameTenant((resource: { tenantId: string }) => resource.tenantId);

    expect(check(principal, { tenantId: "" })).toBe(false);
    expect(
      check({ ...principal, tenantId: "" }, { tenantId: "tenant-a" }),
    ).toBe(false);
  });

  it("allows the resource owner", () => {
    const check = isResourceOwner(
      (resource: typeof invoice) => resource.createdBy.userId,
    );

    expect(check(principal, invoice)).toBe(true);
  });

  it("denies a resource owned by another user", () => {
    const check = isResourceOwner(
      (resource: typeof invoice) => resource.createdBy.userId,
    );

    expect(
      check(principal, {
        ...invoice,
        createdBy: { userId: "user-2" },
      }),
    ).toBe(false);
  });

  it("denies malformed owner identifiers and accessor failures", () => {
    const malformed = isResourceOwner(
      (resource: { ownerId?: string }) => resource.ownerId as string,
    );
    const throwing = isResourceOwner((_resource: { ownerId: string }) => {
      throw new Error("owner accessor failed");
    });

    expect(malformed(principal, {})).toBe(false);
    expect(throwing(principal, { ownerId: "user-1" })).toBe(false);
  });

  it("denies empty owner identifiers", () => {
    const check = isResourceOwner(
      (resource: { ownerId: string }) => resource.ownerId,
    );

    expect(check(principal, { ownerId: "" })).toBe(false);
    expect(
      check({ ...principal, id: "" }, { ownerId: "user-1" }),
    ).toBe(false);
  });

  it("requires every resource check to pass", () => {
    const check = allResourceChecks(
      sameTenant((resource: typeof invoice) => resource.tenant.id),
      isResourceOwner((resource: typeof invoice) => resource.createdBy.userId),
    );

    expect(check(principal, invoice)).toBe(true);
    expect(
      check(principal, {
        ...invoice,
        createdBy: { userId: "user-2" },
      }),
    ).toBe(false);
  });

  it("denies when a composed resource check throws", () => {
    const check = allResourceChecks<typeof invoice>(
      () => {
        throw new Error("check failed");
      },
    );

    expect(check(principal, invoice)).toBe(false);
  });

  it("denies when no resource checks are configured", () => {
    const check = allResourceChecks<typeof invoice>();

    expect(check(principal, invoice)).toBe(false);
  });
});
