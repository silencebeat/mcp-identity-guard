import { describe, expect, it } from "vitest";
import {
  allowRole,
  hasAllPermissions,
  hasAllRoles,
  hasAnyRole,
  hasPermission,
  hasRole,
  requirePermission,
} from "../src/rbac.js";
import type { Principal } from "../src/types.js";

const principal: Principal = {
  id: "user-1",
  tenantId: "tenant-a",
  roles: ["member", "billing-admin"],
  permissions: ["invoice:read", "invoice:update"],
};

describe("RBAC helpers", () => {
  it("checks an exact, case-sensitive role", () => {
    expect(hasRole(principal, "member")).toBe(true);
    expect(hasRole(principal, "Member")).toBe(false);
    expect(hasRole(principal, "admin")).toBe(false);
    expect(hasRole(principal, "")).toBe(false);
    expect(hasRole(principal, "   ")).toBe(false);
  });

  it("checks whether any requested role is present", () => {
    expect(hasAnyRole(principal, ["admin", "billing-admin"])).toBe(true);
    expect(hasAnyRole(principal, ["admin", "owner"])).toBe(false);
    expect(hasAnyRole(principal, [])).toBe(false);
    expect(hasAnyRole(principal, ["", "billing-admin"])).toBe(false);
  });

  it("checks whether all requested roles are present", () => {
    expect(hasAllRoles(principal, ["member", "billing-admin"])).toBe(true);
    expect(hasAllRoles(principal, ["member", "owner"])).toBe(false);
    expect(hasAllRoles(principal, [])).toBe(false);
    expect(hasAllRoles(principal, ["member", " "])).toBe(false);
  });

  it("checks a permission", () => {
    expect(hasPermission(principal, "invoice:read")).toBe(true);
    expect(hasPermission(principal, "invoice:delete")).toBe(false);
    expect(hasPermission(principal, "")).toBe(false);
    expect(hasPermission(principal, "  ")).toBe(false);
  });

  it("requires all requested permissions", () => {
    expect(
      hasAllPermissions(principal, ["invoice:read", "invoice:update"]),
    ).toBe(true);
    expect(
      hasAllPermissions(principal, ["invoice:read", "invoice:delete"]),
    ).toBe(false);
    expect(hasAllPermissions(principal, [])).toBe(false);
    expect(hasAllPermissions(principal, ["invoice:read", ""])).toBe(false);
  });

  it("creates a predicate that accepts any matching role", () => {
    expect(allowRole("admin", "billing-admin")(principal)).toBe(true);
    expect(allowRole("admin", "owner")(principal)).toBe(false);
    expect(allowRole()(principal)).toBe(false);
    expect(allowRole("", "billing-admin")(principal)).toBe(false);
  });

  it("creates a predicate that requires every permission", () => {
    expect(requirePermission("invoice:read")(principal)).toBe(true);
    expect(
      requirePermission("invoice:read", "invoice:delete")(principal),
    ).toBe(false);
    expect(requirePermission()(principal)).toBe(false);
    expect(requirePermission("invoice:read", " ")(principal)).toBe(false);
  });
});
