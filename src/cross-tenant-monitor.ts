import { MemoryCrossTenantStorage } from "./cross-tenant-storage.js";
import type { CrossTenantStorage } from "./cross-tenant-storage.js";

/**
 * Minimal input for a confirmed cross-tenant denial.
 *
 * Call this only after trusted application code has established that the
 * authenticated principal's tenant differs from the loaded resource tenant.
 * Resource identifiers and resource contents are intentionally not accepted.
 */
export interface CrossTenantDenial {
  readonly principalId: string;
  readonly tenantId: string;
  readonly resourceTenantId: string;
  readonly action: string;
  /** Unix timestamp in milliseconds. Defaults to the current time. */
  readonly occurredAt?: number;
}

/** Data-minimized alert; target tenant and resource data are excluded. */
export interface CrossTenantSecurityAlert {
  readonly type: "REPEATED_CROSS_TENANT_DENIALS";
  readonly principalId: string;
  readonly tenantId: string;
  readonly denialCount: number;
  readonly threshold: number;
  readonly windowMs: number;
  readonly actions: readonly string[];
  readonly windowStartedAt: string;
  readonly detectedAt: string;
}

export interface CrossTenantAccessMonitorOptions {
  readonly threshold: number;
  readonly windowMs: number;
  readonly onAlert: (
    alert: CrossTenantSecurityAlert,
  ) => void | Promise<void>;
  /** Defaults to process-local memory storage. */
  readonly storage?: CrossTenantStorage;
}

/**
 * Detects repeated confirmed cross-tenant denials.
 *
 * Use RedisCrossTenantStorage for atomic aggregation across application
 * instances. Monitoring/storage failures are swallowed and never change the
 * authorization outcome; applications should monitor their alert pipeline.
 */
export class CrossTenantAccessMonitor {
  private readonly storage: CrossTenantStorage;

  constructor(private readonly options: CrossTenantAccessMonitorOptions) {
    if (!Number.isSafeInteger(options.threshold) || options.threshold < 1) {
      throw new Error("Cross-tenant alert threshold must be a positive integer");
    }
    if (!Number.isFinite(options.windowMs) || options.windowMs <= 0) {
      throw new Error("Cross-tenant alert window must be a positive number");
    }
    if (typeof options.onAlert !== "function") {
      throw new Error("Cross-tenant alert callback is required");
    }

    this.storage = options.storage ?? new MemoryCrossTenantStorage();
  }

  async record(denial: CrossTenantDenial): Promise<void> {
    const { principalId, tenantId, resourceTenantId, action } = denial;

    if (
      !this.isNonEmpty(principalId) ||
      !this.isNonEmpty(tenantId) ||
      !this.isNonEmpty(resourceTenantId) ||
      !this.isNonEmpty(action) ||
      tenantId === resourceTenantId
    ) {
      return;
    }

    const now = denial.occurredAt ?? Date.now();
    if (!Number.isFinite(now) || now < 0) return;

    let result;
    try {
      result = await this.storage.record({
        principalId,
        tenantId,
        action,
        occurredAt: now,
        windowMs: this.options.windowMs,
        threshold: this.options.threshold,
      });
    } catch {
      // Monitoring must never change the authorization outcome.
      return;
    }

    if (!result.shouldAlert) return;

    const alert: CrossTenantSecurityAlert = Object.freeze({
      type: "REPEATED_CROSS_TENANT_DENIALS",
      principalId,
      tenantId,
      denialCount: result.count,
      threshold: this.options.threshold,
      windowMs: this.options.windowMs,
      actions: Object.freeze([...result.actions]),
      windowStartedAt: new Date(result.windowStartedAt).toISOString(),
      detectedAt: new Date(now).toISOString(),
    });

    try {
      await this.options.onAlert(alert);
    } catch {
      // Alert delivery must not alter authorization decisions.
    }
  }

  private isNonEmpty(value: unknown): value is string {
    return typeof value === "string" && value.trim().length > 0;
  }
}

export function createCrossTenantAccessMonitor(
  options: CrossTenantAccessMonitorOptions,
): CrossTenantAccessMonitor {
  return new CrossTenantAccessMonitor(options);
}
