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

/**
 * Data-minimized alert emitted after repeated cross-tenant denials.
 * The target tenant ID and all resource identifiers/content are excluded.
 */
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
  /** Number of confirmed denials required to trigger an alert. */
  readonly threshold: number;
  /** Rolling detection window in milliseconds. */
  readonly windowMs: number;
  readonly onAlert: (
    alert: CrossTenantSecurityAlert,
  ) => void | Promise<void>;
}

interface PrincipalWindow {
  timestamps: number[];
  actions: Set<string>;
  alerted: boolean;
}

/**
 * Detects repeated cross-tenant denials in a rolling, in-memory time window.
 *
 * Events are grouped by authenticated principal ID and their trusted tenant ID.
 * This monitor is process-local; distributed deployments should use a shared
 * event store or centralized stream processor for cross-instance aggregation.
 */
export class CrossTenantAccessMonitor {
  private readonly windows = new Map<string, PrincipalWindow>();

  constructor(private readonly options: CrossTenantAccessMonitorOptions) {
    if (
      !Number.isSafeInteger(options.threshold) ||
      options.threshold < 1
    ) {
      throw new Error("Cross-tenant alert threshold must be a positive integer");
    }

    if (!Number.isFinite(options.windowMs) || options.windowMs <= 0) {
      throw new Error("Cross-tenant alert window must be a positive number");
    }

    if (typeof options.onAlert !== "function") {
      throw new Error("Cross-tenant alert callback is required");
    }
  }

  /**
   * Records a confirmed cross-tenant denial.
   *
   * Same-tenant events, malformed identifiers, and invalid timestamps are
   * ignored. Alert callback failures are swallowed and never change the
   * application's authorization outcome.
   */
  async record(denial: CrossTenantDenial): Promise<void> {
    const {
      principalId,
      tenantId,
      resourceTenantId,
      action,
    } = denial;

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

    // JSON tuple encoding avoids delimiter-based key collisions.
    const key = JSON.stringify([principalId, tenantId]);
    const cutoff = now - this.options.windowMs;
    const state = this.windows.get(key) ?? {
      timestamps: [],
      actions: new Set<string>(),
      alerted: false,
    };

    state.timestamps = state.timestamps.filter(
      (timestamp) => timestamp >= cutoff && timestamp <= now,
    );

    if (state.timestamps.length === 0) {
      state.actions.clear();
      state.alerted = false;
    }

    state.timestamps.push(now);
    state.actions.add(action);
    this.windows.set(key, state);

    if (state.timestamps.length < this.options.threshold) return;
    if (state.alerted) return;

    state.alerted = true;
    const alert: CrossTenantSecurityAlert = Object.freeze({
      type: "REPEATED_CROSS_TENANT_DENIALS",
      principalId,
      tenantId,
      denialCount: state.timestamps.length,
      threshold: this.options.threshold,
      windowMs: this.options.windowMs,
      actions: Object.freeze([...state.actions].sort()),
      windowStartedAt: new Date(Math.min(...state.timestamps)).toISOString(),
      detectedAt: new Date(now).toISOString(),
    });

    try {
      await this.options.onAlert(alert);
    } catch {
      // Alert delivery must not alter the authorization decision.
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
