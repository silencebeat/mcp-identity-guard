export interface CrossTenantStorageInput {
  readonly principalId: string;
  readonly tenantId: string;
  readonly action: string;
  readonly occurredAt: number;
  readonly windowMs: number;
}

export interface CrossTenantStorageResult {
  readonly count: number;
  readonly windowStartedAt: number;
  readonly actions: readonly string[];
  /** True only for the first threshold crossing in the active window. */
  readonly shouldAlert: boolean;
}

/** Storage contract shared by local-memory and distributed implementations. */
export interface CrossTenantStorage {
  record(input: CrossTenantStorageInput): Promise<CrossTenantStorageResult>;
}

/** Process-local storage intended for development, tests, and single instances. */
export class MemoryCrossTenantStorage implements CrossTenantStorage {
  private readonly windows = new Map<
    string,
    { timestamps: number[]; actions: Set<string>; alerted: boolean }
  >();

  async record(input: CrossTenantStorageInput): Promise<CrossTenantStorageResult> {
    const key = JSON.stringify([input.principalId, input.tenantId]);
    const cutoff = input.occurredAt - input.windowMs;
    const state = this.windows.get(key) ?? {
      timestamps: [],
      actions: new Set<string>(),
      alerted: false,
    };

    state.timestamps = state.timestamps.filter(
      (timestamp) => timestamp >= cutoff && timestamp <= input.occurredAt,
    );

    if (state.timestamps.length === 0) {
      state.actions.clear();
      state.alerted = false;
    }

    state.timestamps.push(input.occurredAt);
    state.actions.add(input.action);
    this.windows.set(key, state);

    const shouldAlert = !state.alerted && state.timestamps.length > 0;
    // Threshold is applied by the monitor; this provisional flag is updated
    // through markAlerted after threshold is reached.
    return {
      count: state.timestamps.length,
      windowStartedAt: Math.min(...state.timestamps),
      actions: [...state.actions].sort(),
      shouldAlert,
    };
  }

  async markAlerted(principalId: string, tenantId: string): Promise<void> {
    const state = this.windows.get(JSON.stringify([principalId, tenantId]));
    if (state) state.alerted = true;
  }
}
