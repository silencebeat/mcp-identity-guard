export interface CrossTenantStorageInput {
  readonly principalId: string;
  readonly tenantId: string;
  readonly action: string;
  readonly occurredAt: number;
  readonly windowMs: number;
  readonly threshold: number;
}

export interface CrossTenantStorageResult {
  readonly count: number;
  readonly windowStartedAt: number;
  readonly actions: readonly string[];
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

    const shouldAlert =
      state.timestamps.length >= input.threshold && !state.alerted;
    if (shouldAlert) state.alerted = true;
    this.windows.set(key, state);

    return {
      count: state.timestamps.length,
      windowStartedAt: Math.min(...state.timestamps),
      actions: [...state.actions].sort(),
      shouldAlert,
    };
  }
}
