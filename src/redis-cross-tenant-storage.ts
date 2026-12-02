import type {
  CrossTenantStorage,
  CrossTenantStorageInput,
  CrossTenantStorageResult,
} from "./cross-tenant-storage.js";

/**
 * Minimal node-redis v4/v5-compatible eval surface.
 * Pass an already-connected Redis client; no Redis package is bundled.
 */
export interface RedisEvalClient {
  eval(
    script: string,
    options: {
      readonly keys: string[];
      readonly arguments: string[];
    },
  ): Promise<unknown>;
}

export interface RedisCrossTenantStorageOptions {
  /** Namespace prefix to avoid collisions with other applications. */
  readonly keyPrefix?: string;
  /** Optional TTL multiplier for stale keys; defaults to 2. */
  readonly ttlMultiplier?: number;
}

/**
 * Redis-backed rolling-window storage.
 *
 * A single Lua script performs pruning, insertion, counting, action collection,
 * and alert deduplication atomically across all application instances.
 */
export class RedisCrossTenantStorage implements CrossTenantStorage {
  private readonly prefix: string;
  private readonly ttlMultiplier: number;

  constructor(
    private readonly client: RedisEvalClient,
    options: RedisCrossTenantStorageOptions = {},
  ) {
    this.prefix = options.keyPrefix ?? "mcp-identity-guard:cross-tenant";
    this.ttlMultiplier = options.ttlMultiplier ?? 2;

    if (this.prefix.trim().length === 0) {
      throw new Error("Redis key prefix must be a non-empty string");
    }
    if (!Number.isFinite(this.ttlMultiplier) || this.ttlMultiplier < 1) {
      throw new Error("Redis TTL multiplier must be at least 1");
    }
  }

  async record(input: CrossTenantStorageInput): Promise<CrossTenantStorageResult> {
    const identity = encodeURIComponent(
      JSON.stringify([input.tenantId, input.principalId]),
    );
    const baseKey = `${this.prefix}:${identity}`;
    const result = await this.client.eval(RECORD_DENIAL_SCRIPT, {
      keys: [
        `${baseKey}:events`,
        `${baseKey}:sequence`,
        `${baseKey}:alerted`,
      ],
      arguments: [
        String(input.occurredAt),
        String(input.windowMs),
        String(input.threshold),
        encodeURIComponent(input.action),
        String(Math.ceil(input.windowMs * this.ttlMultiplier)),
        String(input.windowMs),
      ],
    });

    if (!Array.isArray(result) || result.length < 3) {
      throw new Error("Redis cross-tenant storage returned an invalid response");
    }

    const count = Number(result[0]);
    const windowStartedAt = Number(result[1]);
    const shouldAlert = Number(result[2]) === 1;
    const actions = result.slice(3).map((value) =>
      decodeURIComponent(String(value)),
    );

    if (
      !Number.isSafeInteger(count) ||
      count < 1 ||
      !Number.isFinite(windowStartedAt)
    ) {
      throw new Error("Redis cross-tenant storage returned invalid counters");
    }

    return {
      count,
      windowStartedAt,
      actions: [...new Set(actions)].sort(),
      shouldAlert,
    };
  }
}

/**
 * KEYS: sorted events, sequence, alert-deduplication marker.
 * ARGV: now, window, threshold, encoded action, event TTL, alert TTL.
 *
 * Members contain only timestamp, unique sequence, and encoded action.
 * No resource identifier or target-tenant identifier is stored.
 */
const RECORD_DENIAL_SCRIPT = `
local events = KEYS[1]
local sequence = KEYS[2]
local alerted = KEYS[3]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local threshold = tonumber(ARGV[3])
local action = ARGV[4]
local ttl = tonumber(ARGV[5])
local alertTtl = tonumber(ARGV[6])
local cutoff = now - window

redis.call('ZREMRANGEBYSCORE', events, '-inf', '(' .. tostring(cutoff))
local currentCount = redis.call('ZCARD', events)

if currentCount == 0 then
  redis.call('DEL', alerted)
end

local seq = redis.call('INCR', sequence)
local member = tostring(now) .. '|' .. tostring(seq) .. '|' .. action
redis.call('ZADD', events, now, member)
redis.call('PEXPIRE', events, ttl)
redis.call('PEXPIRE', sequence, ttl)

local count = redis.call('ZCARD', events)
local entries = redis.call('ZRANGE', events, 0, -1)
local firstScore = redis.call('ZRANGE', events, 0, 0, 'WITHSCORES')
local startAt = now
if #firstScore >= 2 then
  startAt = tonumber(firstScore[2])
end

local uniqueActions = {}
local seen = {}
for _, entry in ipairs(entries) do
  local encodedAction = string.match(entry, '^%d+|%d+|(.+)$')
  if encodedAction and not seen[encodedAction] then
    seen[encodedAction] = true
    table.insert(uniqueActions, encodedAction)
  end
end
table.sort(uniqueActions)

local shouldAlert = 0
if count >= threshold and redis.call('EXISTS', alerted) == 0 then
  redis.call('SET', alerted, '1', 'PX', alertTtl)
  shouldAlert = 1
end

local response = { count, startAt, shouldAlert }
for _, item in ipairs(uniqueActions) do
  table.insert(response, item)
end
return response
`;
