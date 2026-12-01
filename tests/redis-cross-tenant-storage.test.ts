import { describe, expect, it, vi } from "vitest";
import { RedisCrossTenantStorage } from "../src/redis-cross-tenant-storage.js";
import type { RedisEvalClient } from "../src/redis-cross-tenant-storage.js";

describe("RedisCrossTenantStorage", () => {
  it("uses one atomic Redis script and maps its result", async () => {
    const evalMock = vi.fn().mockResolvedValue([
      5,
      1_000,
      1,
      "invoice%3Aread",
      "invoice%3Aupdate",
    ]);
    const client: RedisEvalClient = { eval: evalMock };
    const storage = new RedisCrossTenantStorage(client);

    await expect(
      storage.record({
        principalId: "user-1",
        tenantId: "tenant-a",
        action: "invoice:read",
        occurredAt: 5_000,
        windowMs: 60_000,
        threshold: 5,
      }),
    ).resolves.toEqual({
      count: 5,
      windowStartedAt: 1_000,
      actions: ["invoice:read", "invoice:update"],
      shouldAlert: true,
    });

    expect(evalMock).toHaveBeenCalledTimes(1);
    const [script, options] = evalMock.mock.calls[0] as [
      string,
      { keys: string[]; arguments: string[] },
    ];
    expect(script).toContain("redis.call('ZADD'");
    expect(script).toContain("redis.call('SET'");
    expect(options.keys).toHaveLength(3);
    expect(options.keys[0]).toContain(encodeURIComponent('["tenant-a","user-1"]'));
    expect(options.arguments).toEqual([
      "5000",
      "60000",
      "5",
      "invoice%3Aread",
      "120000",
      "60000",
    ]);
  });

  it("rejects malformed Redis responses", async () => {
    const client: RedisEvalClient = {
      eval: async () => "not-an-array",
    };
    const storage = new RedisCrossTenantStorage(client);

    await expect(
      storage.record({
        principalId: "user-1",
        tenantId: "tenant-a",
        action: "invoice:read",
        occurredAt: 5_000,
        windowMs: 60_000,
        threshold: 5,
      }),
    ).rejects.toThrow("Redis cross-tenant storage returned an invalid response");
  });

  it("validates key prefix and TTL multiplier", () => {
    const client: RedisEvalClient = { eval: async () => [] };

    expect(() =>
      new RedisCrossTenantStorage(client, { keyPrefix: " " }),
    ).toThrow("Redis key prefix must be a non-empty string");

    expect(() =>
      new RedisCrossTenantStorage(client, { ttlMultiplier: 0 }),
    ).toThrow("Redis TTL multiplier must be at least 1");
  });
});
