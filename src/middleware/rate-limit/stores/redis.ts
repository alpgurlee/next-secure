/**
 * Redis Rate Limit Store
 *
 * Production-ready store for distributed rate limiting using Redis.
 *
 * Supports:
 * - ioredis
 * - node-redis
 * - Any Redis client with compatible API
 *
 * @example
 * ```typescript
 * import Redis from 'ioredis'
 * import { createRedisStore } from 'next-secure/rate-limit'
 *
 * const redis = new Redis(process.env.REDIS_URL)
 * const store = createRedisStore({ client: redis })
 *
 * export const GET = withRateLimit(handler, {
 *   limit: 100,
 *   window: '15m',
 *   store
 * })
 * ```
 */

import type { RateLimitStore, RedisStoreOptions } from '../types'
import { msToSeconds } from '../../../utils/time'

/**
 * Minimal Redis client interface
 * Supports both ioredis and node-redis
 */
interface RedisClient {
  get(key: string): Promise<string | null>
  set(key: string, value: string, ...args: unknown[]): Promise<unknown>
  incr(key: string): Promise<number>
  expire(key: string, seconds: number): Promise<unknown>
  del(key: string | string[]): Promise<unknown>
  eval(script: string, numKeys: number, ...args: unknown[]): Promise<unknown>
  ping?(): Promise<string>
  quit?(): Promise<unknown>
}

/**
 * Lua script for atomic increment with expiry
 * The key already contains the window (see MemoryStore.increment)
 */
const INCREMENT_SCRIPT = `
local count = redis.call("INCR", KEYS[1])
if count == 1 then
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
return count
`

/**
 * Redis store for distributed rate limiting
 *
 * Features:
 * - Atomic operations using Lua scripts
 * - Automatic key expiration
 * - Compatible with ioredis and node-redis
 * - Cluster-ready
 */
export class RedisStore implements RateLimitStore {
  public readonly name = 'redis'

  private readonly client: RedisClient
  private readonly prefix: string

  constructor(options: RedisStoreOptions) {
    this.client = options.client as RedisClient
    this.prefix = options.prefix ?? 'next-secure:rl'
  }

  /**
   * Increment the counter for a key
   */
  async increment(
    key: string,
    windowMs: number
  ): Promise<{ count: number; reset: number }> {
    const fullKey = `${this.prefix}:${key}`
    const reset = msToSeconds(Date.now() + windowMs)

    try {
      const count = (await this.client.eval(INCREMENT_SCRIPT, 1, fullKey, String(windowMs))) as number
      return { count, reset }
    } catch {
      // Lua not available, or a client with another eval signature (node-redis)
      const count = await this.client.incr(fullKey)
      if (count === 1) {
        await this.client.expire(fullKey, Math.ceil(windowMs / 1000))
      }
      return { count, reset }
    }
  }

  /**
   * Get the current count for a key
   */
  async get(key: string): Promise<{ count: number; reset: number } | null> {
    const value = await this.client.get(`${this.prefix}:${key}`)
    const count = parseInt(value ?? '', 10)
    if (isNaN(count)) return null

    return {
      count,
      reset: msToSeconds(Date.now()) + 60, // Estimate 1 minute
    }
  }

  /**
   * Reset the counter for a key
   */
  async reset(key: string): Promise<void> {
    const fullKey = `${this.prefix}:${key}`

    // Delete all keys matching the pattern
    // Note: This is a simple implementation. For production,
    // consider using SCAN to avoid blocking
    await this.client.del(fullKey)
  }

  /**
   * Check if Redis is healthy
   */
  async isHealthy(): Promise<boolean> {
    try {
      if (this.client.ping) {
        const result = await this.client.ping()
        return result === 'PONG'
      }
      return true
    } catch {
      return false
    }
  }

  /**
   * Close Redis connection
   */
  async close(): Promise<void> {
    if (this.client.quit) {
      await this.client.quit()
    }
  }
}

/**
 * Create a Redis store
 *
 * @example
 * ```typescript
 * import Redis from 'ioredis'
 * import { createRedisStore } from 'next-secure/rate-limit'
 *
 * const redis = new Redis({
 *   host: 'localhost',
 *   port: 6379,
 *   password: 'your-password'
 * })
 *
 * const store = createRedisStore({ client: redis })
 * ```
 */
export function createRedisStore(options: RedisStoreOptions): RedisStore {
  return new RedisStore(options)
}

/**
 * Create a Redis store from URL
 *
 * @example
 * ```typescript
 * import Redis from 'ioredis'
 * import { createRedisStoreFromUrl } from 'next-secure/rate-limit'
 *
 * const store = createRedisStoreFromUrl(
 *   'redis://localhost:6379',
 *   Redis // Pass the Redis constructor
 * )
 * ```
 */
export function createRedisStoreFromUrl(
  url: string,
  RedisConstructor: new (url: string) => RedisClient,
  options?: { prefix?: string }
): RedisStore {
  const client = new RedisConstructor(url)
  return new RedisStore({
    client,
    prefix: options?.prefix,
  })
}
