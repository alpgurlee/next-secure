/**
 * Rate Limiting Middleware for Next.js App Router
 *
 * @example
 * ```typescript
 * // Basic usage
 * import { withRateLimit } from 'next-secure/rate-limit'
 *
 * export const GET = withRateLimit(
 *   async (req) => Response.json({ data: [] }),
 *   { limit: 100, window: '15m' }
 * )
 *
 * // With custom identifier
 * export const GET = withRateLimit(handler, {
 *   limit: 100,
 *   window: '15m',
 *   identifier: (req) => req.headers.get('x-api-key') ?? 'anonymous'
 * })
 *
 * // With Redis store
 * import { createRedisStore } from 'next-secure/rate-limit'
 *
 * const store = createRedisStore({ client: redis })
 *
 * export const GET = withRateLimit(handler, {
 *   limit: 100,
 *   window: '15m',
 *   store
 * })
 * ```
 */

import type { Duration, NextRequest, RateLimitInfo, SecureContext } from '../../core/types'
import { RateLimitError } from '../../core/errors'
import { parseDuration, getWindowStart } from '../../utils/time'
import { getClientIp } from '../../utils/ip'
import type { RateLimitConfig, RateLimitStore, RateLimitAlgorithmImpl } from './types'
import { MemoryStore } from './stores/memory'
import { SlidingWindowAlgorithm } from './algorithms/sliding-window'
import { FixedWindowAlgorithm } from './algorithms/fixed-window'
import { TokenBucketAlgorithm } from './algorithms/token-bucket'

/**
 * Default configuration values
 */
const DEFAULT_CONFIG: Partial<RateLimitConfig> = {
  algorithm: 'sliding-window',
  identifier: 'ip',
  headers: true,
  prefix: 'rl',
  message: 'Too Many Requests',
  statusCode: 429,
  debug: false,
}

/**
 * Global default store (shared across handlers)
 */
let defaultStore: RateLimitStore | null = null

/**
 * Get or create the default memory store
 */
function getDefaultStore(): RateLimitStore {
  if (!defaultStore) {
    defaultStore = new MemoryStore()
  }
  return defaultStore
}

/**
 * Get algorithm instance by name
 */
function getAlgorithm(name: RateLimitConfig['algorithm']): RateLimitAlgorithmImpl {
  switch (name) {
    case 'fixed-window':
      return new FixedWindowAlgorithm()
    case 'token-bucket':
      return new TokenBucketAlgorithm()
    case 'sliding-window':
    default:
      return new SlidingWindowAlgorithm()
  }
}

/**
 * Buckets of checkRateLimit, which has no limiter to keep them between calls
 */
const sharedTokenBucket = new TokenBucketAlgorithm()

/**
 * Create rate limit headers
 */
function createRateLimitHeaders(info: RateLimitInfo): Headers {
  const headers = new Headers()

  headers.set('X-RateLimit-Limit', String(info.limit))
  headers.set('X-RateLimit-Remaining', String(info.remaining))
  headers.set('X-RateLimit-Reset', String(info.reset))

  if (info.limited && info.retryAfter) {
    headers.set('Retry-After', String(info.retryAfter))
  }

  return headers
}

/**
 * Copy of a response with the rate limit headers. A redirect has headers that cannot be changed
 */
function addRateLimitHeaders(response: Response, info: RateLimitInfo): Response {
  const headers = new Headers(response.headers)
  mergeHeaders(headers, createRateLimitHeaders(info))
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  })
}

/**
 * Merge headers from multiple sources
 */
function mergeHeaders(target: Headers, source: Headers): void {
  source.forEach((value, key) => {
    target.set(key, value)
  })
}

/**
 * Get client identifier from request
 */
async function getIdentifier(
  request: NextRequest,
  identifier: RateLimitConfig['identifier'],
  prefix: string,
  context?: SecureContext
): Promise<string> {
  if (typeof identifier === 'function') {
    const id = await identifier(request)
    return `${prefix}:custom:${id}`
  }

  if (identifier === 'user') {
    // Requires auth middleware to have run first
    const userId = context?.user
      ? (context.user as { id?: string }).id ?? 'anonymous'
      : 'anonymous'
    return `${prefix}:user:${userId}`
  }

  // Default: IP-based
  const ip = getClientIp(request)
  return `${prefix}:ip:${ip}`
}

/**
 * Rate limiting middleware wrapper
 *
 * @example
 * ```typescript
 * // Simple usage
 * export const GET = withRateLimit(
 *   async (req) => Response.json({ ok: true }),
 *   { limit: 100, window: '15m' }
 * )
 *
 * // With all options
 * export const POST = withRateLimit(
 *   async (req, ctx) => {
 *     // ctx.rateLimit contains info
 *     return Response.json({ remaining: ctx.rateLimit?.remaining })
 *   },
 *   {
 *     limit: 10,
 *     window: '1m',
 *     algorithm: 'sliding-window',
 *     identifier: 'ip',
 *     headers: true,
 *     onLimit: (req, info) => new Response(
 *       JSON.stringify({ error: 'Slow down!' }),
 *       { status: 429 }
 *     ),
 *     skip: (req) => req.headers.get('x-bypass') === 'secret'
 *   }
 * )
 * ```
 */
export function withRateLimit<TUser = unknown>(
  handler: (
    request: NextRequest,
    context: SecureContext<TUser> & { rateLimit?: RateLimitInfo }
  ) => Promise<Response> | Response,
  config: RateLimitConfig
): (request: NextRequest, context?: unknown) => Promise<Response>
export function withRateLimit<TUser, TContext>(
  handler: (
    request: NextRequest,
    context: TContext & SecureContext<TUser> & { rateLimit?: RateLimitInfo }
  ) => Promise<Response> | Response,
  config: RateLimitConfig
): (request: NextRequest, context: TContext) => Promise<Response>
export function withRateLimit<TUser, TContext>(
  handler: (
    request: NextRequest,
    context: TContext & SecureContext<TUser> & { rateLimit?: RateLimitInfo }
  ) => Promise<Response> | Response,
  config: RateLimitConfig
): (request: NextRequest, context: TContext) => Promise<Response> {
  // Merge config with defaults
  const finalConfig: Required<RateLimitConfig> = {
    ...DEFAULT_CONFIG,
    ...config,
    store: config.store ?? getDefaultStore(),
  } as Required<RateLimitConfig>

  // Parse window duration once
  const windowMs = parseDuration(finalConfig.window)

  // Get algorithm once
  const algorithm = getAlgorithm(finalConfig.algorithm)

  // Debug logging
  const debug = finalConfig.debug
    ? (msg: string, data?: unknown) => {
        // eslint-disable-next-line no-console
        console.log(`[next-secure:rate-limit] ${msg}`, data ?? '')
      }
    : () => {}

  debug('Initialized', {
    limit: finalConfig.limit,
    window: finalConfig.window,
    algorithm: finalConfig.algorithm,
  })

  return async (request: NextRequest, context?: TContext): Promise<Response> => {
    const ctx = {
      user: null,
      requestId: crypto.randomUUID(),
      ip: getClientIp(request),
      userAgent: request.headers.get('user-agent') ?? '',
      startTime: Date.now(),
      metadata: {},
      ...context,
    } as unknown as TContext & SecureContext<TUser> & { rateLimit?: RateLimitInfo }

    let info: RateLimitInfo | undefined
    try {
      const shouldSkip = finalConfig.skip ? await finalConfig.skip(request) : false
      if (!shouldSkip) {
        const key = await getIdentifier(request, finalConfig.identifier, finalConfig.prefix, ctx)
        debug('Rate limit key', key)
        info = await algorithm.check(finalConfig.store, key, finalConfig.limit, windowMs)
        debug('Rate limit info', info)
      }
    } catch (error) {
      // Fail open: a broken store must not block every request
      // eslint-disable-next-line no-console
      console.error('[next-secure:rate-limit] Error:', error)
    }

    // Skipped, or the limit could not be checked
    if (!info) {
      return handler(request, ctx)
    }

    ctx.rateLimit = info

    if (info.limited) {
      debug('Request rate limited')

      const response = finalConfig.onLimit
        ? await finalConfig.onLimit(request, info)
        : new RateLimitError({
            retryAfter: info.retryAfter ?? 60,
            resetAt: info.reset * 1000,
            message: finalConfig.message,
          }).toResponse()

      return finalConfig.headers ? addRateLimitHeaders(response, info) : response
    }

    const response = await handler(request, ctx)
    return finalConfig.headers ? addRateLimitHeaders(response, info) : response
  }
}

/**
 * Create a rate limiter instance for reuse
 *
 * @example
 * ```typescript
 * const apiLimiter = createRateLimiter({
 *   limit: 100,
 *   window: '15m'
 * })
 *
 * export const GET = apiLimiter(async (req) => Response.json({ ok: true }))
 * export const POST = apiLimiter(async (req) => Response.json({ ok: true }))
 * ```
 */
export function createRateLimiter(config: RateLimitConfig) {
  return <TUser = unknown>(
    handler: (
      request: NextRequest,
      context: SecureContext<TUser> & { rateLimit?: RateLimitInfo }
    ) => Promise<Response> | Response
  ) => withRateLimit<TUser>(handler, config)
}

/**
 * Check rate limit without wrapping a handler
 * Useful for checking rate limit in existing code
 *
 * @example
 * ```typescript
 * export async function GET(req: NextRequest) {
 *   const result = await checkRateLimit(req, {
 *     limit: 100,
 *     window: '15m'
 *   })
 *
 *   if (!result.success) {
 *     return result.response
 *   }
 *
 *   // Continue with normal logic
 *   return Response.json({ ok: true })
 * }
 * ```
 */
export async function checkRateLimit(
  request: NextRequest,
  config: RateLimitConfig
): Promise<{
  success: boolean
  info: RateLimitInfo
  response?: Response
  headers: Headers
}> {
  const finalConfig = {
    ...DEFAULT_CONFIG,
    ...config,
    store: config.store ?? getDefaultStore(),
  } as Required<RateLimitConfig>

  const windowMs = parseDuration(finalConfig.window)
  const isTokenBucket = finalConfig.algorithm === 'token-bucket'
  const algorithm = isTokenBucket ? sharedTokenBucket : getAlgorithm(finalConfig.algorithm)

  // Check if should skip
  if (finalConfig.skip) {
    const shouldSkip = await finalConfig.skip(request)
    if (shouldSkip) {
      const info: RateLimitInfo = {
        limit: finalConfig.limit,
        remaining: finalConfig.limit,
        reset: Math.floor(Date.now() / 1000) + Math.floor(windowMs / 1000),
        limited: false,
      }
      return { success: true, info, headers: new Headers() }
    }
  }

  const client = await getIdentifier(request, finalConfig.identifier, finalConfig.prefix)
  const key = isTokenBucket ? `${client}:${finalConfig.limit}:${windowMs}` : client
  const info = await algorithm.check(finalConfig.store, key, finalConfig.limit, windowMs)
  const headers = finalConfig.headers ? createRateLimitHeaders(info) : new Headers()

  if (info.limited) {
    let response: Response

    if (finalConfig.onLimit) {
      response = await finalConfig.onLimit(request, info)
    } else {
      const error = new RateLimitError({
        retryAfter: info.retryAfter ?? 60,
        resetAt: info.reset * 1000,
        message: finalConfig.message,
      })
      response = error.toResponse()
    }

    if (finalConfig.headers) {
      response = addRateLimitHeaders(response, info)
    }

    return { success: false, info, response, headers }
  }

  return { success: true, info, headers }
}

/**
 * Reset rate limit for a specific key
 *
 * Redis and Upstash stores need the `window` of the limiter to find its counters.
 *
 * @example
 * ```typescript
 * await resetRateLimit('ip', '192.168.1.1')
 * await resetRateLimit('user', 'user-123', { store: redisStore, window: '15m' })
 * ```
 */
export async function resetRateLimit(
  type: 'ip' | 'user' | 'custom',
  identifier: string,
  options: { store?: RateLimitStore; prefix?: string; window?: Duration | string } = {}
): Promise<void> {
  const store = options.store ?? getDefaultStore()
  const key = `${options.prefix ?? 'rl'}:${type}:${identifier}`

  await store.reset(key)
  if (options.window) {
    const windowMs = parseDuration(options.window)
    const start = getWindowStart(windowMs)
    await store.reset(`${key}:${start}`)
    await store.reset(`${key}:${start - windowMs}`)
  }
}

/**
 * Get the request count of the current window (without incrementing)
 *
 * Pass the same `window` as the limiter. Token bucket limiters keep their own state.
 */
export async function getRateLimitStatus(
  type: 'ip' | 'user' | 'custom',
  identifier: string,
  options: { store?: RateLimitStore; prefix?: string; window?: Duration | string } = {}
): Promise<{ count: number; reset: number } | null> {
  const store = options.store ?? getDefaultStore()
  const key = `${options.prefix ?? 'rl'}:${type}:${identifier}`

  return store.get(options.window ? `${key}:${getWindowStart(parseDuration(options.window))}` : key)
}

/**
 * Clear all rate limits (useful for testing)
 */
export function clearAllRateLimits(): void {
  sharedTokenBucket.clear()
  if (defaultStore && 'clear' in defaultStore) {
    (defaultStore as MemoryStore).clear()
  }
}
