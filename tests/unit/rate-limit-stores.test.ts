import { describe, it, expect, vi, afterEach } from 'vitest'
import {
  withRateLimit,
  resetRateLimit,
  getRateLimitStatus,
  createRedisStore,
  createUpstashStore,
  MemoryStore,
} from '../../src/middleware/rate-limit'
import type { RateLimitStore } from '../../src/middleware/rate-limit'
import type { NextRequest } from '../../src/core/types'

const request = (headers: Record<string, string> = { 'x-forwarded-for': '1.2.3.4' }) =>
  new Request('http://localhost/api', { headers }) as unknown as NextRequest

const countAllowed = async (
  config: Partial<Parameters<typeof withRateLimit>[1]>,
  makeRequest: (i: number) => NextRequest = () => request()
) => {
  const handler = withRateLimit(() => new Response('ok'), { limit: 5, window: '1h', ...config })
  let allowed = 0
  for (let i = 0; i < 20; i++) {
    if ((await handler(makeRequest(i))).status === 200) allowed++
  }
  return allowed
}

const memory = () => new MemoryStore({ cleanupInterval: 0 })

function fakeRedis({ scripts }: { scripts: boolean }) {
  const data = new Map<string, number>()
  const incr = (key: string) => {
    data.set(key, (data.get(key) ?? 0) + 1)
    return data.get(key)!
  }
  return {
    get: async (key: string) => (data.has(key) ? String(data.get(key)) : null),
    set: async () => 'OK',
    incr: async (key: string) => incr(key),
    expire: async () => 1,
    del: async (key: string) => data.delete(key),
    // The Redis EVAL command, not JavaScript eval
    eval: async (_script: string, _keys: number, key: string) => {
      if (!scripts) throw new Error('scripts disabled')
      return incr(key)
    },
  }
}

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

describe('distributed stores enforce the limit', () => {
  it.each(['sliding-window', 'fixed-window'] as const)('Redis, %s', async (algorithm) => {
    const store = createRedisStore({ client: fakeRedis({ scripts: true }) })
    expect(await countAllowed({ store, algorithm })).toBe(5)
  })

  it('Redis without script support', async () => {
    const store = createRedisStore({ client: fakeRedis({ scripts: false }) })
    expect(await countAllowed({ store })).toBe(5)
  })

  it.each(['sliding-window', 'fixed-window'] as const)('Upstash, %s', async (algorithm) => {
    const data = new Map<string, number>()
    const run = ([command, key]: string[]) => {
      if (command === 'INCR') data.set(key, (data.get(key) ?? 0) + 1)
      if (command === 'GET') return data.has(key) ? String(data.get(key)) : null
      return command === 'INCR' ? data.get(key) : 1
    }
    vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
      const body = JSON.parse(init.body as string)
      return Response.json(
        url.endsWith('/pipeline') ? body.map((c: string[]) => ({ result: run(c) })) : { result: run(body) }
      )
    })
    const store = createUpstashStore({ url: 'https://upstash.test', token: 't' })
    expect(await countAllowed({ store, algorithm })).toBe(5)
  })
})

describe('sliding window', () => {
  it('counts the previous window until the current one ends', async () => {
    vi.useFakeTimers()
    const start = Math.floor(Date.now() / 60_000) * 60_000 + 60_000
    const store = memory()
    vi.setSystemTime(start + 1000)
    expect(await countAllowed({ store, window: '1m' })).toBe(5)
    vi.setSystemTime(start + 61_500)
    expect(await countAllowed({ store, window: '1m' })).toBeLessThanOrEqual(1)
  })

  it('does not let concurrent requests exceed the limit', async () => {
    const handler = withRateLimit(() => new Response('ok'), { limit: 5, window: '1h', store: memory() })
    const responses = await Promise.all(Array.from({ length: 20 }, () => handler(request())))
    expect(responses.filter((r) => r.status === 200)).toHaveLength(5)
  })
})

describe('handler and context', () => {
  it('runs a failing handler once and passes the error on', async () => {
    const handler = vi.fn(async () => {
      throw new Error('db down')
    })
    await expect(withRateLimit(handler, { limit: 5, window: '1h', store: memory() })(request())).rejects.toThrow('db down')
    expect(handler).toHaveBeenCalledTimes(1)
  })

  it('lets the request through when the store fails', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const broken = { get: async () => { throw new Error('offline') } } as unknown as RateLimitStore
    const handler = vi.fn(async () => new Response('ok'))
    expect((await withRateLimit(handler, { limit: 1, window: '1h', store: broken })(request())).status).toBe(200)
    expect(handler).toHaveBeenCalledTimes(1)
  })

  it('keeps the route context and fills in the request details', async () => {
    const params = Promise.resolve({ id: '42' })
    const handler = vi.fn(async () => new Response('ok'))
    await withRateLimit(handler, { limit: 5, window: '1h', store: memory() })(request(), { params })
    expect(handler.mock.calls[0]).toEqual([
      expect.anything(),
      expect.objectContaining({ params, ip: '1.2.3.4', requestId: expect.any(String), rateLimit: expect.any(Object) }),
    ])
  })
})

describe('resetRateLimit and getRateLimitStatus', () => {
  it('reports and clears the current window', async () => {
    const store = memory()
    await countAllowed({ store })
    expect(await getRateLimitStatus('ip', '1.2.3.4', { store, window: '1h' })).toMatchObject({ count: 5 })
    await resetRateLimit('ip', '1.2.3.4', { store })
    expect(await countAllowed({ store })).toBe(5)
  })

  it('clears a distributed store when the window is given', async () => {
    const store = createRedisStore({ client: fakeRedis({ scripts: true }) })
    await countAllowed({ store })
    await resetRateLimit('ip', '1.2.3.4', { store, window: '1h' })
    expect(await countAllowed({ store })).toBe(5)
  })
})

describe('client address', () => {
  it('ignores a cf-connecting-ip header sent by the client itself', async () => {
    const spoofed = (i: number) =>
      request({ 'x-forwarded-for': '1.2.3.4', 'x-real-ip': '1.2.3.4', 'cf-connecting-ip': `9.9.9.${i}` })
    expect(await countAllowed({ store: memory() }, spoofed)).toBe(5)
  })
})
