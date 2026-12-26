import { describe, it, expect, vi, afterEach } from 'vitest'
import { NextRequest } from 'next/server'
import {
  withAuditLog,
  redactObject,
  MemoryStore,
  ConsoleStore,
  createExternalStore,
  createDatadogStore,
} from '../../../src/middleware/audit'
import type { AuditConfig, RequestLogEntry } from '../../../src/middleware/audit'

const log = async (config: AuditConfig, url = 'http://localhost/api') =>
  withAuditLog(() => new Response('ok'), config)(new NextRequest(url))

const capture = async (url: string, config: Partial<AuditConfig> = {}) => {
  let entry: RequestLogEntry | undefined
  await log({ ...config, store: { write: async (e) => { entry = e as RequestLogEntry } } }, url)
  return entry!
}

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('withAuditLog', () => {
  it('keeps the timestamp a Date', async () => {
    expect((await capture('http://localhost/api')).timestamp).toBeInstanceOf(Date)
  })

  it('writes to console and expiring memory stores', async () => {
    const onError = vi.fn()
    const lines = [vi.spyOn(console, 'log'), vi.spyOn(console, 'info')].map((s) => s.mockImplementation(() => {}))
    await log({ store: new ConsoleStore({ colorize: false }), onError })
    const memory = new MemoryStore({ ttl: 60_000 })
    await log({ store: memory, onError })
    expect(onError).not.toHaveBeenCalled()
    expect(lines.some((l) => l.mock.calls.length > 0)).toBe(true)
    expect(memory.size()).toBe(1)
  })

  it('delivers entries to an external endpoint', async () => {
    const fetch = vi.fn(async () => new Response('{}'))
    vi.stubGlobal('fetch', fetch)
    const store = createExternalStore({ endpoint: 'https://logs.test', retryAttempts: 1 })
    await log({ store })
    await store.close()
    const [, init] = fetch.mock.calls[0] as unknown as [string, RequestInit]
    expect(JSON.parse(init.body as string).logs[0].timestamp).toMatch(/^\d{4}-/)
  })

  it('sends Datadog a list of logs with service and tags', async () => {
    const fetch = vi.fn(async () => new Response('{}'))
    vi.stubGlobal('fetch', fetch)
    const store = createDatadogStore({ apiKey: 'k', service: 'my-api', environment: 'production', tags: ['team:a'] })
    await log({ store })
    await store.close()
    const [, init] = fetch.mock.calls[0] as unknown as [string, RequestInit]
    expect(JSON.parse(init.body as string)).toEqual([
      expect.objectContaining({ service: 'my-api', ddtags: 'env:production,team:a', message: expect.any(String) }),
    ])
  })

  it('does not write secrets or personal data from the URL', async () => {
    const { request } = await capture('http://localhost/api?token=SECRET1&api_key=SECRET2&email=SECRET3&page=2')
    expect(JSON.stringify(request)).not.toContain('SECRET')
    expect(request.url).toContain('page=2')
    const hidden = await capture('http://localhost/api?page=2', { include: { query: false } })
    expect(hidden.request.url).toBe('http://localhost/api')
  })
})

describe('redactObject', () => {
  it('redacts numbers in sensitive fields only', () => {
    const result = redactObject({ pin: 1234, count: 7 }, { fields: ['pin'], mode: 'remove' })
    expect(result).toEqual({ pin: '[REDACTED]', count: 7 })
  })
})
