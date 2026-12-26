import { describe, it, expect, vi, beforeEach } from 'vitest'
import { NextRequest } from 'next/server'
import {
  withIdempotency,
  withAPIProtection,
  withAPIProtectionPreset,
  withReplayPrevention,
  createVersionRouter,
  buildCanonicalString,
  generateSignature,
  generateSignatureHeaders,
  verifySignature,
  MemoryIdempotencyStore,
  MemoryNonceStore,
} from '../../../src/middleware/api'

const KEY = 'k'.repeat(32)
const URL_ = 'http://localhost/api/pay'

const post = (headers: Record<string, string> = {}, url = URL_, body: string = '{"amount":100}') =>
  new NextRequest(url, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body })

const now = () => String(Math.floor(Date.now() / 1000))

let store: MemoryIdempotencyStore
let nonces: MemoryNonceStore
beforeEach(() => {
  store = new MemoryIdempotencyStore({ autoCleanup: false })
  nonces = new MemoryNonceStore({ autoCleanup: false })
})

const charge = () =>
  vi.fn(async (req: NextRequest) => {
    await req.json()
    return Response.json({ id: Math.random() })
  })

describe('withIdempotency', () => {
  it('replays the response when the handler reads the body', async () => {
    const handler = charge()
    const wrapped = withIdempotency(handler, { store })
    const first = await wrapped(post({ 'idempotency-key': KEY }), {})
    const second = await wrapped(post({ 'idempotency-key': KEY }), {})
    expect(handler).toHaveBeenCalledTimes(1)
    expect(await second.json()).toEqual(await first.json())
  })

  it('runs concurrent requests with the same key once', async () => {
    const handler = charge()
    const wrapped = withIdempotency(handler, { store })
    await Promise.all([1, 2, 3].map(() => wrapped(post({ 'idempotency-key': KEY }), {})))
    expect(handler).toHaveBeenCalledTimes(1)
  })

  it('does not share a response between users', async () => {
    const handler = charge()
    const wrapped = withIdempotency(handler, { store })
    await wrapped(post({ 'idempotency-key': KEY }), { user: { id: 'a' } })
    await wrapped(post({ 'idempotency-key': KEY }), { user: { id: 'b' } })
    expect(handler).toHaveBeenCalledTimes(2)
  })

  it('separates requests by the scope option', async () => {
    const handler = charge()
    const wrapped = withIdempotency(handler, { store, scope: (req) => req.headers.get('x-tenant') ?? '' })
    await wrapped(post({ 'idempotency-key': KEY, 'x-tenant': 'a' }), {})
    await wrapped(post({ 'idempotency-key': KEY, 'x-tenant': 'b' }), {})
    expect(handler).toHaveBeenCalledTimes(2)
  })

  it('fails instead of ignoring the body when it was already read', async () => {
    const handler = charge()
    const req = post({ 'idempotency-key': KEY })
    await req.text()
    await expect(withIdempotency(handler, { store })(req, {})).rejects.toThrow('already read')
    expect(handler).not.toHaveBeenCalled()
  })
})

describe('withAPIProtection', () => {
  const financial = async (nonce: string) => {
    const headers = { 'x-timestamp': now(), 'x-nonce': nonce, 'idempotency-key': KEY }
    const signature = await generateSignature(post(headers), { secret: 's', algorithm: 'sha512' })
    return post({ ...headers, 'x-signature': signature })
  }

  it.each(['concurrent', 'sequential'])('financial preset runs %s duplicates once', async (mode) => {
    const handler = charge()
    const wrapped = withAPIProtectionPreset(handler, 'financial', {
      signing: { secret: 's' },
      replay: { store: nonces },
      idempotency: { store },
    })
    const requests = [await financial('a'.repeat(64)), await financial('b'.repeat(64))]
    const statuses: number[] = []
    if (mode === 'concurrent') {
      statuses.push(...(await Promise.all(requests.map((r) => wrapped(r, {})))).map((r) => r.status))
    } else {
      for (const r of requests) statuses.push((await wrapped(r, {})).status)
    }
    expect(statuses).toEqual([200, 200])
    expect(handler).toHaveBeenCalledTimes(1)
  })

  it('treats options that are not given as disabled', async () => {
    const wrapped = withAPIProtection(() => new Response('ok'), { timestamp: { maxAge: 300 } })
    expect((await wrapped(post({ 'x-timestamp': now() }), {})).status).toBe(200)
    expect((await wrapped(post(), {})).status).toBe(400)
  })

  it('rejects an invalid idempotency key even when the key is optional', async () => {
    const wrapped = withAPIProtection(() => new Response('ok'), { idempotency: { store, required: false } })
    expect((await wrapped(post({ 'idempotency-key': 'short' }), {})).status).toBe(400)
    expect((await wrapped(post(), {})).status).toBe(200)
  })

  const signedAndReplay = () =>
    withAPIProtection(() => new Response('ok'), { signing: { secret: 's' }, replay: { store: nonces } })

  it('rejects a captured signature sent with another nonce', async () => {
    const wrapped = signedAndReplay()
    const headers = { 'x-timestamp': now(), 'x-nonce': 'A'.repeat(32) }
    const signature = await generateSignature(post(headers), { secret: 's' })
    const send = (nonce: string) => wrapped(post({ ...headers, 'x-nonce': nonce, 'x-signature': signature }), {})
    expect((await send('A'.repeat(32))).status).toBe(200)
    expect((await send('A'.repeat(32))).status).toBe(403)
    expect((await send('B'.repeat(32))).status).toBe(401)
  })

  it('does not use up the nonce of a request with a bad signature', async () => {
    const wrapped = signedAndReplay()
    const headers = { 'x-timestamp': now(), 'x-nonce': 'C'.repeat(32) }
    expect((await wrapped(post({ ...headers, 'x-signature': 'forged' }), {})).status).toBe(401)
    const signature = await generateSignature(post(headers), { secret: 's' })
    expect((await wrapped(post({ ...headers, 'x-signature': signature }), {})).status).toBe(200)
  })
})

describe('withReplayPrevention', () => {
  it('accepts a nonce once when requests arrive together', async () => {
    const wrapped = withReplayPrevention(() => new Response('ok'), { store: nonces })
    const responses = await Promise.all([1, 2, 3].map(() => wrapped(post({ 'x-nonce': 'D'.repeat(32) }), {})))
    expect(responses.filter((r) => r.status === 200)).toHaveLength(1)
  })
})

describe('signing', () => {
  it.each([
    ['?a=1%26admin%3Dtrue', '?a=1&admin=true'],
    ['?a%3Db=c', '?a=b%3Dc'],
    ['?a=1%0Abody', '?a=1'],
  ])('signs %s and %s differently', async (a, b) => {
    const canonical = (query: string, body = '') =>
      buildCanonicalString(post({}, URL_ + query, body), { query: true, body: true })
    expect(await canonical(a)).not.toBe(await canonical(b, a.includes('body') ? 'body' : ''))
  })

  it('verifies headers made by generateSignatureHeaders, with a nonce', async () => {
    const headers = await generateSignatureHeaders('POST', `${URL_}?q=a b%26c`, '{"amount":100}', { secret: 's', includeNonce: true })
    expect(headers['x-nonce']).toBeTruthy()
    expect((await verifySignature(post(headers, `${URL_}?q=a b%26c`), { secret: 's' })).valid).toBe(true)
  })

  it('is invalid when the body was already read', async () => {
    const headers = await generateSignatureHeaders('POST', URL_, null, { secret: 's' })
    const req = post(headers)
    await req.text()
    expect((await verifySignature(req, { secret: 's' })).valid).toBe(false)
  })
})

describe('createVersionRouter', () => {
  const router = createVersionRouter(
    { v1: () => new Response('v1'), v2: () => new Response('v2') },
    { default: 'v2', sunset: ['v1'] }
  )
  const get = (version: string) => new NextRequest(URL_, { headers: { 'x-api-version': version } })

  it('does not route to a sunset version', async () => {
    expect((await router(get('v1'), {})).status).toBe(410)
    expect((await router(get('v2'), {})).status).toBe(200)
  })

  it('treats inherited object properties as unknown versions', async () => {
    expect((await router(get('constructor'), {})).status).toBe(400)
  })
})
