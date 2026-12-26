import { describe, it, expect, vi } from 'vitest'
import { NextRequest } from 'next/server'
import * as lib from '../../src'
import type { AuthUser, RequestLogEntry } from '../../src'

const ok = () => new Response('ok')
const URL_ = 'http://localhost/api'
const post = (body: BodyInit | undefined, headers: Record<string, string> = { 'content-type': 'application/json' }, url = URL_) =>
  new NextRequest(url, { method: 'POST', headers, body })
const form = { 'content-type': 'application/x-www-form-urlencoded' }
const SQLI = '1 UNION SELECT password FROM users'
const KEY = 'k'.repeat(32)
const now = () => String(Math.floor(Date.now() / 1000))

describe('request bodies', () => {
  const secure = lib.withSecureValidation(ok, { sql: {}, xss: true })
  const withSchema = lib.withSecureValidation(ok, { sql: {}, schema: { body: { q: { type: 'string' } } } })

  it('checks every value of a repeated form field', async () => {
    const body = `q=${encodeURIComponent(SQLI)}&q=ok`
    expect((await secure(post(body, form), {})).status).toBe(400)
    expect((await withSchema(post(body, form), {})).status).toBe(400)
  })

  it('does not depend on the case of the content type, or on fields for plain text', async () => {
    const byField = lib.withSecureValidation(ok, { sql: { fields: ['q'] } })
    const body = JSON.stringify({ q: SQLI })
    expect((await byField(post(body, { 'content-type': 'Application/JSON' }), {})).status).toBe(400)
    expect((await byField(post(SQLI, { 'content-type': 'text/plain' }), {})).status).toBe(400)
  })

  it.each([lib.withSQLProtection, lib.withXSSProtection])('%o checks form bodies', async (wrap) => {
    const body = new URLSearchParams({ q: `${SQLI} <script>` }).toString()
    expect((await wrap(ok)(post(body, form), {})).status).toBe(400)
    expect((await wrap(ok)(post('q=hello', form), {})).status).toBe(200)
  })

  it.each(['application/x-www-form-urlencoded', 'multipart/form-data; boundary=x', 'text/plain', ''])(
    'finds JSON sent as %j',
    async (type) => {
      const body = JSON.stringify({ q: `${SQLI} <script>` })
      for (const handler of [lib.withSQLProtection(ok), lib.withXSSProtection(ok), secure]) {
        expect((await handler(post(body, { 'content-type': type }), {})).status).toBe(400)
      }
    }
  )

  it('applies fields to the values of a list', async () => {
    const attack = `${SQLI} <script>`
    const only = { fields: ['q'] }
    for (const handler of [
      lib.withSQLProtection(ok, only),
      lib.withXSSProtection(ok, only),
      lib.withSecureValidation(ok, { sql: only }),
      lib.withSecureValidation(ok, { xss: only }),
    ]) {
      expect((await handler(post(JSON.stringify({ q: ['a', attack] })), {})).status).toBe(400)
      expect((await handler(post(`q=${encodeURIComponent(attack)}&q=ok`, form), {})).status).toBe(400)
      expect((await handler(post(JSON.stringify({ other: attack })), {})).status).toBe(200)
    }
  })

  it('accepts an empty JSON body without a schema', async () => {
    expect((await secure(post(undefined), {})).status).toBe(200)
  })

  it('withSanitization leaves the body readable for inner middleware', async () => {
    expect((await lib.withSanitization(lib.withXSSProtection(ok))(post('{"a":"b"}'), {})).status).toBe(200)
  })

  it('compares enum values with query strings', async () => {
    const handler = lib.withValidation(ok, { query: { page: { type: 'number', enum: [1, 2] } } })
    expect((await handler(new NextRequest(`${URL_}?page=2`), {})).status).toBe(200)
    expect((await handler(new NextRequest(`${URL_}?page=3`), {})).status).toBe(400)
  })
})

describe('idempotency', () => {
  const counted = () => vi.fn(async () => new Response(String(Math.random())))
  const keyed = (body?: string) => post(body, { 'idempotency-key': KEY })

  it('separates users that have no id', async () => {
    const handler = counted()
    const wrapped = lib.withIdempotency(handler, { store: new lib.MemoryIdempotencyStore({ autoCleanup: false }) })
    await wrapped(keyed('x'), { user: { id: '', email: 'a@b.co' } as AuthUser })
    await wrapped(keyed('x'), { user: { id: '', email: 'c@d.co' } as AuthUser })
    await wrapped(keyed('x'), { user: { id: '' } as AuthUser, token: 't1' })
    await wrapped(keyed('x'), { user: { id: '' } as AuthUser, token: 't2' })
    expect(handler).toHaveBeenCalledTimes(4)
  })

  it('does not confuse a body with a user id', async () => {
    const handler = counted()
    const wrapped = lib.withIdempotency(handler, { store: new lib.MemoryIdempotencyStore({ autoCleanup: false }) })
    await wrapped(keyed(), { user: { id: '42' } })
    await wrapped(keyed('42'), { user: null })
    expect(handler).toHaveBeenCalledTimes(2)
  })

  it('replays a response without a body', async () => {
    const wrapped = lib.withIdempotency(async () => new Response(null, { status: 204 }), {
      store: new lib.MemoryIdempotencyStore({ autoCleanup: false }),
    })
    await wrapped(keyed(), {})
    expect((await wrapped(keyed(), {})).status).toBe(204)
  })
})

describe('API protection', () => {
  it.each([
    { signing: {}, replay: { nonceHeader: 'x-request-nonce' } },
    { signing: { nonceHeader: 'x-request-nonce' }, replay: {} },
  ])('signs the nonce that is checked: %j', async ({ signing, replay }) => {
    const store = new lib.MemoryNonceStore({ autoCleanup: false })
    const wrapped = lib.withAPIProtection(ok, { signing: { secret: 's', ...signing }, replay: { store, ...replay } })
    const base = { 'x-timestamp': now(), 'x-request-nonce': 'A'.repeat(32) }
    const signature = await lib.generateSignature(post('{}', base), { secret: 's', nonceHeader: 'x-request-nonce' })
    const send = (nonce: string) => wrapped(post('{}', { ...base, 'x-request-nonce': nonce, 'x-signature': signature }), {})
    expect((await send('A'.repeat(32))).status).toBe(200)
    expect((await send('B'.repeat(32))).status).toBe(401)
  })

  it('keeps the checks of a preset when an override is undefined, and rejects without a secret', async () => {
    const headers = { 'x-timestamp': now(), 'x-nonce': 'A'.repeat(32), 'idempotency-key': KEY, 'x-signature': 'x' }
    const wrapped = lib.withAPIProtectionPreset(ok, 'strict', { signing: undefined })
    expect((await wrapped(post('{}', headers), {})).status).toBe(401)
  })
})

describe('rate limiting', () => {
  const request = () => new NextRequest(URL_, { headers: { 'x-forwarded-for': '7.7.7.7' } })

  it('checkRateLimit keeps token buckets between calls', async () => {
    lib.clearAllRateLimits()
    let allowed = 0
    for (let i = 0; i < 8; i++) {
      if ((await lib.checkRateLimit(request(), { limit: 3, window: '1h', algorithm: 'token-bucket' })).success) allowed++
    }
    expect(allowed).toBe(3)
  })

  it('onLimit can return a redirect', async () => {
    const store = new lib.MemoryStore({ cleanupInterval: 0 })
    const wrapped = lib.withRateLimit(ok, { limit: 1, window: '1h', store, onLimit: () => Response.redirect('http://localhost/slow') })
    await wrapped(request(), {})
    const response = await wrapped(request(), {})
    expect([response.status, response.headers.get('x-ratelimit-limit')]).toEqual([302, '1'])
  })
})

describe('files', () => {
  const ZIP = new Uint8Array([0x50, 0x4b, 0x03, 0x04])
  const docx = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
  it.each([
    ['docx', new File([ZIP], 'a.docx', { type: docx }), true],
    ['wav', new File(['RIFF....WAVE'], 'a.wav', { type: 'audio/wav' }), true],
    ['CSV from Excel on Windows', new File(['a;b\n1;2'], 'a.csv', { type: 'application/vnd.ms-excel' }), true],
    ['SVG as PNG', new File(['<svg onload="x"/>'], 'a.png', { type: 'image/png' }), false],
  ])('%s', async (_name, file, valid) => {
    expect((await lib.validateFile(file)).valid).toBe(valid)
  })

  it('are checked whatever the case of the content type', async () => {
    const part = 'Content-Disposition: form-data; name="f"; filename="a.png"\r\nContent-Type: image/png'
    const body = `--b\r\n${part}\r\n\r\n<script>alert(1)</script>\r\n--b--\r\n`
    const response = await lib.withFileValidation(ok)(post(body, { 'content-type': 'Multipart/Form-Data; boundary=b' }), {})
    expect(response.status).toBe(400)
  })
})

describe('audit', () => {
  it('redacts a URL with thousands of parameters quickly', async () => {
    let entry: RequestLogEntry | undefined
    const query = Array.from({ length: 2000 }, (_, i) => `key${i}=v`).join('&')
    const start = performance.now()
    await lib.withAuditLog(ok, { store: { write: async (e) => { entry = e as RequestLogEntry } } })(new NextRequest(`${URL_}?${query}`), {})
    expect(performance.now() - start).toBeLessThan(250)
    expect(entry!.request.url).not.toContain('=v')
  })
})
