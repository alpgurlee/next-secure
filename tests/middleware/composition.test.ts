import { describe, it, expect, vi } from 'vitest'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { createHmac } from 'node:crypto'
import { NextRequest } from 'next/server'
import * as lib from '../../src'
import type { CustomSchema } from '../../src'

const secret = 's3cret'
const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const jwt = (payload: Record<string, unknown>) => {
  const head = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(payload)}`
  return `${head}.${createHmac('sha256', secret).update(head).digest('base64url')}`
}

const user = { id: 'u1' }
const { token: csrf } = await lib.generateCSRF({ secret })
const makeRequest = () =>
  new NextRequest('http://localhost/api/posts/42', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${jwt({ sub: 'u1', roles: ['admin'], permissions: ['users:delete'] })}`,
      'x-api-key': 'key',
      cookie: `session=abc; __csrf=${csrf}`,
      'x-csrf-token': csrf,
    },
    body: JSON.stringify({ email: 'a@b.co' }),
  })

const store = { write: async () => {} }
type Handler = (req: NextRequest, ctx: any) => Promise<Response>
const wrappers: Record<string, (handler: Handler) => (req: NextRequest, ctx: any) => Promise<Response>> = {
  withRateLimit: (h) => lib.withRateLimit(h, { limit: 100, window: '1h' }),
  withJWT: (h) => lib.withJWT(h, { secret }),
  withAPIKey: (h) => lib.withAPIKey(h, { validate: () => user }),
  withSession: (h) => lib.withSession(h, { validate: () => user }),
  withAuth: (h) => lib.withAuth(h, { jwt: { secret } }),
  withOptionalAuth: (h) => lib.withOptionalAuth(h, { jwt: { secret } }),
  withCSRF: (h) => lib.withCSRF(h, { secret }),
  withSecurityHeaders: (h) => lib.withSecurityHeaders(h),
  withAuditLog: (h) => lib.withAuditLog(h, { store }),
  withRequestId: (h) => lib.withRequestId(h),
  withTiming: (h) => lib.withTiming(h),
  withValidation: (h) => lib.withValidation(h, { body: { email: { type: 'email' } } }),
  withXSSProtection: (h) => lib.withXSSProtection(h),
  withSQLProtection: (h) => lib.withSQLProtection(h),
  withContentType: (h) => lib.withContentType(h, { allowed: ['application/json'] }),
  withFileValidation: (h) => lib.withFileValidation(h),
  withSecureValidation: (h) => lib.withSecureValidation(h, { xss: true, sql: {} }),
  withBotProtection: (h) => lib.withBotProtection(h, { userAgent: false, behavior: false }),
  withIdempotency: (h) => lib.withIdempotency(h),
}

describe('every middleware', () => {
  it.each(Object.entries(wrappers))('%s passes on the route context and a readable body', async (_name, wrap) => {
    const params = Promise.resolve({ id: '42' })
    let seen: unknown
    const response = await wrap(async (req, ctx) => {
      seen = { id: (await ctx.params).id, body: await req.json() }
      return new Response('ok')
    })(makeRequest(), { params })
    expect(response.status).toBe(200)
    expect(seen).toEqual({ id: '42', body: { email: 'a@b.co' } })
  })

  it('combines the context of all layers, as in the README', async () => {
    const schema: CustomSchema = { email: { type: 'email', required: true } }
    const handler = vi.fn(async () => new Response('ok'))
    const POST = lib.withAuditLog(
      lib.withRateLimit(
        lib.withJWT(lib.withRoles(lib.withValidation(handler, { body: schema }), { roles: ['admin'] }), { secret }),
        { limit: 10, window: '1m' }
      ),
      { store }
    )
    expect((await POST(makeRequest())).status).toBe(200)
    expect(handler.mock.calls[0]).toEqual([
      expect.anything(),
      expect.objectContaining({
        user: expect.objectContaining({ id: 'u1' }),
        validated: expect.objectContaining({ body: { email: 'a@b.co' } }),
      }),
    ])
  })
})

describe('withAuth', () => {
  it('reads permissions from the token, like withJWT', async () => {
    const GET = lib.withAuth(() => new Response('ok'), { jwt: { secret }, rbac: { permissions: ['users:delete'] } })
    expect((await GET(makeRequest())).status).toBe(200)
  })
})

describe('Edge Runtime', () => {
  it('has no Node.js built-in imports', () => {
    const files = readdirSync('src', { recursive: true, encoding: 'utf8' }).filter((f) => f.endsWith('.ts'))
    const offenders = files.filter((f) => /from 'node:|require\(/.test(readFileSync(join('src', f), 'utf8')))
    expect(offenders).toEqual([])
  })
})
