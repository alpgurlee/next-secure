import { describe, it, expect } from 'vitest'
import path from 'node:path'
import {
  withSecureValidation,
  withSQLProtection,
  withValidation,
  withFileValidation,
  validate,
  validateFile,
  sanitize,
  sanitizePath,
} from '../../../src/middleware/validation'
import type { NextRequest } from 'next/server'

const ok = () => new Response('ok')
const request = (body: BodyInit | undefined, headers: Record<string, string> = { 'content-type': 'application/json' }) =>
  new Request('http://localhost/api?page=1', { method: 'POST', headers, body }) as unknown as NextRequest
const json = (value: unknown) => request(JSON.stringify(value))
const SQLI = { q: "1' UNION SELECT a FROM b" }
const XSS = { q: '<script>alert(1)</script>' }

describe('withSecureValidation', () => {
  it.each([
    ['sql without a schema', { sql: {} }, SQLI],
    ['sql with a query schema only', { sql: {}, schema: { query: { page: { type: 'number' as const } } } }, SQLI],
    ['xss without a schema', { xss: { enabled: true } }, XSS],
    ['xss: true', { xss: true }, XSS],
    ['xss with fields only', { xss: { fields: ['q'] } }, XSS],
  ])('blocks an attack: %s', async (_name, config, body) => {
    const handler = withSecureValidation(ok, config)
    expect((await handler(json(body))).status).toBe(400)
    expect((await handler(json({ q: 'hello' }))).status).toBe(200)
  })

  it('accepts the README example', async () => {
    const handler = withSecureValidation(ok, { xss: true, sql: { minSeverity: 'medium' }, contentType: ['application/json'] })
    expect((await handler(json({ q: 'hello' }))).status).toBe(200)
    expect((await handler(json(SQLI))).status).toBe(400)
    expect((await handler(request('x', { 'content-type': 'text/xml' }))).status).toBe(400)
  })

  it('checks form bodies and rejects a body it cannot read', async () => {
    const handler = withSecureValidation(ok, { sql: {} })
    expect((await handler(request(new URLSearchParams(SQLI), {}))).status).toBe(400)
    expect((await handler(request('{broken'))).status).toBe(400)
    const get = new Request('http://localhost/api', { headers: { 'content-type': 'application/json' } })
    expect((await handler(get as unknown as NextRequest)).status).toBe(200)
  })
})

describe('documented options that had no effect', () => {
  it('withSQLProtection respects minSeverity', async () => {
    const body = { q: "x' -- y" }
    expect((await withSQLProtection(ok)(json(body))).status).toBe(400)
    expect((await withSQLProtection(ok, { minSeverity: 'high' })(json(body))).status).toBe(200)
  })

  it('enum limits the allowed values', () => {
    const schema = { role: { type: 'string' as const, enum: ['user', 'admin'] } }
    expect(validate({ role: 'admin' }, schema).success).toBe(true)
    expect(validate({ role: 'superadmin' }, schema).errors?.[0]).toMatchObject({ field: 'role', code: 'invalid_enum' })
  })

  it('params are taken from the route context', async () => {
    const handler = withValidation(ok, { params: { id: { type: 'uuid', required: true } } })
    expect((await handler(json({}), { params: Promise.resolve({ id: 'nope' }) })).status).toBe(400)
    expect((await handler(json({}), { params: { id: '3f2504e0-4f89-41d3-9a0c-0305e82c3301' } })).status).toBe(200)
  })
})

describe('file content', () => {
  const file = (bytes: BlobPart, name: string, type: string) => new File([bytes], name, { type })
  const html = '<html><script>alert(1)</script></html>'

  it.each([
    ['HTML as PNG', file(html, 'a.png', 'image/png'), false],
    ['HTML as PDF', file(html, 'a.pdf', 'application/pdf'), false],
    ['PNG', file(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), 'a.png', 'image/png'), true],
    ['MP3 without ID3', file(new Uint8Array([0xff, 0xf3, 0x40]), 'a.mp3', 'audio/mpeg'), true],
    ['SVG', file('<svg xmlns="http://www.w3.org/2000/svg"/>', 'a.svg', 'image/svg+xml'), true],
    ['text', file('hello', 'a.txt', 'text/plain'), true],
  ])('%s', async (_name, input, valid) => {
    expect((await validateFile(input)).valid).toBe(valid)
  })

  it('lets the handler read the uploaded file', async () => {
    const form = new FormData()
    form.append('doc', file('hello', 'a.txt', 'text/plain'))
    const handler = withFileValidation(async (req) => new Response(await ((await req.formData()).get('doc') as File).text()))
    expect(await (await handler(request(form, {}))).text()).toBe('hello')
  })
})

describe('sanitizers', () => {
  it.each([
    '<<x>iframe src="javascript&colon;alert(1)">',
    '<<x>script>alert(1)</<x>script>',
    '<<<b>i<x>frame src=//evil>',
    '<img src=x onerror=alert(1) ',
    '<img src=x onjavascript:error=alert(1) ',
    '<a title="data:">text/html" onmouseover="alert(1)">',
    '<!-- <img src=x onerror=alert(1)>',
  ])('allow-safe leaves only allowed tags in %j', (input) => {
    const output = sanitize(input, { mode: 'allow-safe' })
    const withoutAllowed = output.replace(/<\/?(?:a|b)(?: (?:title|href)="[^"<>]*")*>/g, '')
    expect(withoutAllowed).not.toContain('<')
  })

  it('allow-safe keeps ordinary text', () => {
    const input = '<p>once = 5, data: text/html &amp; javascript: a scheme</p>'
    expect(sanitize(input, { mode: 'allow-safe' })).toBe(input)
  })

  it.each(['&lt;img src=x onerror=alert(1)&gt;', '<img src=x onerror=alert(1) ', '<<b>img src=x onerror=alert(1)>', '&lt;/p&gt;'])(
    'strip cannot produce a tag from %j',
    (input) => {
      expect(sanitize(input, { mode: 'strip' })).not.toMatch(/<[a-z/!?]/i)
    }
  )

  it('strip keeps a plain less-than sign', () => {
    expect(sanitize('1 < 2 <b>ok</b>', { mode: 'strip' })).toBe('1 < 2 ok')
  })

  it('sanitizePath never leaves the base directory', () => {
    expect(sanitizePath('....//....//etc/passwd')).toBe('..../..../etc/passwd')
    expect(sanitizePath('a/..')).toBe('a')
    const parts = ['..', '.', '/', '\\', 'a', 'C:', '%2e', '%2f', '%5c', '%00', '....//', '%252e']
    for (let i = 0; i < 20_000; i++) {
      const input = Array.from({ length: 1 + (i % 9) }, () => parts[Math.floor(Math.random() * parts.length)]).join('')
      const output = sanitizePath(input)
      for (const [os, base] of [[path.posix, '/srv/up'], [path.win32, 'D:\\srv\\up']] as const) {
        const resolved = os.resolve(base, output)
        expect(resolved === base || resolved.startsWith(base + os.sep), `${input} -> ${output}`).toBe(true)
      }
    }
  })
})
