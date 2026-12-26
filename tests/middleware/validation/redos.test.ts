import { describe, it, expect } from 'vitest'
import { NextRequest } from 'next/server'
import {
  detectSQLInjection,
  detectXSS,
  hasPathTraversal,
  isPathContained,
  sanitizeFilename,
  sanitizeHtml,
  sanitizePath,
  stripHtml,
  validatePath,
  withSQLProtection,
  withSecureValidation,
} from '../../../src/middleware/validation'

const MAX_MS = 250
const EXEC_PAYLOAD = 'EXEC' + ' '.repeat(28) + 'x'

const fill = (part: string) => part.repeat(Math.ceil(100_000 / part.length))

const post = (body: unknown) =>
  new NextRequest('http://localhost/api', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })

describe('crafted input does not block the process', () => {
  it.each<[string, () => unknown]>([
    ['SQL: EXEC followed by spaces', () => detectSQLInjection(EXEC_PAYLOAD)],
    ['SQL: SELECT followed by spaces', () => detectSQLInjection('SELECT' + ' '.repeat(2000) + 'x')],
    ['SQL: repeated SELECT without FROM', () => detectSQLInjection(fill('SELECT '))],
    ['SQL: repeated unclosed comments', () => detectSQLInjection(fill('/* '))],
    ['XSS: repeated data:', () => detectXSS(fill('data:'))],
    ['XSS: repeated unclosed <style', () => detectXSS(fill('<style'))],
    ['XSS: repeated unclosed <svg', () => detectXSS(fill('<svg'))],
    ['XSS: repeated unclosed <meta', () => detectXSS(fill('<meta'))],
    ['XSS: repeated unclosed <form', () => detectXSS(fill('<form'))],
    ['XSS: repeated unclosed <link', () => detectXSS(fill('<link'))],
    ['stripHtml: repeated <', () => stripHtml(fill('<'))],
    ['stripHtml: repeated unclosed <script', () => stripHtml(fill('<script'))],
    ['sanitizeHtml: repeated unclosed <a', () => sanitizeHtml(fill('<a '))],
    ['sanitizeHtml: repeated unclosed comments', () => sanitizeHtml(fill('<!--'))],
    ['sanitizeHtml: long attribute name', () => sanitizeHtml(`<a ${fill('a')}>`)],
    ['sanitizeFilename: dots inside the name', () => sanitizeFilename(`a${fill('.')}a`)],
    ['hasPathTraversal: percent sign encoded many times', () => hasPathTraversal(`%${fill('25')}`)],
  ])('%s', (_name, run) => {
    const start = performance.now()
    run()
    expect(performance.now() - start).toBeLessThan(MAX_MS)
  })

  it('withSQLProtection answers quickly with default options', async () => {
    const start = performance.now()
    const response = await withSQLProtection(() => new Response('ok'))(post({ q: EXEC_PAYLOAD }))
    expect(performance.now() - start).toBeLessThan(MAX_MS)
    expect(response.status).toBe(200)
  })

  it('withSecureValidation answers quickly with the sql option', async () => {
    const handler = withSecureValidation(() => new Response('ok'), {
      schema: { body: { q: { type: 'string' } } },
      sql: {},
    })
    const start = performance.now()
    const response = await handler(post({ q: EXEC_PAYLOAD }))
    expect(performance.now() - start).toBeLessThan(MAX_MS)
    expect(response.status).toBe(200)
  })
})

describe('detection is preserved', () => {
  it.each(['EXEC sp_who', 'EXEC   xp_cmdshell', 'exec(sp_executesql', 'EXEC ( \n xp_dirtree'])(
    'detects stored procedure call %j',
    (input) => {
      expect(detectSQLInjection(input).map((d) => d.pattern)).toContain('SQL Server stored procedure')
    }
  )

  it.each(['SELECT a FROM b', 'select  id , name\nfrom users', 'SELECT a SELECT FROM b', 'SELECT SELECT a FROM b'])(
    'detects SELECT statement %j',
    (input) => {
      expect(detectSQLInjection(input).map((d) => d.pattern)).toContain('SELECT statement')
    }
  )

  it.each(['/* a */', '/**/', '/* /* a */', '/* a/*/'])('detects block comment %j', (input) => {
    expect(detectSQLInjection(input).map((d) => d.pattern)).toContain('Block comment')
  })

  it.each([
    'data: data:text/html,x',
    '<style <style>a{width:expression',
    '<svg a="<" onload',
    '<svg <svg onload',
    '<meta a="<" http-equiv="refresh">',
    '<form <form action=javascript',
    '<link a="<" rel=import>',
  ])('detects XSS in %j', (input) => {
    expect(detectXSS(input)).toBe(true)
  })

  it.each([
    ['a<script>1</script>b<SCRIPT x>2</SCRIPT>c<script>d', 'abcd'],
    ['a<style>1</style>b', 'ab'],
    ['a<script <script>1</script>b', 'ab'],
    ['1 < 2', '1 < 2'],
  ])('stripHtml(%j) returns %j', (input, expected) => {
    expect(stripHtml(input)).toBe(expected)
  })

  it.each([
    ['a<!-- 1 -->b<!-- 2', 'ab&lt;!-- 2'],
    ['<a 1href="https://example.com" title="t">x</a>', '<a href="https:&#x2F;&#x2F;example.com" title="t">x</a>'],
    ['<p>1 < 2</p>', '<p>1 &lt; 2</p>'],
  ])('sanitizeHtml(%j) returns %j', (input, expected) => {
    expect(sanitizeHtml(input)).toBe(expected)
  })

  it('sanitizeHtml does not reassemble a dangerous tag from nested openings', () => {
    const result = sanitizeHtml('<meta http-eq<meta http-equiv=refreshuiv=refresh content=0 ')
    expect(result).not.toMatch(/<\s*meta[^>]*http-equiv/i)
  })

  it.each([
    ['...name...', 'name'],
    ['a...b', 'a...b'],
    ['a. .', 'a'],
  ])('sanitizeFilename(%j) returns %j', (input, expected) => {
    expect(sanitizeFilename(input)).toBe(expected)
  })

  it('detects path traversal encoded several times', () => {
    expect(hasPathTraversal('%25252e%25252e%25252fetc')).toBe(true)
  })
})

describe('path encoded more times than the decoding limit', () => {
  let path = '%2e%2e%2fetc'
  for (let i = 0; i < 20; i++) path = encodeURIComponent(path)

  it('is reported as traversal', () => {
    expect(hasPathTraversal(path)).toBe(true)
  })

  it('is rejected by validatePath', () => {
    expect(validatePath(path).valid).toBe(false)
  })

  it('is dropped by sanitizePath', () => {
    expect(sanitizePath(path)).toBe('')
  })

  it('is not contained in the base directory', () => {
    expect(isPathContained(path, '/uploads')).toBe(false)
  })
})
