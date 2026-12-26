import type { SanitizeConfig } from '../types'

/**
 * Default allowed tags for 'allow-safe' mode
 */
const DEFAULT_ALLOWED_TAGS = [
  'a', 'abbr', 'b', 'blockquote', 'br', 'code', 'del', 'em', 'h1', 'h2', 'h3',
  'h4', 'h5', 'h6', 'hr', 'i', 'ins', 'li', 'mark', 'ol', 'p', 'pre', 'q',
  's', 'small', 'span', 'strong', 'sub', 'sup', 'u', 'ul',
]

/**
 * Default allowed attributes per tag
 */
const DEFAULT_ALLOWED_ATTRIBUTES: Record<string, string[]> = {
  a: ['href', 'title', 'target', 'rel'],
  img: ['src', 'alt', 'title', 'width', 'height'],
  abbr: ['title'],
  q: ['cite'],
  blockquote: ['cite'],
}

/**
 * Safe protocols for URLs
 */
const DEFAULT_SAFE_PROTOCOLS = ['http:', 'https:', 'mailto:', 'tel:']

/**
 * Dangerous patterns to detect
 *
 * These run on untrusted input, so each one must take linear time. A pattern with an
 * opening and a later part stops at the next opening, (?!opening), instead of scanning
 * the rest of the input once per opening.
 */
const DANGEROUS_PATTERNS = [
  // Event handlers
  /\bon\w+\s*=/gi,
  // JavaScript protocol
  /javascript\s*:/gi,
  // VBScript protocol
  /vbscript\s*:/gi,
  // Data URI with scripts
  /data\s*:(?:(?!data\s*:)[^,])*(?:text\/html|application\/javascript|text\/javascript)/gi,
  // Expression in CSS
  /expression\s*\(/gi,
  // Binding in CSS (Firefox)
  /-moz-binding\s*:/gi,
  // Behavior in CSS (IE)
  /behavior\s*:/gi,
  // Import in CSS
  /@import/gi,
  // Script tags
  /<\s*script/gi,
  // Style tags with expressions
  /<\s*style(?:(?!<\s*style)[^>])*>[^<]*expression/gi,
  // SVG with scripts
  /<\s*svg(?:(?!<\s*svg)[^>])*onload/gi,
  // Object/embed/applet tags
  /<\s*(object|embed|applet)/gi,
  // Base tag (can redirect resources)
  /<\s*base/gi,
  // Meta refresh
  /<\s*meta(?:(?!<\s*meta)[^>])*http-equiv\s*=\s*["']?refresh/gi,
  // Form action hijacking
  /<\s*form(?:(?!<\s*form)[^>])*action\s*=\s*["']?javascript/gi,
  // Link tag with import
  /<\s*link(?:(?!<\s*link)[^>])*rel\s*=\s*["']?import/gi,
]

function hasDangerousPattern(str: string): boolean {
  return DANGEROUS_PATTERNS.some(pattern => {
    pattern.lastIndex = 0
    return pattern.test(str)
  })
}

/**
 * Remove blocks with their content, same result as replace(/open[\s\S]*?close/g, '').
 * Stops at the first block that is never closed instead of searching again from each opening.
 */
function removeBlocks(str: string, open: RegExp, close: RegExp): string {
  const tags = str.slice(0, str.lastIndexOf('>') + 1)
  let result = ''
  let position = 0
  let start: RegExpExecArray | null

  while ((start = open.exec(tags)) !== null) {
    close.lastIndex = open.lastIndex
    if (!close.test(tags)) break

    result += tags.slice(position, start.index)
    position = open.lastIndex = close.lastIndex
  }

  return result + str.slice(position)
}

/**
 * HTML entities map
 */
const HTML_ENTITIES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#x27;',
  '/': '&#x2F;',
  '`': '&#x60;',
  '=': '&#x3D;',
}

/**
 * Escape HTML special characters
 */
export function escapeHtml(str: string): string {
  return str.replace(/[&<>"'`=/]/g, char => HTML_ENTITIES[char] || char)
}

/**
 * Unescape HTML entities
 */
export function unescapeHtml(str: string): string {
  const entityMap: Record<string, string> = {
    '&amp;': '&',
    '&lt;': '<',
    '&gt;': '>',
    '&quot;': '"',
    '&#x27;': "'",
    '&#x2F;': '/',
    '&#x60;': '`',
    '&#x3D;': '=',
    '&#39;': "'",
    '&#47;': '/',
  }

  return str.replace(/&(?:amp|lt|gt|quot|#x27|#x2F|#x60|#x3D|#39|#47);/gi, entity => {
    return entityMap[entity.toLowerCase()] || entity
  })
}

/**
 * Strip all HTML tags
 *
 * Returns plain text with decoded entities. Use sanitize() with mode 'strip' for text
 * that is placed in HTML.
 */
export function stripHtml(str: string): string {
  // Remove script and style content completely
  let result = removeBlocks(str, /<script[^>]*>/gi, /<\/script>/gi)
  result = removeBlocks(result, /<style[^>]*>/gi, /<\/style>/gi)

  // Remove all HTML tags
  const end = result.lastIndexOf('>') + 1
  result = result.slice(0, end).replace(/<[a-z/!?][^>]*>/gi, '') + result.slice(end)

  // Decode entities
  result = unescapeHtml(result)

  // Remove null bytes
  result = result.replace(/\0/g, '')

  return result.trim()
}

/**
 * Check if a URL is safe
 */
export function isSafeUrl(url: string, allowedProtocols: string[] = DEFAULT_SAFE_PROTOCOLS): boolean {
  if (!url) return true

  // Normalize
  const trimmed = url.trim().toLowerCase()

  // Check for dangerous protocols
  if (trimmed.startsWith('javascript:')) return false
  if (trimmed.startsWith('vbscript:')) return false

  // Allow data:image URLs (commonly used for base64 images)
  if (trimmed.startsWith('data:image/')) return true

  // Block other data URLs
  if (trimmed.startsWith('data:')) return false

  // Check if protocol is allowed
  try {
    const parsed = new URL(url, 'https://example.com')
    if (parsed.protocol && !allowedProtocols.includes(parsed.protocol)) {
      // Allow relative URLs
      if (!url.includes(':')) return true
      return false
    }
  } catch {
    // Relative URL, allow
    return true
  }

  return true
}

/**
 * Sanitize HTML with allowed tags
 */
export function sanitizeHtml(
  str: string,
  allowedTags: string[] = DEFAULT_ALLOWED_TAGS,
  allowedAttributes: Record<string, string[]> = DEFAULT_ALLOWED_ATTRIBUTES,
  allowedProtocols: string[] = DEFAULT_SAFE_PROTOCOLS
): string {
  // Remove null bytes first
  let result = str.replace(/\0/g, '')

  // Remove script and style content completely
  result = removeBlocks(result, /<script[^>]*>/gi, /<\/script>/gi)
  result = removeBlocks(result, /<style[^>]*>/gi, /<\/style>/gi)

  // Remove comments
  result = removeBlocks(result, /<!--/g, /-->/g)

  const renderTag = (match: string, tagName: string, attributes: string): string => {
    const lowerTag = tagName.toLowerCase()
    const isClosing = match.startsWith('</')

    // Check if tag is allowed
    if (!allowedTags.includes(lowerTag)) {
      return ''
    }

    if (isClosing) {
      return `</${lowerTag}>`
    }

    // Process attributes
    const allowedAttrs = allowedAttributes[lowerTag] || []
    const safeAttrs: string[] = []

    // Parse attributes
    const attrRegex = /(?<![a-z0-9-])[0-9-]*([a-z][a-z0-9-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]*))/gi
    let attrMatch

    while ((attrMatch = attrRegex.exec(attributes)) !== null) {
      const attrName = attrMatch[1].toLowerCase()
      const attrValue = attrMatch[2] || attrMatch[3] || attrMatch[4] || ''

      // Check if attribute is allowed
      if (!allowedAttrs.includes(attrName)) continue

      // Check for dangerous patterns in value
      if (hasDangerousPattern(attrValue)) continue

      // Check URL attributes
      if (['href', 'src', 'action', 'formaction'].includes(attrName)) {
        if (!isSafeUrl(attrValue, allowedProtocols)) continue
      }

      // Escape attribute value
      const safeValue = escapeHtml(attrValue)
      safeAttrs.push(`${attrName}="${safeValue}"`)
    }

    const attrStr = safeAttrs.length > 0 ? ' ' + safeAttrs.join(' ') : ''
    return `<${lowerTag}${attrStr}>`
  }

  // Rebuild the text from allowed tags only. Every other "<" is escaped, so the text around
  // a removed tag cannot join into a new one
  const escapeOpening = (text: string) => text.replace(/</g, '&lt;')
  const tags = result.slice(0, result.lastIndexOf('>') + 1)
  let output = ''
  let position = 0

  for (const match of tags.matchAll(/<\/?([a-z][a-z0-9]*)\b([^>]*)>/gi)) {
    output += escapeOpening(result.slice(position, match.index)) + renderTag(match[0], match[1], match[2])
    position = match.index + match[0].length
  }

  return output + escapeOpening(result.slice(position))
}

/**
 * Detect if string contains potential XSS
 */
export function detectXSS(str: string): boolean {
  if (!str || typeof str !== 'string') return false

  // Normalize
  const normalized = str
    .replace(/\\x([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\u([0-9a-f]{4})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/&#x([0-9a-f]+);?/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/&#(\d+);?/gi, (_, dec) => String.fromCharCode(parseInt(dec, 10)))

  return hasDangerousPattern(normalized)
}

/**
 * Main sanitize function
 */
export function sanitize(input: string, config: SanitizeConfig = {}): string {
  if (!input || typeof input !== 'string') return ''

  const {
    mode = 'escape',
    allowedTags = DEFAULT_ALLOWED_TAGS,
    allowedAttributes = DEFAULT_ALLOWED_ATTRIBUTES,
    allowedProtocols = DEFAULT_SAFE_PROTOCOLS,
    maxLength,
    stripNull = true,
  } = config

  let result = input

  // Strip null bytes
  if (stripNull) {
    result = result.replace(/\0/g, '')
  }

  // Apply sanitization based on mode
  switch (mode) {
    case 'escape':
      result = escapeHtml(result)
      break

    case 'strip':
      // Decoded entities and unclosed tags must not be able to open a tag
      result = stripHtml(result).replace(/<(?=[a-z/!?])/gi, '&lt;')
      break

    case 'allow-safe':
      result = sanitizeHtml(result, allowedTags, allowedAttributes, allowedProtocols)
      break
  }

  // Apply max length
  if (maxLength !== undefined && result.length > maxLength) {
    result = result.slice(0, maxLength)
  }

  return result
}

/**
 * Sanitize object values recursively
 */
export function sanitizeObject<T>(obj: T, config: SanitizeConfig = {}): T {
  if (typeof obj === 'string') {
    return sanitize(obj, config) as T
  }

  if (Array.isArray(obj)) {
    return obj.map(item => sanitizeObject(item, config)) as T
  }

  if (typeof obj === 'object' && obj !== null) {
    const result: Record<string, unknown> = {}
    for (const [key, value] of Object.entries(obj)) {
      result[key] = sanitizeObject(value, config)
    }
    return result as T
  }

  return obj
}

/**
 * Sanitize specific fields in an object
 */
export function sanitizeFields<T extends Record<string, unknown>>(
  obj: T,
  fields: string[],
  config: SanitizeConfig = {}
): T {
  const result = { ...obj }

  for (const field of fields) {
    if (field in result && typeof result[field] === 'string') {
      (result as Record<string, unknown>)[field] = sanitize(result[field] as string, config)
    }
  }

  return result
}
