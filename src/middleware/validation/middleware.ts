import type { NextRequest } from 'next/server'
import type { RouteHandler, WrappedHandler } from '../../core/types'
import type {
  ValidationConfig,
  ValidatedContext,
  ValidationError,
  SanitizationMiddlewareConfig,
  SanitizationChange,
  SQLProtectionConfig,
  ContentTypeConfig,
  FileValidationConfig,
  FileInfo,
  Schema,
  CustomSchema,
} from './types'
import { parseBody, validateRequest, defaultValidationErrorResponse } from './validators/schema'
import { validateContentType, defaultContentTypeErrorResponse } from './validators/content-type'
import { validateFilesFromRequest, defaultFileErrorResponse } from './validators/file'
import { sanitize, detectXSS } from './sanitizers/xss'
import { detectSQLInjectionInObject } from './sanitizers/sql'
import { getFieldName, walkObject } from './utils'

type RouteParams = Record<string, string | string[]>

/**
 * Params of a dynamic route, a promise since Next.js 15
 */
async function getRouteParams(ctx: unknown): Promise<RouteParams | undefined> {
  return (ctx as { params?: RouteParams | Promise<RouteParams> } | undefined)?.params
}

/**
 * Everything the handler could read from the body, for the attack checks. The client chooses
 * the content type, so JSON is looked for in every body.
 */
async function readForChecks(req: NextRequest): Promise<{ values: unknown[]; isText: boolean }> {
  if (req.bodyUsed) {
    throw new Error('The request body was already read, so it cannot be checked')
  }

  const text = await req.clone().text()
  const values: unknown[] = []
  try {
    values.push(JSON.parse(text))
  } catch {
    // Not JSON
  }

  if (/form/i.test(req.headers.get('content-type') || '')) {
    const form = await parseBody(req)
    if (form.success) values.push(form.body)
  }

  return values.length > 0 || !text ? { values, isText: false } : { values: [text], isText: true }
}

/**
 * Validation middleware
 * Validates request body, query, and params against schemas
 */
export function withValidation<
  TBody = unknown,
  TQuery = unknown,
  TParams = unknown,
  T = unknown
>(
  handler: (
    req: NextRequest,
    ctx: T & { validated: ValidatedContext<TBody, TQuery, TParams> }
  ) => Response | Promise<Response>,
  config: ValidationConfig<TBody, TQuery, TParams> & {
    routeParams?: Record<string, string | string[]>
  }
): WrappedHandler<T> {
  const onError = config.onError || ((_, errors) => defaultValidationErrorResponse(errors))

  return async (req, ctx) => {
    const result = await validateRequest<TBody, TQuery, TParams>(req, {
      body: config.body as Schema<TBody> | CustomSchema | undefined,
      query: config.query as Schema<TQuery> | CustomSchema | undefined,
      params: config.params as Schema<TParams> | CustomSchema | undefined,
      routeParams: config.routeParams ?? (await getRouteParams(ctx)),
    })

    if (!result.success) {
      return onError(req, result.errors || [])
    }

    return handler(req, { ...(ctx as T), validated: result.data! })
  }
}

/**
 * XSS Sanitization middleware
 * Sanitizes string values in request body
 */
export function withSanitization<T = unknown>(
  handler: (
    req: NextRequest,
    ctx: T & { sanitized: unknown; changes: SanitizationChange[] }
  ) => Response | Promise<Response>,
  config: SanitizationMiddlewareConfig = {}
): WrappedHandler<T> {
  const {
    fields,
    mode = 'escape',
    allowedTags,
    skip,
    onSanitized,
  } = config

  return async (req, ctx) => {
    // Check skip condition
    if (skip && await skip(req)) {
      return handler(req, { ...(ctx as T), sanitized: null, changes: [] })
    }

    let body: unknown
    try {
      body = await req.clone().json()
    } catch {
      return handler(req, { ...(ctx as T), sanitized: null, changes: [] })
    }

    const changes: SanitizationChange[] = []

    const sanitized = walkObject(body, (value, path) => {
      // If specific fields are specified, only sanitize those
      if (fields && fields.length > 0) {
        const fieldName = getFieldName(path)
        if (!fields.includes(fieldName)) {
          return value
        }
      }

      const cleaned = sanitize(value, { mode, allowedTags })

      if (cleaned !== value) {
        changes.push({
          field: path,
          original: value,
          sanitized: cleaned,
        })
      }

      return cleaned
    }, '')

    // Callback for tracking
    if (onSanitized && changes.length > 0) {
      onSanitized(req, changes)
    }

    return handler(req, { ...(ctx as T), sanitized, changes })
  }
}

/**
 * XSS Detection middleware
 * Blocks requests with potential XSS payloads in body and query parameters
 */
export function withXSSProtection<T = unknown>(
  handler: RouteHandler<T>,
  config: {
    fields?: string[]
    deep?: boolean
    checkQuery?: boolean
    onDetection?: (req: NextRequest, field: string, value: string) => Response | void | Promise<Response | void>
  } = {}
): WrappedHandler<T> {
  const { fields, onDetection, checkQuery = true } = config

  return async (req, ctx) => {
    const detections: { field: string; value: string }[] = []

    // Check query parameters for XSS
    if (checkQuery) {
      const url = new URL(req.url)
      for (const [key, value] of url.searchParams.entries()) {
        if (detectXSS(value)) {
          detections.push({ field: `query.${key}`, value })
        }
      }
    }

    // Check body
    const { values, isText } = await readForChecks(req)

    for (const body of isText ? [] : values) {
      walkObject(body, (value, path) => {
        // If specific fields are specified, only check those
        if (fields && fields.length > 0) {
          const fieldName = getFieldName(path)
          if (!fields.includes(fieldName)) {
            return value
          }
        }

        if (detectXSS(value)) {
          detections.push({ field: path, value })
        }

        return value
      }, '')
    }

    if (detections.length > 0) {
      if (onDetection) {
        for (const { field, value } of detections) {
          const result = await onDetection(req, field, value)
          if (result instanceof Response) {
            return result
          }
        }
      }

      // Default: block request
      return new Response(
        JSON.stringify({
          error: 'xss_detected',
          message: 'Potentially malicious content detected',
          fields: detections.map(d => d.field),
        }),
        {
          status: 400,
          headers: { 'Content-Type': 'application/json' },
        }
      )
    }

    return handler(req, ctx as T)
  }
}

/**
 * SQL Injection Protection middleware
 */
export function withSQLProtection<T = unknown>(
  handler: RouteHandler<T>,
  config: SQLProtectionConfig = {}
): WrappedHandler<T> {
  const {
    fields,
    deep = true,
    mode = 'block',
    customPatterns,
    allowList = [],
    onDetection,
  } = config

  return async (req, ctx) => {
    const { values, isText } = await readForChecks(req)
    if (isText || values.length === 0) {
      return handler(req, ctx as T)
    }

    const detections = values.flatMap(body =>
      detectSQLInjectionInObject(body, {
        fields,
        deep,
        customPatterns,
        minSeverity: config.minSeverity ?? (mode === 'detect' ? 'low' : 'medium'),
      })
    )

    // Filter out allowed values
    const filtered = detections.filter(d => !allowList.includes(d.value))

    if (filtered.length > 0) {
      if (onDetection) {
        const result = await onDetection(req, filtered)
        if (result instanceof Response) {
          return result
        }
      }

      if (mode === 'block') {
        return new Response(
          JSON.stringify({
            error: 'sql_injection_detected',
            message: 'Potentially malicious SQL detected',
            detections: filtered.map(d => ({
              field: d.field,
              pattern: d.pattern,
              severity: d.severity,
            })),
          }),
          {
            status: 400,
            headers: { 'Content-Type': 'application/json' },
          }
        )
      }
    }

    return handler(req, ctx as T)
  }
}

/**
 * Content-Type validation middleware
 */
export function withContentType<T = unknown>(
  handler: RouteHandler<T>,
  config: ContentTypeConfig
): WrappedHandler<T> {
  const onInvalid = config.onInvalid || ((_, contentType) =>
    defaultContentTypeErrorResponse(contentType, `Content-Type '${contentType}' is not allowed`)
  )

  return async (req, ctx) => {
    const result = validateContentType(req, config)

    if (!result.valid) {
      return onInvalid(req, result.contentType)
    }

    return handler(req, ctx as T)
  }
}

/**
 * File upload validation middleware
 */
export function withFileValidation<T = unknown>(
  handler: (
    req: NextRequest,
    ctx: T & { files: Map<string, FileInfo[]> }
  ) => Response | Promise<Response>,
  config: FileValidationConfig = {}
): WrappedHandler<T> {
  const onInvalid = config.onInvalid || ((_, errors) => defaultFileErrorResponse(errors))

  return async (req, ctx) => {
    const result = await validateFilesFromRequest(req, config)

    if (!result.valid) {
      return onInvalid(req, result.errors)
    }

    return handler(req, { ...(ctx as T), files: result.files })
  }
}

/**
 * Combined validation middleware
 * Combines schema validation, sanitization, and protection
 */
export function withSecureValidation<
  TBody = unknown,
  TQuery = unknown,
  TParams = unknown,
  T = unknown
>(
  handler: (
    req: NextRequest,
    ctx: T & {
      validated: ValidatedContext<TBody, TQuery, TParams>
      files?: Map<string, FileInfo[]>
    }
  ) => Response | Promise<Response>,
  config: {
    schema?: ValidationConfig<TBody, TQuery, TParams>
    routeParams?: Record<string, string | string[]>
    contentType?: ContentTypeConfig | string[]
    files?: FileValidationConfig
    sanitize?: SanitizationMiddlewareConfig
    xss?: boolean | { enabled?: boolean; fields?: string[] }
    sql?: SQLProtectionConfig
    onError?: (req: NextRequest, errors: ValidationError[]) => Response | Promise<Response>
  }
): WrappedHandler<T> {
  const contentType = Array.isArray(config.contentType)
    ? { allowed: config.contentType }
    : config.contentType
  const xss = config.xss === true ? {} : config.xss || { enabled: false }
  const checkXSS = xss.enabled !== false

  return async (req, ctx) => {
    const allErrors: ValidationError[] = []

    // 1. Content-Type validation
    if (contentType) {
      const ctResult = validateContentType(req, contentType)
      if (!ctResult.valid) {
        allErrors.push({
          field: 'Content-Type',
          code: 'invalid_content_type',
          message: ctResult.reason || 'Invalid Content-Type',
        })
      }
    }

    // 2. File validation (if multipart)
    let files: Map<string, FileInfo[]> | undefined
    if (config.files) {
      const fileResult = await validateFilesFromRequest(req, config.files)
      if (!fileResult.valid) {
        allErrors.push(...fileResult.errors.map(e => ({
          field: e.field || e.filename,
          code: e.code,
          message: e.message,
        })))
      } else {
        files = fileResult.files
      }
    }

    // Early return on content errors
    if (allErrors.length > 0) {
      const onError = config.onError || ((_, errors) => defaultValidationErrorResponse(errors))
      return onError(req, allErrors)
    }

    // 3. Schema validation
    let validated: ValidatedContext<TBody, TQuery, TParams> | undefined
    if (config.schema) {
      const schemaResult = await validateRequest<TBody, TQuery, TParams>(req, {
        body: config.schema.body as Schema<TBody> | CustomSchema | undefined,
        query: config.schema.query as Schema<TQuery> | CustomSchema | undefined,
        params: config.schema.params as Schema<TParams> | CustomSchema | undefined,
        routeParams: config.routeParams ?? (await getRouteParams(ctx)),
      })

      if (!schemaResult.success) {
        allErrors.push(...(schemaResult.errors || []))
      } else {
        validated = schemaResult.data
      }
    } else {
      validated = {
        body: {} as TBody,
        query: {} as TQuery,
        params: {} as TParams,
      }
    }

    // The checks look at the request itself, so they also work without a schema
    const { values, isText } =
      config.sql || checkXSS ? await readForChecks(req) : { values: [], isText: false }
    if (values.length > 0 && !config.schema?.body) {
      const parsed = await parseBody(req)
      if (!parsed.success) allErrors.push(...parsed.errors)
    }

    // 4. SQL injection detection
    for (const body of config.sql ? values : []) {
      const sqlDetections = detectSQLInjectionInObject(body, {
        fields: isText ? undefined : config.sql?.fields,
        deep: config.sql?.deep,
        customPatterns: config.sql?.customPatterns,
        minSeverity: config.sql?.minSeverity,
      })

      if (sqlDetections.length > 0 && config.sql?.mode !== 'detect') {
        allErrors.push(...sqlDetections.map(d => ({
          field: d.field,
          code: 'sql_injection',
          message: `Potential SQL injection detected: ${d.pattern}`,
        })))
      }
    }

    // 5. XSS detection
    for (const body of checkXSS ? values : []) {
      walkObject(body, (value, path) => {
        if (!isText && xss.fields && xss.fields.length > 0) {
          const fieldName = getFieldName(path)
          if (!xss.fields.includes(fieldName)) {
            return value
          }
        }

        if (detectXSS(value)) {
          allErrors.push({
            field: path,
            code: 'xss_detected',
            message: 'Potentially malicious content detected',
          })
        }

        return value
      }, '')
    }

    // Return errors
    if (allErrors.length > 0) {
      const onError = config.onError || ((_, errors) => defaultValidationErrorResponse(errors))
      return onError(req, allErrors)
    }

    return handler(req, { ...(ctx as T), validated: validated!, files })
  }
}
