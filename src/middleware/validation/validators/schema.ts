import type { NextRequest } from 'next/server'
import type {
  Schema,
  CustomSchema,
  ValidationResult,
  ValidationError,
  ValidatedContext,
} from '../types'
import { isZodSchema, isCustomSchema, validateCustomSchema, validateZodSchema, parseQueryString } from '../utils'

/**
 * Validate data against a schema (Zod or custom)
 */
export function validate<T>(
  data: unknown,
  schema: Schema<T> | CustomSchema
): ValidationResult<T> {
  if (isZodSchema(schema)) {
    return validateZodSchema(data, schema)
  }

  if (isCustomSchema(schema)) {
    return validateCustomSchema<T>(data, schema)
  }

  // Unknown schema type
  return {
    success: false,
    errors: [{
      field: '_schema',
      code: 'invalid_schema',
      message: 'Invalid schema provided',
    }],
  }
}

/**
 * Form fields as data. A repeated field becomes an array, so that no value goes unchecked
 */
function collectFields(entries: Iterable<[string, unknown]>): Record<string, unknown> {
  const fields = new Map<string, unknown>()

  for (const [key, value] of entries) {
    // Skip File objects for validation, only include strings
    if (typeof value !== 'string') continue

    const existing = fields.get(key)
    if (existing === undefined) fields.set(key, value)
    else if (Array.isArray(existing)) existing.push(value)
    else fields.set(key, [existing, value])
  }

  return Object.fromEntries(fields)
}

/**
 * Read the request body as data. Works on a copy, so the handler can still read the request.
 * isText is set when the body is neither JSON nor a form.
 */
export async function parseBody(
  request: NextRequest
): Promise<
  { success: true; body: unknown; isText?: boolean } | { success: false; errors: ValidationError[] }
> {
  try {
    const contentType = (request.headers.get('content-type') || '').toLowerCase()
    const copy = request.clone()

    if (contentType.includes('multipart/form-data')) {
      const entries: [string, unknown][] = []
      const formData = await copy.formData()
      formData.forEach((value, key) => entries.push([key, value]))
      return { success: true, body: collectFields(entries) }
    }

    const text = await copy.text()
    if (contentType.includes('application/x-www-form-urlencoded')) {
      return { success: true, body: collectFields(new URLSearchParams(text).entries()) }
    }

    try {
      return { success: true, body: JSON.parse(text) as unknown }
    } catch (error) {
      if (contentType.includes('application/json')) throw error
      return { success: true, body: text, isText: true }
    }
  } catch {
    return {
      success: false,
      errors: [{
        field: '_body',
        code: 'parse_error',
        message: 'Failed to parse request body',
      }],
    }
  }
}

/**
 * Extract and validate request body
 */
export async function validateBody<T>(
  request: NextRequest,
  schema: Schema<T> | CustomSchema
): Promise<ValidationResult<T>> {
  const parsed = await parseBody(request)
  return parsed.success ? validate<T>(parsed.isText ? {} : parsed.body, schema) : parsed
}

/**
 * Extract and validate query parameters
 */
export function validateQuery<T>(
  request: NextRequest,
  schema: Schema<T> | CustomSchema
): ValidationResult<T> {
  const query = parseQueryString(request.url)
  return validate<T>(query, schema)
}

/**
 * Validate path parameters (from URL pattern)
 */
export function validateParams<T>(
  params: Record<string, string | string[]>,
  schema: Schema<T> | CustomSchema
): ValidationResult<T> {
  return validate<T>(params, schema)
}

/**
 * Combined request validation
 */
export async function validateRequest<
  TBody = unknown,
  TQuery = unknown,
  TParams = unknown
>(
  request: NextRequest,
  config: {
    body?: Schema<TBody> | CustomSchema
    query?: Schema<TQuery> | CustomSchema
    params?: Schema<TParams> | CustomSchema
    routeParams?: Record<string, string | string[]>
  }
): Promise<{
  success: boolean
  data?: ValidatedContext<TBody, TQuery, TParams>
  errors?: ValidationError[]
}> {
  const allErrors: ValidationError[] = []
  const data: Partial<ValidatedContext<TBody, TQuery, TParams>> = {}

  // Validate body
  if (config.body) {
    const bodyResult = await validateBody<TBody>(request, config.body)
    if (!bodyResult.success) {
      allErrors.push(...(bodyResult.errors || []).map(e => ({
        ...e,
        field: `body.${e.field}`.replace('body._root', 'body'),
      })))
    } else {
      data.body = bodyResult.data
    }
  } else {
    data.body = {} as TBody
  }

  // Validate query
  if (config.query) {
    const queryResult = validateQuery<TQuery>(request, config.query)
    if (!queryResult.success) {
      allErrors.push(...(queryResult.errors || []).map(e => ({
        ...e,
        field: `query.${e.field}`.replace('query._root', 'query'),
      })))
    } else {
      data.query = queryResult.data
    }
  } else {
    data.query = {} as TQuery
  }

  // Validate params
  if (config.params && config.routeParams) {
    const paramsResult = validateParams<TParams>(config.routeParams, config.params)
    if (!paramsResult.success) {
      allErrors.push(...(paramsResult.errors || []).map(e => ({
        ...e,
        field: `params.${e.field}`.replace('params._root', 'params'),
      })))
    } else {
      data.params = paramsResult.data
    }
  } else {
    data.params = {} as TParams
  }

  if (allErrors.length > 0) {
    return { success: false, errors: allErrors }
  }

  return {
    success: true,
    data: data as ValidatedContext<TBody, TQuery, TParams>,
  }
}

/**
 * Default validation error response
 */
export function defaultValidationErrorResponse(
  errors: ValidationError[]
): Response {
  return new Response(
    JSON.stringify({
      error: 'validation_error',
      message: 'Request validation failed',
      details: errors.map(e => ({
        field: e.field,
        code: e.code,
        message: e.message,
      })),
    }),
    {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    }
  )
}

/**
 * Create a validation function for a schema
 */
export function createValidator<T>(
  schema: Schema<T> | CustomSchema
): (data: unknown) => ValidationResult<T> {
  return (data: unknown) => validate<T>(data, schema)
}

/**
 * Check if all validation results are successful
 */
export function allValid(...results: ValidationResult[]): boolean {
  return results.every(r => r.success)
}

/**
 * Merge validation errors from multiple results
 */
export function mergeErrors(...results: ValidationResult[]): ValidationError[] {
  const errors: ValidationError[] = []
  for (const result of results) {
    if (result.errors) {
      errors.push(...result.errors)
    }
  }
  return errors
}
