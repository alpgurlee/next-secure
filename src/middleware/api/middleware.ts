/**
 * Combined API Security Middleware
 * @module nextjs-secure/api
 */

import type { NextRequest } from 'next/server'
import type {
  APIProtectionOptions,
  APIProtectionResult,
  APISecurityError,
  APIProtectionPreset,
} from './types'
import { API_PROTECTION_PRESETS } from './types'
import { verifySignature } from './signing'
import { checkReplay, getGlobalNonceStore } from './replay'
import { validateTimestamp } from './timestamp'
import { validateVersion, addDeprecationHeaders } from './versioning'
import { checkIdempotency, withIdempotency as wrapIdempotency, getGlobalIdempotencyStore } from './idempotency'

// ============================================================================
// Combined API Protection
// ============================================================================

/**
 * Check all API security measures
 */
export async function checkAPIProtection(
  req: NextRequest,
  options: APIProtectionOptions
): Promise<APIProtectionResult> {
  const result: APIProtectionResult = {
    passed: true,
  }

  // The nonce that is checked has to be the one that is signed
  const nonceHeader =
    (options.replay && options.replay.nonceHeader) || (options.signing && options.signing.nonceHeader) || undefined

  // 1. Timestamp validation (check first - fastest)
  if (options.timestamp) {
    const timestampResult = validateTimestamp(req, options.timestamp)
    result.timestamp = timestampResult

    if (!timestampResult.valid) {
      result.passed = false
      result.error = {
        type: 'timestamp',
        message: timestampResult.reason || 'Invalid timestamp',
      }
      return result
    }
  }

  // 2. Signature verification
  if (options.signing) {
    const signingResult = await verifySignature(req, { ...options.signing, nonceHeader })
    result.signing = signingResult

    if (!signingResult.valid) {
      result.passed = false
      result.error = {
        type: 'signing',
        message: signingResult.reason || 'Invalid signature',
      }
      return result
    }
  }

  // 3. Replay prevention (after the signature, so that forged requests cannot use up nonces)
  if (options.replay) {
    const replayOpts = options.replay
    const replayResult = await checkReplay(req, {
      ...replayOpts,
      nonceHeader,
      store: replayOpts.store || getGlobalNonceStore(),
    })
    result.replay = replayResult

    if (replayResult.isReplay) {
      result.passed = false
      result.error = {
        type: 'replay',
        message: 'Request replay detected',
        details: { nonce: replayResult.nonce },
      }
      return result
    }

    if (replayResult.reason && replayOpts.required !== false) {
      result.passed = false
      result.error = {
        type: 'replay',
        message: replayResult.reason,
      }
      return result
    }
  }

  // 4. API versioning
  if (options.versioning) {
    const versionResult = validateVersion(req, options.versioning)
    result.version = versionResult

    if (!versionResult.valid) {
      result.passed = false
      result.error = {
        type: 'versioning',
        message: versionResult.reason || 'Unsupported version',
        details: { version: versionResult.version },
      }
      return result
    }
  }

  // 5. Idempotency (check last - may have side effects)
  if (options.idempotency) {
    const idempotencyOpts = options.idempotency
    const idempotencyResult = await checkIdempotency(req, {
      ...idempotencyOpts,
      store: idempotencyOpts.store || getGlobalIdempotencyStore(),
    })
    result.idempotency = idempotencyResult

    // Error (invalid key format, etc.)
    if (idempotencyResult.reason && !idempotencyResult.isProcessing && !idempotencyResult.fromCache) {
      result.passed = false
      result.error = {
        type: 'idempotency',
        message: idempotencyResult.reason,
        details: { key: idempotencyResult.key },
      }
      return result
    }
  }

  return result
}

// ============================================================================
// Combined Middleware
// ============================================================================

/**
 * Default error response
 */
function defaultErrorResponse(error: APISecurityError): Response {
  const statusMap: Record<APISecurityError['type'], number> = {
    signing: 401,
    replay: 403,
    timestamp: 400,
    versioning: 400,
    idempotency: 400,
  }

  const codeMap: Record<APISecurityError['type'], string> = {
    signing: 'INVALID_SIGNATURE',
    replay: 'REPLAY_DETECTED',
    timestamp: 'INVALID_TIMESTAMP',
    versioning: 'UNSUPPORTED_VERSION',
    idempotency: 'IDEMPOTENCY_ERROR',
  }

  return new Response(
    JSON.stringify({
      error: error.type === 'signing' ? 'Unauthorized' : error.type === 'replay' ? 'Forbidden' : 'Bad Request',
      message: error.message,
      code: codeMap[error.type],
      ...(error.details || {}),
    }),
    {
      status: statusMap[error.type],
      headers: { 'Content-Type': 'application/json' },
    }
  )
}

/**
 * Create combined API protection middleware
 */
export function withAPIProtection<T = unknown>(
  handler: (req: NextRequest, ctx: T) => Response | Promise<Response>,
  options: APIProtectionOptions
): (req: NextRequest, ctx: T) => Promise<Response> {
  return async (req: NextRequest, ctx: T): Promise<Response> => {
    // Check if should skip all checks
    if (options.skip && await options.skip(req)) {
      return handler(req, ctx)
    }

    const { idempotency, versioning } = options
    const onError = options.onError || defaultErrorResponse

    // Idempotency runs last, around the handler, because it has to hold a lock while it works
    const result = await checkAPIProtection(req, { ...options, idempotency: false })
    if (!result.passed && result.error) {
      return onError(result.error)
    }

    const run = async (request: NextRequest, context: T): Promise<Response> => {
      const response = await handler(request, context)
      if (result.version?.status !== 'deprecated' || !versioning) return response

      const { version, sunsetDate } = result.version
      versioning.onDeprecated?.(version!, sunsetDate)
      return versioning.addDeprecationHeaders === false
        ? response
        : addDeprecationHeaders(response, version!, sunsetDate)
    }

    if (!idempotency) return run(req, ctx)

    return wrapIdempotency(run, {
      ...idempotency,
      onError: idempotency.onError ?? (message => onError({ type: 'idempotency', message })),
    })(req, ctx)
  }
}

// ============================================================================
// Preset-based Middleware
// ============================================================================

/**
 * Create API protection middleware using preset
 */
export function withAPIProtectionPreset<T = unknown>(
  handler: (req: NextRequest, ctx: T) => Response | Promise<Response>,
  preset: APIProtectionPreset,
  overrides: Partial<APIProtectionOptions> = {}
): (req: NextRequest, ctx: T) => Promise<Response> {
  const presetConfig = API_PROTECTION_PRESETS[preset]
  // An undefined override must not switch a check off
  const given = Object.fromEntries(Object.entries(overrides).filter(([, value]) => value !== undefined))
  const mergedOptions: APIProtectionOptions = { ...presetConfig, ...given }

  // Handle nested options merging (only merge if both preset and override have objects, not false)
  if (presetConfig.signing && typeof presetConfig.signing === 'object' &&
      overrides.signing && typeof overrides.signing === 'object') {
    mergedOptions.signing = { ...presetConfig.signing, ...overrides.signing }
  }
  if (presetConfig.replay && typeof presetConfig.replay === 'object' &&
      overrides.replay && typeof overrides.replay === 'object') {
    mergedOptions.replay = { ...presetConfig.replay, ...overrides.replay }
  }
  if (presetConfig.timestamp && typeof presetConfig.timestamp === 'object' &&
      overrides.timestamp && typeof overrides.timestamp === 'object') {
    mergedOptions.timestamp = { ...presetConfig.timestamp, ...overrides.timestamp }
  }
  if (presetConfig.idempotency && typeof presetConfig.idempotency === 'object' &&
      overrides.idempotency && typeof overrides.idempotency === 'object') {
    mergedOptions.idempotency = { ...presetConfig.idempotency, ...overrides.idempotency }
  }

  return withAPIProtection(handler, mergedOptions)
}

// ============================================================================
// Convenience Exports
// ============================================================================

// Re-export individual middleware for selective use
export { withRequestSigning } from './signing'
export { withReplayPrevention } from './replay'
export { withTimestamp } from './timestamp'
export { withAPIVersion } from './versioning'
export { withIdempotency } from './idempotency'
