import type { NextRequest } from 'next/server'
import type { RouteHandler, WrappedHandler } from '../../core/types'
import type {
  AuthConfig,
  AuthUser,
  AuthError,
  JWTConfig,
  JWTPayload,
  APIKeyConfig,
  SessionConfig,
  RBACConfig,
} from './types'
import { verifyJWT, extractBearerToken } from './jwt'

interface AuthContext {
  user: AuthUser
  token?: string
}

/**
 * Default mapping of token claims to a user
 */
function payloadToUser(payload: JWTPayload): AuthUser {
  return {
    id: payload.sub || '',
    email: payload.email as string | undefined,
    name: payload.name as string | undefined,
    roles: payload.roles as string[] | undefined,
    permissions: payload.permissions as string[] | undefined,
  }
}

/**
 * Default error response
 */
function defaultErrorResponse(_req: NextRequest, error: AuthError): Response {
  return new Response(
    JSON.stringify({
      error: error.code,
      message: error.message,
    }),
    {
      status: error.status,
      headers: { 'Content-Type': 'application/json' },
    }
  )
}

/**
 * Extract token from request
 */
async function getTokenFromRequest(
  req: NextRequest,
  config?: JWTConfig
): Promise<string | null> {
  // Custom extractor
  if (config?.getToken) {
    return config.getToken(req)
  }

  // Default: Authorization header
  return extractBearerToken(req.headers.get('authorization'))
}

/**
 * JWT Authentication middleware
 */
// The overload without T lets TypeScript infer `ctx` through nested middleware
export function withJWT(handler: RouteHandler<AuthContext>, config: JWTConfig): (req: NextRequest, ctx?: unknown) => Promise<Response>
export function withJWT<T>(handler: RouteHandler<T & AuthContext>, config: JWTConfig): WrappedHandler<T>
export function withJWT<T>(
  handler: RouteHandler<T & AuthContext>,
  config: JWTConfig
): WrappedHandler<T> {
  const secret = config.secret || process.env.JWT_SECRET
  const effectiveConfig = { ...config, secret }

  return async (req, ctx) => {
    const token = await getTokenFromRequest(req, effectiveConfig)

    if (!token) {
      return defaultErrorResponse(req, {
        code: 'missing_token',
        message: 'Authentication required',
        status: 401,
      })
    }

    const { payload, error } = await verifyJWT(token, effectiveConfig)

    if (error) {
      return defaultErrorResponse(req, error)
    }

    // Map payload to user
    const user = await (effectiveConfig.mapUser ?? payloadToUser)(payload)

    return handler(req, { ...(ctx as T), user, token })
  }
}

/**
 * API Key Authentication middleware
 */
export function withAPIKey(handler: RouteHandler<AuthContext>, config: APIKeyConfig): (req: NextRequest, ctx?: unknown) => Promise<Response>
export function withAPIKey<T>(handler: RouteHandler<T & AuthContext>, config: APIKeyConfig): WrappedHandler<T>
export function withAPIKey<T>(
  handler: RouteHandler<T & AuthContext>,
  config: APIKeyConfig
): WrappedHandler<T> {
  const headerName = config.headerName || 'x-api-key'
  const queryParam = config.queryParam || 'api_key'

  return async (req, ctx) => {
    // Try header first
    let apiKey = req.headers.get(headerName)

    // Try query param
    if (!apiKey) {
      const url = new URL(req.url)
      apiKey = url.searchParams.get(queryParam)
    }

    if (!apiKey) {
      return defaultErrorResponse(req, {
        code: 'missing_api_key',
        message: 'API key required',
        status: 401,
      })
    }

    const user = await config.validate(apiKey, req)

    if (!user) {
      return defaultErrorResponse(req, {
        code: 'invalid_api_key',
        message: 'Invalid API key',
        status: 401,
      })
    }

    return handler(req, { ...(ctx as T), user })
  }
}

/**
 * Session/Cookie Authentication middleware
 */
export function withSession(handler: RouteHandler<AuthContext>, config: SessionConfig): (req: NextRequest, ctx?: unknown) => Promise<Response>
export function withSession<T>(handler: RouteHandler<T & AuthContext>, config: SessionConfig): WrappedHandler<T>
export function withSession<T>(
  handler: RouteHandler<T & AuthContext>,
  config: SessionConfig
): WrappedHandler<T> {
  const cookieName = config.cookieName || 'session'

  return async (req, ctx) => {
    const sessionId = req.cookies.get(cookieName)?.value

    if (!sessionId) {
      return defaultErrorResponse(req, {
        code: 'missing_session',
        message: 'Session required',
        status: 401,
      })
    }

    const user = await config.validate(sessionId, req)

    if (!user) {
      return defaultErrorResponse(req, {
        code: 'invalid_session',
        message: 'Invalid or expired session',
        status: 401,
      })
    }

    return handler(req, { ...(ctx as T), user })
  }
}

/**
 * Role-based access control middleware
 * Must be used after authentication middleware
 */
export function withRoles(handler: RouteHandler<AuthContext>, config: RBACConfig): (req: NextRequest, ctx: AuthContext) => Promise<Response>
export function withRoles<T>(handler: RouteHandler<T & AuthContext>, config: RBACConfig): (req: NextRequest, ctx: T & AuthContext) => Promise<Response>
export function withRoles<T>(
  handler: RouteHandler<T & AuthContext>,
  config: RBACConfig
): (req: NextRequest, ctx: T & AuthContext) => Promise<Response> {
  return async (req, ctx) => {
    const { user } = ctx

    // Get user roles
    const userRoles = config.getUserRoles
      ? config.getUserRoles(user)
      : user.roles || []

    // Check required roles (any match)
    if (config.roles && config.roles.length > 0) {
      const hasRole = config.roles.some((role) => userRoles.includes(role))
      if (!hasRole) {
        return defaultErrorResponse(req, {
          code: 'insufficient_roles',
          message: 'Insufficient permissions',
          status: 403,
        })
      }
    }

    // Get user permissions
    const userPermissions = config.getUserPermissions
      ? config.getUserPermissions(user)
      : user.permissions || []

    // Check required permissions (all required)
    if (config.permissions && config.permissions.length > 0) {
      const hasAllPermissions = config.permissions.every((perm) =>
        userPermissions.includes(perm)
      )
      if (!hasAllPermissions) {
        return defaultErrorResponse(req, {
          code: 'insufficient_permissions',
          message: 'Insufficient permissions',
          status: 403,
        })
      }
    }

    // Custom authorization
    if (config.authorize) {
      const authorized = await config.authorize(user, req)
      if (!authorized) {
        return defaultErrorResponse(req, {
          code: 'unauthorized',
          message: 'Unauthorized',
          status: 403,
        })
      }
    }

    return handler(req, ctx)
  }
}

/**
 * Combined auth middleware with multiple strategies
 */
export function withAuth(handler: RouteHandler<AuthContext>, config: AuthConfig): (req: NextRequest, ctx?: unknown) => Promise<Response>
export function withAuth<T>(handler: RouteHandler<T & AuthContext>, config: AuthConfig): WrappedHandler<T>
export function withAuth<T>(
  handler: RouteHandler<T & AuthContext>,
  config: AuthConfig
): WrappedHandler<T> {
  const onError = config.onError || defaultErrorResponse

  return async (req, ctx) => {
    let user: AuthUser | null = null
    let token: string | undefined

    // Try JWT auth
    if (config.jwt) {
      const secret = config.jwt.secret || process.env.JWT_SECRET
      const jwtConfig = { ...config.jwt, secret }
      const jwtToken = await getTokenFromRequest(req, jwtConfig)

      if (jwtToken) {
        const { payload, error } = await verifyJWT(jwtToken, jwtConfig)
        if (!error && payload) {
          user = await (jwtConfig.mapUser ?? payloadToUser)(payload)
          token = jwtToken
        }
      }
    }

    // Try API Key auth
    if (!user && config.apiKey) {
      const headerName = config.apiKey.headerName || 'x-api-key'
      const queryParam = config.apiKey.queryParam || 'api_key'

      let apiKey = req.headers.get(headerName)
      if (!apiKey) {
        const url = new URL(req.url)
        apiKey = url.searchParams.get(queryParam)
      }

      if (apiKey) {
        const apiUser = await config.apiKey.validate(apiKey, req)
        if (apiUser) {
          user = apiUser
        }
      }
    }

    // Try Session auth
    if (!user && config.session) {
      const cookieName = config.session.cookieName || 'session'
      const sessionId = req.cookies.get(cookieName)?.value

      if (sessionId) {
        const sessionUser = await config.session.validate(sessionId, req)
        if (sessionUser) {
          user = sessionUser
        }
      }
    }

    // No authentication found
    if (!user) {
      return onError(req, {
        code: 'unauthorized',
        message: 'Authentication required',
        status: 401,
      })
    }

    // RBAC check
    if (config.rbac) {
      const userRoles = config.rbac.getUserRoles
        ? config.rbac.getUserRoles(user)
        : user.roles || []

      if (config.rbac.roles && config.rbac.roles.length > 0) {
        const hasRole = config.rbac.roles.some((role) => userRoles.includes(role))
        if (!hasRole) {
          return onError(req, {
            code: 'insufficient_roles',
            message: 'Insufficient permissions',
            status: 403,
          })
        }
      }

      const userPermissions = config.rbac.getUserPermissions
        ? config.rbac.getUserPermissions(user)
        : user.permissions || []

      if (config.rbac.permissions && config.rbac.permissions.length > 0) {
        const hasAllPermissions = config.rbac.permissions.every((perm) =>
          userPermissions.includes(perm)
        )
        if (!hasAllPermissions) {
          return onError(req, {
            code: 'insufficient_permissions',
            message: 'Insufficient permissions',
            status: 403,
          })
        }
      }

      if (config.rbac.authorize) {
        const authorized = await config.rbac.authorize(user, req)
        if (!authorized) {
          return onError(req, {
            code: 'unauthorized',
            message: 'Unauthorized',
            status: 403,
          })
        }
      }
    }

    // Success callback
    if (config.onSuccess) {
      await config.onSuccess(req, user)
    }

    return handler(req, { ...(ctx as T), user, token })
  }
}

/**
 * Optional auth - doesn't fail if no auth present
 */
export function withOptionalAuth(handler: RouteHandler<{ user: AuthUser | null; token?: string }>, config: Omit<AuthConfig, 'rbac'>): (req: NextRequest, ctx?: unknown) => Promise<Response>
export function withOptionalAuth<T>(handler: RouteHandler<T & { user: AuthUser | null; token?: string }>, config: Omit<AuthConfig, 'rbac'>): WrappedHandler<T>
export function withOptionalAuth<T>(
  handler: RouteHandler<T & { user: AuthUser | null; token?: string }>,
  config: Omit<AuthConfig, 'rbac'>
): WrappedHandler<T> {
  return async (req, ctx) => {
    let user: AuthUser | null = null
    let token: string | undefined

    // Try JWT auth
    if (config.jwt) {
      const secret = config.jwt.secret || process.env.JWT_SECRET
      const jwtConfig = { ...config.jwt, secret }
      const jwtToken = await getTokenFromRequest(req, jwtConfig)

      if (jwtToken) {
        const { payload, error } = await verifyJWT(jwtToken, jwtConfig)
        if (!error && payload) {
          user = await (jwtConfig.mapUser ?? payloadToUser)(payload)
          token = jwtToken
        }
      }
    }

    // Try API Key auth
    if (!user && config.apiKey) {
      const headerName = config.apiKey.headerName || 'x-api-key'
      let apiKey = req.headers.get(headerName)

      if (apiKey) {
        const apiUser = await config.apiKey.validate(apiKey, req)
        if (apiUser) user = apiUser
      }
    }

    // Try Session auth
    if (!user && config.session) {
      const cookieName = config.session.cookieName || 'session'
      const sessionId = req.cookies.get(cookieName)?.value

      if (sessionId) {
        const sessionUser = await config.session.validate(sessionId, req)
        if (sessionUser) user = sessionUser
      }
    }

    return handler(req, { ...(ctx as T), user, token })
  }
}
