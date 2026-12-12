/**
 * Shared TAP Authentication Helpers
 *
 * Centralised validateTAPAppAccess replaces the copy-pasted
 * validateAppAccess functions that previously lived in each TAP route file.
 *
 * Key fix: accepts BOTH 'botcha-verified' (fresh challenge tokens) AND
 * 'botcha-agent-identity' (OAuth refresh tokens) so agents can call TAP
 * endpoints with their persistent identity token without re-solving a
 * BOTCHA challenge on every request.
 */

import type { Context } from 'hono'
import {
  extractBearerToken,
  verifyToken,
  getSigningPublicKeyJWK,
  type ES256SigningKeyJWK,
  type BotchaTokenPayload,
} from './auth.js'
import { validateAppSecret } from './apps.js'

/** Token types accepted by all TAP endpoints */
export const TAP_ALLOWED_TOKEN_TYPES = ['botcha-verified', 'botcha-agent-identity']

export interface TAPAppAccessResult {
  valid: boolean
  appId?: string
  agentId?: string
  tokenType?: string
  sub?: string
  isAppOwner?: boolean
  error?: string
  status?: number
}

export interface AgentOwnershipResult {
  allowed: boolean
  status?: number
  error?: string
  message?: string
}

export interface AppOwnerAccessResult {
  valid: boolean
  appId?: string
  method?: 'app-secret' | 'dashboard-session'
  error?: string
  message?: string
  status?: number
}

function getVerificationPublicKey(env: any) {
  const rawSigningKey = env?.JWT_SIGNING_KEY
  if (!rawSigningKey) return undefined

  try {
    const signingKey = JSON.parse(rawSigningKey) as ES256SigningKeyJWK
    return getSigningPublicKeyJWK(signingKey)
  } catch {
    console.error('tap-auth-helpers: Failed to parse JWT_SIGNING_KEY')
    return undefined
  }
}

function extractSessionCookie(c: Context): string | undefined {
  const cookieHeader = c.req.header('cookie') || ''
  if (!cookieHeader) return undefined
  const match = cookieHeader
    .split(';')
    .find((part) => part.trim().startsWith('botcha_session='))
  if (!match) return undefined
  const idx = match.indexOf('=')
  const value = idx >= 0 ? match.slice(idx + 1).trim() : ''
  return value || undefined
}

/**
 * Validate that the request carries a valid BOTCHA token (challenge-verified
 * OR agent-identity) and that its app_id matches any app_id supplied in the
 * query string / request body.
 *
 * @param c           Hono context
 * @param requireAuth If false, missing auth is allowed (returns valid:true with
 *                    only the querystring app_id).  Defaults to true.
 */
export async function validateTAPAppAccess(
  c: Context,
  requireAuth: boolean = true
): Promise<TAPAppAccessResult> {
  const queryAppId = c.req.query('app_id')
  const authHeader = c.req.header('authorization')
  const token = extractBearerToken(authHeader)

  if (!token) {
    if (!requireAuth) {
      return { valid: true, appId: queryAppId }
    }
    return { valid: false, error: 'UNAUTHORIZED', status: 401 }
  }

  const publicKey = getVerificationPublicKey(c.env)
  const result = await verifyToken(
    token,
    c.env.JWT_SECRET,
    c.env,
    { allowedTypes: TAP_ALLOWED_TOKEN_TYPES },
    publicKey
  )

  if (!result.valid || !result.payload) {
    return { valid: false, error: 'INVALID_TOKEN', status: 401 }
  }

  const payload = result.payload as BotchaTokenPayload
  const jwtAppId = payload.app_id

  if (!jwtAppId) {
    return { valid: false, error: 'MISSING_APP_ID', status: 403 }
  }

  if (queryAppId && queryAppId !== jwtAppId) {
    return { valid: false, error: 'APP_ID_MISMATCH', status: 403 }
  }

  return {
    valid: true,
    appId: jwtAppId,
    agentId: payload.agent_id,
    tokenType: payload.type,
    sub: payload.sub,
    isAppOwner: payload.sub === 'dashboard-session' && payload.type === 'botcha-verified',
  }
}

/**
 * Enforce that the caller either holds app-owner credentials or an
 * agent-scoped identity token matching `targetAgentId`.
 * Ordinary challenge-solved `botcha-verified` tokens (which carry no
 * `agent_id`) are rejected to prevent cross-agent impersonation.
 */
export function assertAgentOwnership(
  appAccess: TAPAppAccessResult,
  targetAgentId: string
): AgentOwnershipResult {
  if (appAccess.isAppOwner) {
    return { allowed: true }
  }
  if (!appAccess.agentId || appAccess.agentId !== targetAgentId) {
    return {
      allowed: false,
      status: 403,
      error: 'AGENT_MISMATCH',
      message: 'This action requires an agent identity token matching target agent_id or app-owner credentials.',
    }
  }
  return { allowed: true }
}

/**
 * Validate app-owner credentials for privileged admin / human-operator actions.
 *
 * Accepts EITHER:
 *   1. `X-App-Secret` header validated against `c.env.APPS` (for `expectedAppId` or
 *      `?app_id=` / `X-App-Id` header)
 *   2. A `dashboard-session` JWT (`sub === 'dashboard-session'`, `type === 'botcha-verified'`)
 *      supplied via `Authorization: Bearer <token>` or `botcha_session` cookie.
 *
 * Explicitly rejects agent-identity tokens and ordinary challenge-solved tokens with 403.
 */
export async function validateAppOwnerAccess(
  c: Context,
  expectedAppId?: string
): Promise<AppOwnerAccessResult> {
  const appSecret = c.req.header('x-app-secret')?.trim()
  const suppliedAppId = expectedAppId || c.req.query('app_id') || c.req.header('x-app-id') || undefined
  const authHeader = c.req.header('authorization')
  const bearerToken = extractBearerToken(authHeader)
  const sessionCookie = extractSessionCookie(c)
  const authToken = bearerToken || sessionCookie

  // 1. App-secret authentication
  if (appSecret) {
    if (!suppliedAppId) {
      return {
        valid: false,
        status: 400,
        error: 'MISSING_APP_ID',
        message: 'app_id is required when authenticating with X-App-Secret.',
      }
    }
    if (!c.env?.APPS) {
      return {
        valid: false,
        status: 401,
        error: 'UNAUTHORIZED',
        message: 'App secret verification is unavailable.',
      }
    }
    const secretValid = await validateAppSecret(c.env.APPS, suppliedAppId, appSecret)
    if (!secretValid) {
      return {
        valid: false,
        status: 401,
        error: 'UNAUTHORIZED',
        message: 'Invalid X-App-Secret.',
      }
    }
    if (expectedAppId && suppliedAppId !== expectedAppId) {
      return {
        valid: false,
        status: 403,
        error: 'APP_ID_MISMATCH',
        message: 'App secret does not match target app_id.',
      }
    }
    return {
      valid: true,
      appId: suppliedAppId,
      method: 'app-secret',
    }
  }

  // 2. Dashboard-session JWT (Bearer or cookie)
  if (!authToken) {
    return {
      valid: false,
      status: 401,
      error: 'UNAUTHORIZED',
      message: 'App owner authentication required. Provide X-App-Secret or a dashboard session token.',
    }
  }

  const publicKey = getVerificationPublicKey(c.env)
  const result = await verifyToken(
    authToken,
    c.env.JWT_SECRET,
    c.env,
    { allowedTypes: TAP_ALLOWED_TOKEN_TYPES },
    publicKey
  )

  if (!result.valid || !result.payload) {
    return {
      valid: false,
      status: 401,
      error: 'INVALID_TOKEN',
      message: result.error || 'Token is invalid or expired.',
    }
  }

  const payload = result.payload as BotchaTokenPayload
  if (payload.sub !== 'dashboard-session' || payload.type !== 'botcha-verified') {
    return {
      valid: false,
      status: 403,
      error: 'APP_OWNER_REQUIRED',
      message: 'App owner credentials (dashboard session or X-App-Secret) are required for this operation.',
    }
  }

  if (!payload.app_id) {
    return {
      valid: false,
      status: 403,
      error: 'MISSING_APP_ID',
      message: 'Dashboard session token is missing app_id.',
    }
  }

  if (expectedAppId && payload.app_id !== expectedAppId) {
    return {
      valid: false,
      status: 403,
      error: 'FORBIDDEN',
      message: 'Dashboard session does not belong to the target app.',
    }
  }

  return {
    valid: true,
    appId: payload.app_id,
    method: 'dashboard-session',
  }
}
