/**
 * BOTCHA Token Verification
 * 
 * Core verification logic for BOTCHA JWT tokens.
 * Supports both JWKS-based (ES256, recommended) and shared-secret (HS256, legacy) verification.
 * Validates signature, expiry, type, audience, issuer, and client IP claims.
 */

import { jwtVerify, createRemoteJWKSet } from 'jose';
import type { JWTVerifyResult, KeyLike, FlattenedJWSInput, JWSHeaderParameters } from 'jose';
import type { BotchaTokenPayload, BotchaVerifyOptions, VerificationResult } from './types.js';

export type { BotchaTokenPayload, BotchaVerifyOptions, VerificationResult, VerificationContext } from './types.js';

/**
 * Cache for JWKS key sets, keyed by URL.
 * createRemoteJWKSet already handles internal caching and rotation,
 * so we just avoid re-creating the function on every call.
 */
type JwksResolver = (
  protectedHeader?: JWSHeaderParameters,
  token?: FlattenedJWSInput
) => Promise<KeyLike | Uint8Array>;

type JwksCacheEntry = {
  resolver: JwksResolver;
  expiresAt: number;
};

const DEFAULT_JWKS_CACHE_TTL_SECONDS = 3600;
const MAX_JWKS_CACHE_SIZE = 100;
const jwksCache = new Map<string, JwksCacheEntry>();

/**
 * Check whether a dotted-quad IPv4 string belongs to a private, loopback,
 * link-local (including cloud metadata 169.254.169.254), CGNAT, multicast,
 * or reserved range.
 */
function isPrivateOrReservedIPv4(hostname: string): boolean {
  const parts = hostname.split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;

  const [a, b, c] = nums;
  if (a === 0) return true; // 0.0.0.0/8 ("this network")
  if (a === 10) return true; // 10.0.0.0/8 (RFC 1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC 1918)
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 (IETF protocol)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC 1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return false;
}

/**
 * Validate JWKS URL to prevent SSRF:
 * - Must use https:// protocol without embedded credentials
 * - Rejects IPv6 literals, loopback, private, link-local, metadata, and internal/single-label hosts
 */
function validateJwksUrl(jwksUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(jwksUrl);
  } catch {
    throw new Error('Invalid jwksUrl: must be a valid URL');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Invalid jwksUrl: must use https:// protocol');
  }

  if (parsed.username || parsed.password) {
    throw new Error('Invalid jwksUrl: embedded credentials are not allowed');
  }

  const rawHost = parsed.hostname.toLowerCase();
  if (!rawHost) {
    throw new Error('Invalid jwksUrl: missing hostname');
  }

  // Reject all IPv6 literal hosts (loopback [::1], IPv4-mapped [::ffff:...], ULA, link-local, etc.)
  if (rawHost.startsWith('[') || rawHost.includes(':')) {
    throw new Error('Invalid jwksUrl: IPv6 literal hosts are not allowed');
  }

  const hostname = rawHost.replace(/\.+$/, '');
  if (
    !hostname ||
    !hostname.includes('.') ||
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname === 'metadata' ||
    hostname === 'metadata.google.internal' ||
    isPrivateOrReservedIPv4(hostname)
  ) {
    throw new Error('Invalid jwksUrl: loopback, private, link-local, and metadata hosts are not allowed');
  }

  return parsed;
}

/**
 * Get or create a cached JWKS key set function for the given URL.
 */
function getJWKS(jwksUrl: string, jwksCacheTtl?: number): JwksResolver {
  const parsedUrl = validateJwksUrl(jwksUrl);
  const ttlSeconds = Math.max(1, jwksCacheTtl ?? DEFAULT_JWKS_CACHE_TTL_SECONDS);
  const now = Date.now();
  const cacheKey = `${jwksUrl}::${ttlSeconds}`;
  const cached = jwksCache.get(cacheKey);

  if (cached && cached.expiresAt > now) {
    return cached.resolver;
  }

  // Bound cache size: prune expired entries first, then evict oldest
  if (jwksCache.size >= MAX_JWKS_CACHE_SIZE) {
    for (const [k, v] of jwksCache) {
      if (v.expiresAt <= now) {
        jwksCache.delete(k);
      }
    }
    if (jwksCache.size >= MAX_JWKS_CACHE_SIZE) {
      const oldestKey = jwksCache.keys().next().value;
      if (oldestKey !== undefined) {
        jwksCache.delete(oldestKey);
      }
    }
  }

  const resolver = createRemoteJWKSet(parsedUrl, {
    cacheMaxAge: ttlSeconds * 1000,
  });
  jwksCache.set(cacheKey, {
    resolver,
    expiresAt: now + ttlSeconds * 1000,
  });

  return resolver;
}

/**
 * Verify a BOTCHA JWT token
 * 
 * Checks:
 * - Token signature (ES256 via JWKS, or HS256 via shared secret)
 * - Token expiry
 * - Token type (must be 'botcha-verified')
 * - Issuer claim (validated as 'botcha.ai' when using JWKS mode)
 * - Audience claim (if options.audience provided)
 * - Client IP binding (if options.requireIp and options.clientIp provided)
 * - Revocation status (if options.checkRevocation provided)
 * 
 * If both `jwksUrl` and `secret` are provided, JWKS is tried first with
 * a fallback to shared-secret verification.
 * 
 * @param token - JWT token to verify
 * @param options - Verification options (at least one of `secret` or `jwksUrl` required)
 * @param clientIp_ - Optional client IP for validation
 * @returns Verification result with valid flag, payload, and error message
 */
export async function verifyBotchaToken(
  token: string,
  options: BotchaVerifyOptions,
  clientIp_?: string
): Promise<VerificationResult> {
  // Validate that at least one verification method is provided
  if (!options.secret && !options.jwksUrl) {
    return {
      valid: false,
      error: 'Configuration error: at least one of "secret" or "jwksUrl" must be provided',
    };
  }

  try {
    let payload: JWTVerifyResult['payload'];
    let verifiedViaJwks = false;

    if (options.jwksUrl && options.secret) {
      // Both provided: try JWKS first, fall back to secret only on non-expiry errors
      try {
        payload = (await verifyWithJWKS(token, options.jwksUrl, options.jwksCacheTtl)).payload;
        verifiedViaJwks = true;
      } catch (jwksError: any) {
        if (
          jwksError?.code === 'ERR_JWT_EXPIRED' ||
          (jwksError instanceof Error && jwksError.message.startsWith('Invalid jwksUrl:'))
        ) {
          throw jwksError;
        }
        payload = (await verifyWithSecret(token, options.secret)).payload;
      }
    } else if (options.jwksUrl) {
      // JWKS-only mode
      const result = await verifyWithJWKS(token, options.jwksUrl, options.jwksCacheTtl);
      payload = result.payload;
      verifiedViaJwks = true;
    } else {
      // Secret-only mode (legacy)
      payload = (await verifyWithSecret(token, options.secret!)).payload;
    }

    // Validate issuer: enforced in JWKS-only and dual-mode JWKS (defaults to 'botcha.ai'),
    // and in secret-only mode whenever options.issuer is explicitly specified.
    const expectedIssuer = options.issuer ?? (verifiedViaJwks ? 'botcha.ai' : undefined);
    if (expectedIssuer) {
      const iss = payload.iss as string | undefined;
      if (!iss || iss !== expectedIssuer) {
        return {
          valid: false,
          error: `Invalid issuer claim. Expected "${expectedIssuer}", got "${iss || 'none'}"`,
        };
      }
    }

    // Check token type (must be access token, not refresh token)
    if (payload.type !== 'botcha-verified') {
      return {
        valid: false,
        error: 'Invalid token type. Expected botcha-verified token.',
      };
    }

    const jti = payload.jti as string | undefined;

    // Check revocation status (if callback provided)
    if (jti && options.checkRevocation) {
      try {
        const isRevoked = await options.checkRevocation(jti);
        if (isRevoked) {
          return {
            valid: false,
            error: 'Token has been revoked',
          };
        }
      } catch (error) {
        // Fail-open: if revocation check fails, log and allow token to proceed
        console.error('Failed to check revocation status:', error);
      }
    }

    // Validate audience claim (if required) — supports string or string[] per RFC 7519
    if (options.audience) {
      const tokenAud = payload.aud;
      const audMatches = Array.isArray(tokenAud)
        ? tokenAud.includes(options.audience)
        : tokenAud === options.audience;
      if (!audMatches) {
        const gotAud = Array.isArray(tokenAud) ? tokenAud.join(', ') : tokenAud || 'none';
        return {
          valid: false,
          error: `Invalid audience claim. Expected "${options.audience}", got "${gotAud}"`,
        };
      }
    }

    // Validate client IP binding (fail closed when requireIp is true and client IP is missing/empty)
    const rawClientIp = options.clientIp ?? clientIp_;
    const effectiveClientIp = typeof rawClientIp === 'string' ? rawClientIp.trim() : '';
    if (options.requireIp && !effectiveClientIp) {
      return {
        valid: false,
        error: 'Client IP required for IP binding verification',
      };
    }
    if (effectiveClientIp && (options.requireIp || options.clientIp !== undefined)) {
      const tokenIp = payload.client_ip as string | undefined;
      if (!tokenIp || tokenIp !== effectiveClientIp) {
        return {
          valid: false,
          error: 'Client IP mismatch',
        };
      }
    }

    // Token is valid
    return {
      valid: true,
      payload: {
        sub: payload.sub || '',
        iat: payload.iat || 0,
        exp: payload.exp || 0,
        jti: jti || '',
        type: payload.type as 'botcha-verified',
        solveTime: payload.solveTime as number,
        aud: payload.aud as string | string[] | undefined,
        client_ip: payload.client_ip as string | undefined,
      },
    };
  } catch (error) {
    return {
      valid: false,
      error: error instanceof Error ? error.message : 'Invalid token',
    };
  }
}

/**
 * Verify token using JWKS (asymmetric, ES256 only).
 */
async function verifyWithJWKS(
  token: string,
  jwksUrl: string,
  jwksCacheTtl?: number
): Promise<JWTVerifyResult> {
  const jwks = getJWKS(jwksUrl, jwksCacheTtl);
  return jwtVerify(token, jwks, {
    algorithms: ['ES256'],
  });
}

/**
 * Verify token using a shared secret (symmetric, HS256).
 */
async function verifyWithSecret(token: string, secret: string): Promise<JWTVerifyResult> {
  const encoder = new TextEncoder();
  const secretKey = encoder.encode(secret);
  return jwtVerify(token, secretKey, {
    algorithms: ['HS256'],
  });
}

/**
 * Extract Bearer token from Authorization header
 * 
 * @param authHeader - Authorization header value
 * @returns Extracted token or null if not found
 */
export function extractBearerToken(authHeader?: string): string | null {
  if (!authHeader) return null;
  
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  return match ? match[1] : null;
}
