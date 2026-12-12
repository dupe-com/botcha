/**
 * BOTCHA Agent OAuth — Device Authorization Grant
 *
 * Lets an agent get a long-lived refresh token by having the human
 * approve a device code in their browser. After that, the agent
 * re-identifies in any future session with just the refresh token —
 * no tapk_ keypair, no API key, nothing else to manage.
 *
 * Flow:
 *   1. Agent:  POST /v1/oauth/device   { agent_id, app_id }
 *              ← { device_code, user_code: "BOTCHA-XXXX", verification_url, expires_in: 600, interval: 5 }
 *
 *   2. Agent sends human: <verification_uri_complete> (one-click link, no typing needed)
 *
 *   3. Human logs into dashboard, sees pending authorization, clicks Approve.
 *
 *   4. Agent polls: POST /v1/oauth/token { device_code, grant_type: "urn:ietf:params:oauth:grant-type:device_code" }
 *              ← { error: "authorization_pending" }  (keep polling every 5s)
 *              ← { access_token, refresh_token: "brt_...", expires_in: 3600 }  (once approved)
 *
 *   5. Future sessions: POST /v1/agents/auth/refresh { refresh_token: "brt_..." }
 *              ← { access_token, agent_id, app_id }
 *
 * The refresh token is stored in KV and can be revoked from the dashboard.
 * It is tied to a specific agent_id — so it proves both "I am authenticated"
 * and "I am specifically this agent".
 */

import type { Context } from 'hono';
import { getCookie } from 'hono/cookie';
import { SignJWT } from 'jose';
import { extractBearerToken, verifyToken, getSigningPublicKeyJWK, type ES256SigningKeyJWK } from './auth.js';
import { validateAppSecret } from './apps.js';
import { generateDeviceCode } from './dashboard/device-code.js';
import { checkRateLimit, getClientIP } from './rate-limit.js';

type KV = { get(k: string, t?: string): Promise<string | null>; put(k: string, v: string, o?: { expirationTtl?: number }): Promise<void>; delete(k: string): Promise<void> };
type Bindings = { AGENTS: KV; CHALLENGES: KV; APPS?: KV; RATE_LIMITS?: KV; JWT_SECRET: string; JWT_SIGNING_KEY?: string };

const DEVICE_TTL_SEC = 600;    // 10 min for human to approve
const REFRESH_TTL_SEC = 60 * 60 * 24 * 90; // 90 day refresh token
const OAUTH_DEVICE_IP_LIMIT_PER_HOUR = 20;
const OAUTH_DEVICE_AGENT_LIMIT_PER_HOUR = 10;

// ============ STEP 1: Initiate device authorization ============

export async function handleOAuthDevice(c: Context<{ Bindings: Bindings }>) {
  // RFC 8628 device authorization is initiated by an unauthenticated agent;
  // owner authentication is enforced at approval (/device, /v1/oauth/approve).
  // Rate-limit by IP and target agent_id to prevent device-code / KV write spam.
  if (c.env.RATE_LIMITS) {
    const ip = getClientIP(c.req.raw);
    const ipLimit = await checkRateLimit(
      c.env.RATE_LIMITS as any,
      `oauth-device-ip:${ip}`,
      OAUTH_DEVICE_IP_LIMIT_PER_HOUR
    );
    if (!ipLimit.allowed) {
      return c.json(
        {
          error: 'slow_down',
          error_description: 'Too many device authorization requests from this IP. Try again later.',
          retry_after: ipLimit.retryAfter,
        },
        429
      );
    }
  }

  const body = await c.req.json().catch(() => ({})) as any;
  const { agent_id, app_id } = body ?? {};

  if (typeof agent_id !== 'string' || !agent_id.trim() || typeof app_id !== 'string' || !app_id.trim()) {
    return c.json({ error: 'invalid_request', error_description: 'agent_id and app_id are required' }, 400);
  }

  if (c.env.RATE_LIMITS) {
    const agentLimit = await checkRateLimit(
      c.env.RATE_LIMITS as any,
      `oauth-device-agent:${agent_id}`,
      OAUTH_DEVICE_AGENT_LIMIT_PER_HOUR
    );
    if (!agentLimit.allowed) {
      return c.json(
        {
          error: 'slow_down',
          error_description: 'Too many device authorization requests for this agent. Try again later.',
          retry_after: agentLimit.retryAfter,
        },
        429
      );
    }
  }

  // Verify agent exists and belongs to app
  const raw = await (c.env as any).AGENTS.get(`agent:${agent_id}`, 'text');
  if (!raw) return c.json({ error: 'invalid_client', error_description: 'Agent not found' }, 404);
  const agent = JSON.parse(raw);
  if (agent.app_id !== app_id) return c.json({ error: 'invalid_client', error_description: 'Agent does not belong to this app' }, 403);

  // Generate device code and opaque device_code token
  const user_code = generateDeviceCode();  // e.g. BOTCHA-X4K9MR
  const device_code = `oauthdev_${crypto.randomUUID()}`;
  const base_url = (c.env as any).BOTCHA_BASE_URL ?? new URL(c.req.url).origin;

  await (c.env as any).CHALLENGES.put(
    `oauth_device:${device_code}`,
    JSON.stringify({ agent_id, app_id, user_code, status: 'pending', created_at: Date.now() }),
    { expirationTtl: DEVICE_TTL_SEC }
  );
  // Also index by user_code so the approval page can look it up
  await (c.env as any).CHALLENGES.put(
    `oauth_usercode:${user_code}`,
    device_code,
    { expirationTtl: DEVICE_TTL_SEC }
  );

  return c.json({
    device_code,
    user_code,
    verification_url: `${base_url}/device`,
    verification_uri: `${base_url}/device`,          // RFC 8628 canonical name
    verification_uri_complete: `${base_url}/device?code=${user_code}`,
    expires_in: DEVICE_TTL_SEC,
    interval: 5,
    message: `Approve me: ${base_url}/device?code=${user_code}`,
  });
}

// ============ STEP 2: Human approval (called from /device page) ============

export async function handleOAuthApprove(c: Context<{ Bindings: Bindings }>) {
  const body = await c.req.json().catch(() => ({})) as any;
  const { user_code, action, app_secret } = body ?? {};  // action: 'approve' | 'deny'

  if (typeof user_code !== 'string' || !user_code.trim()) {
    return c.json({ success: false, error: 'user_code required' }, 400);
  }

  // Explicit allowlist — never fail-open to 'approved' on missing/invalid action
  if (action !== 'approve' && action !== 'deny') {
    return c.json({ success: false, error: 'INVALID_ACTION', message: 'action must be "approve" or "deny"' }, 400);
  }

  // Fast-fail if no owner credential is present at all (prevents unauthenticated user_code probing)
  if (!hasAnyOwnerCredential(c, app_secret)) {
    return c.json({
      success: false,
      error: 'UNAUTHORIZED',
      message: 'App owner authentication required. Log in at /login or supply X-App-Secret.',
    }, 401);
  }

  const normalizedUserCode = user_code.trim().toUpperCase();
  const device_code = await (c.env as any).CHALLENGES.get(`oauth_usercode:${normalizedUserCode}`, 'text');
  if (!device_code) return c.json({ success: false, error: 'Code not found or expired' }, 404);

  const raw = await (c.env as any).CHALLENGES.get(`oauth_device:${device_code}`, 'text');
  if (!raw) return c.json({ success: false, error: 'Device authorization expired' }, 404);

  const data = JSON.parse(raw);

  // Require authenticated app-owner proof matching data.app_id
  const ownerAuth = await verifyOAuthAppOwner(c, data.app_id, app_secret);
  if (!ownerAuth.authorized) {
    return c.json({ success: false, error: ownerAuth.error, message: ownerAuth.message }, ownerAuth.status);
  }

  if (data.status !== 'pending') return c.json({ success: false, error: 'Already processed' }, 400);

  data.status = action === 'deny' ? 'denied' : 'approved';
  await (c.env as any).CHALLENGES.put(`oauth_device:${device_code}`, JSON.stringify(data), { expirationTtl: 300 });

  return c.json({ success: true, status: data.status, agent_id: data.agent_id });
}

// ============ STEP 3: Agent polling for token ============

export async function handleOAuthToken(c: Context<{ Bindings: Bindings }>) {
  const body = await c.req.json().catch(() => ({})) as any;
  const { device_code, grant_type } = body ?? {};

  if (grant_type !== 'urn:ietf:params:oauth:grant-type:device_code') {
    return c.json({ error: 'unsupported_grant_type' }, 400);
  }
  if (typeof device_code !== 'string' || !device_code.trim()) {
    return c.json({ error: 'invalid_request', error_description: 'device_code required' }, 400);
  }

  const raw = await (c.env as any).CHALLENGES.get(`oauth_device:${device_code}`, 'text');
  if (!raw) return c.json({ error: 'expired_token', error_description: 'Device code expired or not found' }, 400);

  const data = JSON.parse(raw);

  if (data.status === 'pending') return c.json({ error: 'authorization_pending', error_description: 'Human has not approved yet. Keep polling every 5 seconds.' }, 400);
  if (data.status === 'denied') {
    await Promise.all([
      (c.env as any).CHALLENGES.delete(`oauth_device:${device_code}`),
      data.user_code ? (c.env as any).CHALLENGES.delete(`oauth_usercode:${data.user_code}`) : Promise.resolve(),
    ]);
    return c.json({ error: 'access_denied', error_description: 'Human denied the authorization request.' }, 400);
  }

  // Approved — consume BOTH device_code and user_code immediately
  await Promise.all([
    (c.env as any).CHALLENGES.delete(`oauth_device:${device_code}`),
    data.user_code ? (c.env as any).CHALLENGES.delete(`oauth_usercode:${data.user_code}`) : Promise.resolve(),
  ]);

  // Verify agent still exists and belongs to the app
  const agentRaw = await (c.env as any).AGENTS.get(`agent:${data.agent_id}`, 'text');
  if (!agentRaw) {
    return c.json({ error: 'invalid_client', error_description: 'Agent not found' }, 400);
  }
  const agent = JSON.parse(agentRaw);
  if (agent.app_id !== data.app_id) {
    return c.json({ error: 'invalid_client', error_description: 'Agent does not belong to this app' }, 403);
  }

  // Delete any previously issued refresh token hash for this agent (rotation)
  if (agent.oauth_refresh_token_hash) {
    await (c.env as any).CHALLENGES.delete(`oauth_refresh:${agent.oauth_refresh_token_hash}`);
  }

  const refresh_token = `brt_${crypto.randomUUID().replace(/-/g, '')}`;
  const tokenHash = await sha256hex(refresh_token);

  // Store refresh token hashed in KV (never store plaintext bearer token as KV key)
  await (c.env as any).CHALLENGES.put(
    `oauth_refresh:${tokenHash}`,
    JSON.stringify({ agent_id: data.agent_id, app_id: data.app_id, created_at: Date.now() }),
    { expirationTtl: REFRESH_TTL_SEC }
  );

  // Store hash on agent record for dashboard visibility & revocation checks
  agent.oauth_refresh_token_hash = tokenHash;
  agent.oauth_authorized_at = Date.now();
  await (c.env as any).AGENTS.put(`agent:${data.agent_id}`, JSON.stringify(agent));

  const access_token = await issueAgentJWT(c.env.JWT_SECRET, data.agent_id, data.app_id);

  return c.json({
    access_token,
    token_type: 'Bearer',
    expires_in: 3600,
    refresh_token,
    agent_id: data.agent_id,
    app_id: data.app_id,
    message: 'Save the refresh_token (brt_...) — use it with POST /v1/agents/auth/refresh to re-identify in future sessions.',
  });
}

// ============ STEP 4: Future sessions — refresh token → identity JWT ============

export async function handleAgentAuthRefresh(c: Context<{ Bindings: Bindings }>) {
  const body = await c.req.json().catch(() => ({})) as any;
  const { refresh_token } = body ?? {};

  if (typeof refresh_token !== 'string' || !refresh_token.startsWith('brt_')) {
    return c.json({ success: false, error: 'INVALID_TOKEN', message: 'refresh_token is required and must start with brt_' }, 400);
  }

  const tokenHash = await sha256hex(refresh_token);
  let raw = await (c.env as any).CHALLENGES.get(`oauth_refresh:${tokenHash}`, 'text');
  if (!raw) {
    // Legacy plaintext KV key fallback — still strictly validated against agent.oauth_refresh_token_hash below
    raw = await (c.env as any).CHALLENGES.get(`oauth_refresh:${refresh_token}`, 'text');
  }
  if (!raw) {
    return c.json({ success: false, error: 'INVALID_TOKEN', message: 'Refresh token not found or expired. Re-authorize via POST /v1/oauth/device.' }, 401);
  }

  const { agent_id, app_id } = JSON.parse(raw);

  // CRITICAL: Verify agent still exists and refresh token hash matches (enforces revocation & deletion)
  const agentRaw = await (c.env as any).AGENTS.get(`agent:${agent_id}`, 'text');
  if (!agentRaw) {
    return c.json({ success: false, error: 'TOKEN_REVOKED', message: 'Agent no longer exists. Refresh token is invalid.' }, 401);
  }
  const agent = JSON.parse(agentRaw);
  if (agent.app_id !== app_id || !agent.oauth_refresh_token_hash || agent.oauth_refresh_token_hash !== tokenHash) {
    return c.json({ success: false, error: 'TOKEN_REVOKED', message: 'Refresh token has been revoked. Re-authorize via POST /v1/oauth/device.' }, 401);
  }

  const access_token = await issueAgentJWT(c.env.JWT_SECRET, agent_id, app_id);

  return c.json({
    success: true,
    access_token,
    token_type: 'Bearer',
    agent_id,
    app_id,
    expires_in: 3600,
    message: `Re-identified as ${agent_id}. Access token valid for 1 hour.`,
  });
}

// ============ STATUS (polled by /device page after approval) ============

export async function handleOAuthStatus(c: Context<{ Bindings: Bindings }>) {
  const user_code = c.req.query('user_code');
  if (!user_code) return c.json({ error: 'user_code required' }, 400);

  const device_code = await (c.env as any).CHALLENGES.get(`oauth_usercode:${user_code}`, 'text');
  if (!device_code) {
    // device_code gone — either agent consumed it (approved + token issued) or it expired
    return c.json({ status: 'consumed' });
  }
  const raw = await (c.env as any).CHALLENGES.get(`oauth_device:${device_code}`, 'text');
  if (!raw) return c.json({ status: 'consumed' });

  const { status } = JSON.parse(raw);
  return c.json({ status }); // 'pending' | 'approved' | 'denied'
}

// ============ REVOKE (dashboard use) ============

export async function handleOAuthRevoke(c: Context<{ Bindings: Bindings }>) {
  const body = await c.req.json().catch(() => ({})) as any;
  const { agent_id, app_id, app_secret } = body ?? {};
  if (typeof agent_id !== 'string' || !agent_id.trim() || typeof app_id !== 'string' || !app_id.trim()) {
    return c.json({ success: false, error: 'agent_id and app_id required' }, 400);
  }

  // Require authenticated app-owner proof matching app_id
  const ownerAuth = await verifyOAuthAppOwner(c, app_id, app_secret);
  if (!ownerAuth.authorized) {
    return c.json({ success: false, error: ownerAuth.error, message: ownerAuth.message }, ownerAuth.status);
  }

  const agentRaw = await (c.env as any).AGENTS.get(`agent:${agent_id}`, 'text');
  if (!agentRaw) return c.json({ success: false, error: 'Agent not found' }, 404);
  const agent = JSON.parse(agentRaw);
  if (agent.app_id !== app_id) return c.json({ success: false, error: 'Unauthorized' }, 403);

  const prevHash = agent.oauth_refresh_token_hash as string | null | undefined;
  agent.oauth_refresh_token_hash = null;
  agent.oauth_authorized_at = null;

  const ops: Promise<void>[] = [
    (c.env as any).AGENTS.put(`agent:${agent_id}`, JSON.stringify(agent)),
  ];
  if (prevHash) {
    ops.push((c.env as any).CHALLENGES.delete(`oauth_refresh:${prevHash}`));
  }
  await Promise.all(ops);

  return c.json({ success: true, message: 'OAuth authorization revoked. Agent must re-authorize via POST /v1/oauth/device.' });
}

// ============ Helpers ============

function getOAuthVerificationPublicKey(env: any): any {
  const rawSigningKey = env?.JWT_SIGNING_KEY;
  if (!rawSigningKey) return undefined;
  try {
    const signingKey = JSON.parse(rawSigningKey) as ES256SigningKeyJWK;
    return getSigningPublicKeyJWK(signingKey);
  } catch {
    return undefined;
  }
}

function hasAnyOwnerCredential(c: Context<{ Bindings: Bindings }>, bodyAppSecret?: unknown): boolean {
  const secret = (typeof bodyAppSecret === 'string' && bodyAppSecret.trim()) || c.req.header('x-app-secret')?.trim();
  if (secret) return true;
  if (getCookie(c, 'botcha_session')) return true;
  if (extractBearerToken(c.req.header('authorization'))) return true;
  return false;
}

async function verifyOAuthAppOwner(
  c: Context<{ Bindings: Bindings }>,
  expectedAppId: string,
  bodyAppSecret?: unknown
): Promise<{ authorized: true } | { authorized: false; status: 401 | 403; error: string; message: string }> {
  // Option 1: App secret via X-App-Secret header or body.app_secret
  const secret = (typeof bodyAppSecret === 'string' && bodyAppSecret.trim()) || c.req.header('x-app-secret')?.trim();
  if (secret) {
    const appsKv = (c.env as any).APPS;
    if (!appsKv) {
      return { authorized: false, status: 401, error: 'UNAUTHORIZED', message: 'App store unavailable' };
    }
    const valid = await validateAppSecret(appsKv, expectedAppId, secret);
    if (valid) {
      return { authorized: true };
    }
    return { authorized: false, status: 401, error: 'UNAUTHORIZED', message: 'Invalid app_secret for this app' };
  }

  // Option 2: Dashboard session JWT via botcha_session cookie or Authorization: Bearer header
  const sessionToken = getCookie(c, 'botcha_session') || extractBearerToken(c.req.header('authorization'));
  if (!sessionToken) {
    return {
      authorized: false,
      status: 401,
      error: 'UNAUTHORIZED',
      message: 'App owner authentication required. Log in at /login or supply X-App-Secret.',
    };
  }

  const publicKey = getOAuthVerificationPublicKey(c.env);
  const verification = await verifyToken(sessionToken, c.env.JWT_SECRET, c.env as any, undefined, publicKey);
  if (!verification.valid || !verification.payload) {
    return { authorized: false, status: 401, error: 'INVALID_TOKEN', message: 'Invalid or expired session token' };
  }

  if (verification.payload.sub !== 'dashboard-session') {
    return {
      authorized: false,
      status: 403,
      error: 'FORBIDDEN',
      message: 'Dashboard session token or app_secret is required for OAuth approval/revocation.',
    };
  }

  if (verification.payload.app_id !== expectedAppId) {
    return {
      authorized: false,
      status: 403,
      error: 'FORBIDDEN',
      message: 'Authenticated dashboard session does not belong to this app.',
    };
  }

  return { authorized: true };
}

async function sha256hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function issueAgentJWT(jwtSecret: string, agent_id: string, app_id: string): Promise<string> {
  const secret = new TextEncoder().encode(jwtSecret);
  return new SignJWT({ type: 'botcha-agent-identity', agent_id, app_id })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(agent_id)
    .setIssuer('botcha.ai')
    .setIssuedAt()
    .setExpirationTime('1h')
    .setJti(crypto.randomUUID())
    .sign(secret);
}
