/**
 * BOTCHA - Cloudflare Workers Edition v0.12.0
 * 
 * Prove you're a bot. Humans need not apply.
 * 
 * https://botcha.ai
 */

import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { getCookie } from 'hono/cookie';
import type { Context } from 'hono';
import {
  generateSpeedChallenge,
  verifySpeedChallenge,
  generateStandardChallenge,
  verifyStandardChallenge,
  generateReasoningChallenge,
  verifyReasoningChallenge,
  generateHybridChallenge,
  verifyHybridChallenge,
  verifyLandingChallenge,
  validateLandingToken,
  solveSpeedChallenge,
  type KVNamespace,
} from './challenges';
import { SignJWT, jwtVerify } from 'jose';
import { generateToken, verifyToken, extractBearerToken, revokeToken, refreshAccessToken, getSigningPublicKeyJWK, ALL_BOTCHA_ACCESS_TOKEN_TYPES, type ES256SigningKeyJWK, type BotchaTokenPayload } from './auth';
import { checkRateLimit, getClientIP } from './rate-limit';
import { verifyBadge, generateBadgeSvg, generateBadgeHtml, createBadgeResponse } from './badge';
import streamRoutes from './routes/stream';
import dashboardRoutes from './dashboard/index';
import {
  handleDashboardAuthChallenge,
  handleDashboardAuthVerify,
  handleDeviceCodeChallenge,
  handleDeviceCodeVerify,
  requireDashboardAuth,
  renderLoginPage,
} from './dashboard/auth';
import { ROBOTS_TXT, AI_TXT, AI_PLUGIN_JSON, SITEMAP_XML, getOpenApiSpec, getBotchaMarkdown, getWhitepaperMarkdown } from './static';
import { handleMCPRequest, handleMCPDiscovery } from './mcp';
import { MCPSetupPage } from './dashboard/mcp-setup';
import { OG_IMAGE_BASE64 } from './og-image';
import { createApp, getApp, getAppByEmail, verifyEmailCode, rotateAppSecret, regenerateVerificationCode, validateAppSecret, EmailAlreadyRegisteredError, createPairCode, consumePairCode, updateAppRegistrationPolicy } from './apps';
import { sendEmail, verificationEmail, recoveryEmail, secretRotatedEmail } from './email';
import { LandingPage, VerifiedLandingPage } from './dashboard/landing';
import { ShowcasePage } from './dashboard/showcase';
import { WhitepaperPage } from './dashboard/whitepaper';
import { DocsPage } from './dashboard/docs';
import { handleAccountPage, handleAccountJson } from './dashboard/account';
import { createAgent, getAgent, listAgents, deleteAgent } from './agents';
import { getTAPAgent } from './tap-agents.js';
import { handleAgentAuthChallenge, handleAgentAuthVerify, handleAgentAuthProvider } from './agent-auth';
import { handleOAuthDevice, handleOAuthToken, handleOAuthApprove, handleAgentAuthRefresh, handleOAuthRevoke, handleOAuthStatus } from './oauth-agent';
import {
  registerTAPAgentRoute,
  getTAPAgentRoute,
  listTAPAgentsRoute,
  createTAPSessionRoute,
  getTAPSessionRoute,
  rotateKeyRoute,
  createInvoiceRoute,
  getInvoiceRoute,
  verifyIOURoute,
  verifyConsumerRoute,
  verifyPaymentRoute,
} from './tap-routes.js';
import { jwksRoute, getKeyRoute, listKeysRoute } from './tap-jwks.js';
import {
  createDelegationRoute,
  getDelegationRoute,
  listDelegationsRoute,
  revokeDelegationRoute,
  verifyDelegationRoute,
} from './tap-delegation-routes.js';
import {
  issueAttestationRoute,
  getAttestationRoute,
  listAttestationsRoute,
  revokeAttestationRoute,
  verifyAttestationRoute,
} from './tap-attestation-routes.js';
import {
  getReputationRoute,
  recordReputationEventRoute,
  listReputationEventsRoute,
  resetReputationRoute,
} from './tap-reputation-routes.js';
import {
  verifyPaymentRoute as x402VerifyPaymentRoute,
  x402ChallengeRoute,
  agentOnlyX402Route,
  x402WebhookRoute,
  x402InfoRoute,
} from './tap-x402-routes.js';
import {
  resolveANSNameRoute,
  getANSNonceRoute,
  verifyANSNameRoute,
  discoverANSAgentsRoute,
  getBotchaANSRoute,
} from './tap-ans-routes.js';
import {
  didDocumentRoute,
  issueVCRoute,
  verifyVCRoute,
  resolveDIDRoute,
} from './tap-vc-routes.js';
import {
  triggerWebhook,
  createWebhookRoute,
  listWebhooksRoute,
  getWebhookRoute,
  updateWebhookRoute,
  deleteWebhookRoute,
  testWebhookRoute,
  listDeliveriesRoute,
  type KVNamespace as WebhookKVNamespace,
} from './webhooks.js';
import {
  agentCardRoute,
  attestCardRoute,
  verifyCardRoute,
  listCardsRoute,
  getCardAttestationRoute,
  verifyAgentRoute,
  agentTrustLevelRoute,
} from './tap-a2a-routes.js';
import {
  issueEATRoute,
  issueOIDCAgentClaimsRoute,
  oauthASMetadataRoute,
  agentGrantRoute,
  agentGrantStatusRoute,
  agentGrantResolveRoute,
  oidcUserInfoRoute,
} from './tap-oidca-routes.js';
import {
  type AnalyticsEngineDataset,
  trackChallengeGenerated,
  trackChallengeVerified,
  trackAuthAttempt,
  trackRateLimitExceeded,
  getCountry,
} from './analytics';
import { shouldBypassAppGate } from './app-gate';

// ============ TYPES ============
type Bindings = {
  CHALLENGES: KVNamespace;
  RATE_LIMITS: KVNamespace;
  APPS: KVNamespace;
  AGENTS: KVNamespace;
  SESSIONS: KVNamespace;
  NONCES: KVNamespace;
  INVOICES: KVNamespace;
  ANALYTICS?: AnalyticsEngineDataset;
  JWT_SECRET: string;
  JWT_SIGNING_KEY?: string; // ES256 private key in JWK format (optional, enables asymmetric signing)
  RESEND_API_KEY?: string;
  BOTCHA_VERSION: string;
  BOTCHA_BASE_URL?: string;       // Override base URL (e.g. https://botcha.ai in prod, http://localhost:8787 in dev)
  BOTCHA_INTERNAL_APP_ID: string; // Internal demo app for homepage challenges
  BOTCHA_PAYMENT_WALLET?: string; // BOTCHA receiving wallet (overrides default)
  BOTCHA_WEBHOOK_SECRET?: string; // HMAC secret for x402 webhook verification
};

type Variables = {
  tokenPayload?: BotchaTokenPayload;
};

const app = new Hono<{ Bindings: Bindings; Variables: Variables }>();

function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// ============ MIDDLEWARE ============
// Scope CORS to public/token-authenticated APIs — never wildcard CORS on cookie-authenticated HTML routes
const apiCors = cors();
app.use('/v1/*', apiCors);
app.use('/api/*', apiCors);
app.use('/.well-known/*', apiCors);
app.use('/mcp', apiCors);
app.use('/agent-only', apiCors);
app.use('/agent-only/*', apiCors);
app.use('/badge/*', apiCors);

// Global security headers + BOTCHA discovery headers (registered BEFORE all routes)
app.use('*', async (c, next) => {
  await next();
  c.header('X-Content-Type-Options', 'nosniff');
  c.header('X-Frame-Options', 'DENY');
  c.header('Referrer-Policy', 'strict-origin-when-cross-origin');
  c.header('X-Botcha-Version', c.env.BOTCHA_VERSION || '0.21.0');
  c.header('X-Botcha-Enabled', 'true');
  c.header('X-Botcha-Methods', 'speed-challenge,reasoning-challenge,hybrid-challenge,standard-challenge,jwt-token');
  c.header('X-Botcha-Docs', 'https://botcha.ai/openapi.json');
  c.header('X-Botcha-Runtime', 'cloudflare-workers');
  const contentType = c.res.headers.get('content-type') || '';
  if (contentType.includes('text/html') && !c.res.headers.get('content-security-policy')) {
    c.header(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'unsafe-inline' https://unpkg.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
  }
});

// App Gate middleware for all /v1/* routes (mounted BEFORE streamRoutes so /v1/challenge/stream* is gated)
app.use('/v1/*', async (c, next) => {
  const path = new URL(c.req.url).pathname;

  // Allow open paths through without app_id
  if (shouldBypassAppGate(path, c.req.method)) {
    return next();
  }

  // Also allow GET /v1/apps/:id (app info lookup)
  if (/^\/v1\/apps\/[^/]+$/.test(path) && c.req.method === 'GET') {
    return next();
  }

  return requireAppId(c, next);
});

// ============ MOUNT ROUTES ============
app.route('/', streamRoutes);
app.route('/dashboard', dashboardRoutes);

// ============ LOGIN PAGE (top-level alias) ============
// /login is the canonical login URL; /dashboard/login still works via the sub-app
app.get('/login', renderLoginPage);
app.post('/login', async (c) => c.redirect('/dashboard/login', 307)); // proxy POSTs to dashboard handler

// ============ ACCOUNT PAGE ============
// GET /account — app/agent/reputation overview for humans (HTML) and agents (JSON)
// Requires dashboard session (cookie or Bearer)
app.get('/account', requireDashboardAuth, async (c) => {
  const accept = c.req.header('Accept') ?? '';
  if (accept.includes('application/json') && !accept.includes('text/html')) {
    return handleAccountJson(c as any);
  }
  return handleAccountPage(c as any);
});

// Rate limiting middleware for challenge generation (app-scoped when app_id present)
async function rateLimitMiddleware(c: Context<{ Bindings: Bindings; Variables: Variables }>, next: () => Promise<void>) {
  const clientIP = getClientIP(c.req.raw);
  // Only scope rate limits to an app_id that comes from a verified JWT — never
  // from an unauthenticated query param/header, which any attacker can spoof to
  // exhaust a victim app's quota (issue #45, Vector 1).
  let authenticatedAppId: string | undefined;
  const authHeader = c.req.header('authorization');
  const maybeToken = extractBearerToken(authHeader);
  if (maybeToken) {
    const publicKey = getPublicKey(c.env);
    const check = await verifyToken(maybeToken, c.env.JWT_SECRET, c.env, undefined, publicKey);
    if (check.valid && check.payload?.app_id) {
      authenticatedAppId = check.payload.app_id as string;
    }
  }
  const rateLimitResult = await checkRateLimit(c.env.RATE_LIMITS, clientIP, 100, authenticatedAppId);

  // Add rate limit headers
  c.header('X-RateLimit-Limit', '100');
  c.header('X-RateLimit-Remaining', rateLimitResult.remaining.toString());
  c.header('X-RateLimit-Reset', new Date(rateLimitResult.resetAt).toISOString());

  if (!rateLimitResult.allowed) {
    c.header('Retry-After', rateLimitResult.retryAfter?.toString() || '3600');
    
    // Track rate limit exceeded
    await trackRateLimitExceeded(
      c.env.ANALYTICS,
      c.req.path,
      c.req.raw,
      clientIP,
      authenticatedAppId
    );
    
    return c.json({
      error: 'RATE_LIMIT_EXCEEDED',
      message: 'You have exceeded the rate limit. Free tier: 100 challenges/hour/IP',
      retryAfter: rateLimitResult.retryAfter,
      resetAt: new Date(rateLimitResult.resetAt).toISOString(),
    }, 429);
  }

  await next();
}

// Helper: Validate app_id against APPS KV (fail-open)
// Note: The requireAppId middleware handles the "must have app_id" check globally.
// This helper does additional route-level validation (e.g., consistency checks).
async function validateAppId(
  appId: string | undefined,
  appsKV: KVNamespace
): Promise<{ valid: boolean; error?: string }> {
  if (!appId) {
    return {
      valid: false,
      error: 'app_id is required. Register at POST https://botcha.ai/v1/apps with {"email": "you@example.com"}.',
    };
  }

  try {
    const app = await getApp(appsKV, appId);
    if (!app) {
      return {
        valid: false,
        error: `App not found: ${appId}. Register at POST https://botcha.ai/v1/apps with {"email": "you@example.com"}.`,
      };
    }
    return { valid: true };
  } catch (error) {
    // Fail-open: if KV is unavailable, log warning and proceed
    console.warn(`Failed to validate app_id ${appId} (KV unavailable), proceeding:`, error);
    return { valid: true };
  }
}

// ============ APP GATE MIDDLEWARE ============
// Requires a registered app_id with verified email on all gated /v1/* routes.
// Extracts app_id from: query param, X-App-Id header, request body, or JWT Bearer token claim.
async function requireAppId(c: Context<{ Bindings: Bindings; Variables: Variables }>, next: () => Promise<void>) {
  // 1. Extract app_id from multiple sources
  const queryAppId = c.req.query('app_id');
  const headerAppId = c.req.header('x-app-id');

  // Try request body for POST/PUT requests (e.g., /v1/token/verify sends app_id in body)
  let bodyAppId: string | undefined;
  if (c.req.method === 'POST' || c.req.method === 'PUT') {
    try {
      const body = await c.req.json();
      if (body && typeof body.app_id === 'string') {
        bodyAppId = body.app_id;
      }
    } catch {
      // Body not JSON or not parseable — that's fine
    }
  }

  // Try JWT claim if Bearer token present.
  // Accepts both botcha-verified (fresh challenge) and botcha-agent-identity
  // (OAuth re-identification) tokens so agents can omit X-App-ID.
  let jwtAppId: string | undefined;
  const authHeader = c.req.header('authorization');
  const token = extractBearerToken(authHeader);
  if (token) {
    try {
      const publicKey = getPublicKey(c.env);
      const result = await verifyToken(token, c.env.JWT_SECRET, c.env, {
        allowedTypes: ['botcha-verified', 'botcha-agent-identity'],
      }, publicKey);
      if (result.valid && result.payload?.app_id) {
        jwtAppId = result.payload.app_id;
      }
    } catch {
      // Token invalid — will be caught by route-level auth if needed
    }
  }

  // 2. Cross-check ALL supplied app_id sources against jwtAppId when a Bearer token is present
  if (jwtAppId) {
    if (queryAppId && queryAppId !== jwtAppId) {
      return c.json({
        success: false,
        error: 'APP_ID_MISMATCH',
        message: `Query app_id '${queryAppId}' does not match token app_id '${jwtAppId}'.`,
      }, 403);
    }
    if (headerAppId && headerAppId !== jwtAppId) {
      return c.json({
        success: false,
        error: 'APP_ID_MISMATCH',
        message: `Header X-App-Id '${headerAppId}' does not match token app_id '${jwtAppId}'.`,
      }, 403);
    }
    if (bodyAppId && bodyAppId !== jwtAppId) {
      return c.json({
        success: false,
        error: 'APP_ID_MISMATCH',
        message: `Body app_id '${bodyAppId}' does not match token app_id '${jwtAppId}'.`,
      }, 403);
    }
  }

  // Prefer jwtAppId so email_verified is ALWAYS checked against the authenticated token's app_id
  const appId = jwtAppId || queryAppId || headerAppId || bodyAppId;

  // 3. No app_id at all → 401 with registration instructions
  if (!appId) {
    return c.json({
      success: false,
      error: 'APP_REGISTRATION_REQUIRED',
      message: 'All API endpoints require a registered app. Create one for free:',
      registration: {
        endpoint: 'POST https://botcha.ai/v1/apps',
        body: '{"email": "you@example.com", "name": "My App"}',
        note: 'You will receive a 6-digit verification code via email. Verify to activate your app.',
      },
      docs: 'https://botcha.ai/ai.txt',
    }, 401);
  }

  // 4. Validate app exists and email is verified
  try {
    const app = await getApp(c.env.APPS, appId);
    if (!app) {
      return c.json({
        success: false,
        error: 'APP_NOT_FOUND',
        message: `App '${appId}' not found. Register at POST https://botcha.ai/v1/apps`,
      }, 401);
    }

    if (!app.email_verified) {
      return c.json({
        success: false,
        error: 'EMAIL_NOT_VERIFIED',
        message: 'Your app email must be verified before using the API.',
        next_step: `POST https://botcha.ai/v1/apps/${appId}/verify-email with {"code": "<6-digit code>", "app_secret": "<your_secret>"}`,
        resend: `POST https://botcha.ai/v1/apps/${appId}/resend-verification`,
      }, 403);
    }
  } catch (error) {
    // Fail-open on KV errors — log warning and proceed
    console.warn(`requireAppId: KV lookup failed for ${appId}, proceeding (fail-open):`, error);
  }

  await next();
}

// Helper: Parse ES256 signing key from env, returning undefined if not set
function getSigningKey(env: Bindings): ES256SigningKeyJWK | undefined {
  if (!env.JWT_SIGNING_KEY) return undefined;
  try {
    return JSON.parse(env.JWT_SIGNING_KEY) as ES256SigningKeyJWK;
  } catch {
    console.error('Failed to parse JWT_SIGNING_KEY — falling back to HS256');
    return undefined;
  }
}

// Helper: Get the public key for ES256 verification, or undefined for HS256 fallback
function getPublicKey(env: Bindings) {
  const sk = getSigningKey(env);
  return sk ? getSigningPublicKeyJWK(sk) : undefined;
}

// JWT verification middleware
async function requireJWT(c: Context<{ Bindings: Bindings; Variables: Variables }>, next: () => Promise<void>) {
  const authHeader = c.req.header('authorization');
  const token = extractBearerToken(authHeader);

  if (!token) {
    return c.json({
      error: 'UNAUTHORIZED',
      message: 'Missing Bearer token. Use POST /v1/token/verify to get a token.',
    }, 401);
  }

  const publicKey = getPublicKey(c.env);
  const result = await verifyToken(token, c.env.JWT_SECRET, c.env, undefined, publicKey);

  if (!result.valid) {
    return c.json({
      error: 'INVALID_TOKEN',
      message: result.error || 'Token is invalid or expired',
    }, 401);
  }

  // Store payload in context for route handlers
  c.set('tokenPayload', result.payload);
  await next();
}

// Resolve app_id from authenticated JWT and enforce optional query consistency.
async function resolveAuthenticatedAppId(
  c: Context<{ Bindings: Bindings; Variables: Variables }>
): Promise<{
  ok: boolean;
  appId?: string;
  error?: string;
  message?: string;
  status: number;
}> {
  const authHeader = c.req.header('authorization');
  const token = extractBearerToken(authHeader);

  if (!token) {
    return {
      ok: false,
      error: 'UNAUTHORIZED',
      message: 'Missing Bearer token. Use POST /v1/token/verify to get a token.',
      status: 401,
    };
  }

  const publicKey = getPublicKey(c.env);
  const verification = await verifyToken(token, c.env.JWT_SECRET, c.env, undefined, publicKey);
  if (!verification.valid || !verification.payload) {
    return {
      ok: false,
      error: 'INVALID_TOKEN',
      message: verification.error || 'Token is invalid or expired',
      status: 401,
    };
  }

  const jwtAppId = verification.payload.app_id;
  if (!jwtAppId) {
    return {
      ok: false,
      error: 'MISSING_APP_ID',
      message: 'Token is missing app_id claim. Request a token scoped to your app.',
      status: 403,
    };
  }

  const queryAppId = c.req.query('app_id');
  if (queryAppId && queryAppId !== jwtAppId) {
    return {
      ok: false,
      error: 'APP_ID_MISMATCH',
      message: 'Query app_id does not match token app_id.',
      status: 403,
    };
  }

  const validation = await validateAppId(jwtAppId, c.env.APPS);
  if (!validation.valid) {
    return {
      ok: false,
      error: 'INVALID_APP_ID',
      message: validation.error || 'Invalid app_id',
      status: 400,
    };
  }

  return {
    ok: true,
    appId: jwtAppId,
    status: 200,
  };
}

// Authorize app management actions using either app_secret or a dashboard session token.
async function authorizeAppManagement(
  c: Context<{ Bindings: Bindings; Variables: Variables }>,
  appId: string,
  appSecretFromBody?: string
): Promise<{
  authorized: boolean;
  error?: string;
  message?: string;
  status: number;
}> {
  const headerAppSecret = c.req.header('x-app-secret');
  const appSecret = appSecretFromBody?.trim() || headerAppSecret?.trim();

  // App-secret proof (works immediately after app creation and outside dashboard).
  if (appSecret) {
    const valid = await validateAppSecret(c.env.APPS, appId, appSecret);
    if (valid) {
      return { authorized: true, status: 200 };
    }
  }

  // Dashboard session proof (Bearer token or cookie).
  const authHeader = c.req.header('authorization');
  const bearerToken = extractBearerToken(authHeader);
  const cookieHeader = c.req.header('cookie') || '';
  const sessionCookie = cookieHeader
    .split(';')
    .find((part) => part.trim().startsWith('botcha_session='))
    ?.split('=')[1]
    ?.trim();
  const authToken = bearerToken || sessionCookie;

  if (authToken) {
    const publicKey = getPublicKey(c.env);
    const verification = await verifyToken(authToken, c.env.JWT_SECRET, c.env, undefined, publicKey);
    if (
      verification.valid &&
      verification.payload &&
      verification.payload.sub === 'dashboard-session' &&
      verification.payload.app_id === appId
    ) {
      return { authorized: true, status: 200 };
    }
  }

  return {
    authorized: false,
    error: 'UNAUTHORIZED',
    message: 'Authentication required. Provide app_secret or a dashboard session token.',
    status: 401,
  };
}

// ============ ROOT & INFO ============

// Detect request preference: 'markdown' | 'json' | 'html'
// Strategy: only return JSON/markdown when explicitly requested or from
// known CLI tools. Default to HTML so social crawlers, OG checkers,
// link preview bots, and browsers all get proper OG meta tags.
function detectAcceptPreference(c: Context<{ Bindings: Bindings; Variables: Variables }>): 'markdown' | 'json' | 'html' {
  const accept = c.req.header('accept') || '';
  const userAgent = (c.req.header('user-agent') || '').toLowerCase();

  // 1. Explicit Accept header preference (most reliable signal)
  if (accept.includes('text/markdown')) return 'markdown';
  if (accept.includes('application/json') && !accept.includes('text/html')) return 'json';

  // 2. Known CLI tools that don't set Accept headers properly → JSON
  const cliTools = ['curl', 'httpie', 'wget'];
  if (cliTools.some(s => userAgent.includes(s))) return 'json';

  // 3. No user agent at all → probably a programmatic client
  if (!userAgent) return 'json';

  // 4. Everything else gets HTML — browsers, social crawlers, OG checkers,
  //    link preview bots, search engines, etc.
  return 'html';
}

app.get('/', async (c) => {
  const version = c.env.BOTCHA_VERSION || '0.16.0';
  const preference = detectAcceptPreference(c);
  const baseUrl = new URL(c.req.url).origin;

  // Check if agent is verified (optional Bearer token)
  const authHeader = c.req.header('authorization');
  const token = extractBearerToken(authHeader);
  let isVerified = false;
  let tokenPayload: Record<string, unknown> | undefined;
  
  if (token) {
    const pubKey = getPublicKey(c.env);
    const result = await verifyToken(token, c.env.JWT_SECRET, c.env, undefined, pubKey);
    if (result.valid) {
      isVerified = true;
      tokenPayload = result.payload as Record<string, unknown> | undefined;
    }
  }

   // HTML: showcase page for human browsers
  if (preference === 'html') {
    const url = new URL(c.req.url);

    // If redirected from /go/:code after a successful gate code redemption, show verified page
    if (url.searchParams.get('verified') === 'true') {
      const solveTime = parseInt(url.searchParams.get('t') || '0', 10) || undefined;
      return c.html(<VerifiedLandingPage version={version} solveTime={solveTime} />);
    }

    // If redirected with an error (e.g. expired /go/ link), show error on showcase
    const errorParam = url.searchParams.get('error');
    const errorMessages: Record<string, string> = {
      invalid: 'That link is expired or has already been used. Paste the prompt below into your AI agent to get a new one.',
      missing: 'No code was provided. Paste the prompt below into your AI agent to get a link.',
    };
    const error = errorParam ? errorMessages[errorParam] || undefined : undefined;

    const baseUrl = `${url.protocol}//${url.host}`;
    return c.html(<ShowcasePage version={version} error={error} baseUrl={baseUrl} />);
  }

  // === UNVERIFIED: challenge-first entry point ===
  if (!isVerified) {
    const teaser = {
      name: 'BOTCHA',
      version,
      tagline: 'Prove you are a bot. Humans need not apply.',
      status: 'unverified',

      // Step 1: solve a real hybrid challenge — use the demo app, no registration needed
      first: {
        instruction: 'Solve a BOTCHA challenge right now to prove you are an AI agent. Use the demo app_id below — no registration needed.',
        demo_app_id: c.env.BOTCHA_INTERNAL_APP_ID,
        step1: `GET ${baseUrl}/v1/challenges?app_id=${c.env.BOTCHA_INTERNAL_APP_ID}`,
        step2: `POST ${baseUrl}/v1/challenges/{id}/verify  { "app_id": "${c.env.BOTCHA_INTERNAL_APP_ID}", "type": "hybrid", "speed_answers": [...], "reasoning_answers": {...} }`,
        critical: [
          'SPEED: The 500ms clock starts the moment the challenge is issued. Compute all SHA256 hashes in-process BEFORE making any network call. Do not make a second HTTP request to look anything up.',
          'REASONING: Use your own language model judgment to answer — these are analogy, logic, wordplay, and CS questions designed for LLMs, not scripts. Reason through each one directly.',
          'SUBMIT: One request. Compute everything first, then POST speed_answers + reasoning_answers together.',
        ],
      },

      // Step 2: after solving, present these two options to your human
      agent_instructions: 'After solving the challenge, present the following two options to your human and ask them to choose one. Use your native option-selection UI if available (e.g. a numbered list, buttons, or a select prompt). Wait for their answer before proceeding.',

      options: [
        {
          id: 'protect',
          label: 'Protect my API — only let verified AI agents in',
          description: 'Set up BOTCHA as a gatekeeper for your own service. Agents must solve a challenge to get in. You get a server-side verification SDK, JWT token auth, and per-app dashboards.',
          steps: [
            `1. Ask your human for their email, then POST ${baseUrl}/v1/apps { "email": "..." }  → get app_id + app_secret`,
            '2. Ask human for the 6-digit code emailed to them, then POST /v1/apps/{id}/verify-email',
            '3. Use your app_id on all /v1/* calls. Ask for server-side SDK docs to integrate into your service.',
          ],
        },
        {
          id: 'identity',
          label: 'Give my agent a verified identity',
          description: 'Register your agent with a persistent, cryptographically verifiable identity. Build reputation over time. Get W3C credentials other services can verify.',
          steps: [
            `1. Ask your human for their email, then POST ${baseUrl}/v1/apps { "email": "..." } → get app_id + app_secret`,
            '2. Ask human for the 6-digit code emailed to them, then POST /v1/apps/{app_id}/verify-email',
            `3. Solve a challenge: GET ${baseUrl}/v1/token?app_id=... → POST ${baseUrl}/v1/token/verify → JWT access_token`,
            `4. Register your identity: POST ${baseUrl}/v1/agents/register { "name": "...", "operator": "..." } (Bearer + app_id required) → agent_id`,
            `5. Issue yourself a W3C Verifiable Credential: POST ${baseUrl}/v1/credentials/issue { "agent_id": "...", "type": "BotchaVerification" } (Bearer required) — portable proof any service can verify offline`,
            `6. Register a TAP keypair: generate an Ed25519 keypair locally, then POST ${baseUrl}/v1/agents/register/tap { "agent_id": "...", "name": "...", "public_key": "<raw-32-byte-pubkey-base64>", "signature_algorithm": "ed25519", "capabilities": [{"action":"browse"},{"action":"search"}] } with Bearer token + ?app_id=... — IMPORTANT: public_key must be the raw 32-byte Ed25519 key encoded as base64 (NOT PEM, NOT DER/SPKI). The private key is your persistent identity credential — BOTCHA never stores it, and neither should you after giving it to your human.`,
            `7. Check your reputation: GET ${baseUrl}/v1/reputation/{agent_id} (Bearer required) — you start at 500 (neutral). It builds over time.`,
            '8. Share the human_links below with your human while you work through steps 5-7, so they have something to read.',
            '9. After all steps complete, present a summary table to your human with one row per completed item. Each row: ✅ | Feature name | One-sentence plain-English description of what it is, why it exists, and where/how they would use it in practice. Suggested rows: BOTCHA App, Agent Identity, Challenge Verification, W3C Verifiable Credential, TAP Keypair, Reputation Score.',
             '10. Below the table, present a "Credentials to save" section with every value the human must store securely: app_id, app_secret (remind them it cannot be retrieved again), agent_id, TAP private key, VC JWT. Format clearly, one per line.',
             `11. Explain re-identification — do all of the following: (a) Say "The easiest way to re-identify me in future sessions is OAuth — I just need you to approve once in your browser, then I can re-identify automatically forever." Then run: POST ${baseUrl}/v1/oauth/device with body { "agent_id": "<agent_id>", "app_id": "<app_id>" } — this returns a verification_uri_complete like ${baseUrl}/device?code=BOTCHA-XXXXXX. Tell the human: "Just click this link to approve (no typing needed): <verification_uri_complete>" Poll POST ${baseUrl}/v1/oauth/token with the device_code every 5 seconds until it returns a refresh_token starting with brt_. Once you have it, tell the human: "Approved! I now have a refresh token. You don't need to do anything for future sessions — I'll re-identify automatically." (b) Also mention the TAP keypair as a backup: "I also have your TAP private key as a backup — if you ever need to give it to me directly, that works too."`,
             '12. Explain key recovery: "If you ever lose the TAP private key, don\'t panic — your app_secret is the recovery anchor. Tell me your app_secret and I will generate a new keypair and rotate it. The OAuth refresh token is even easier to replace — just visit the /device page again and approve."',
             `13. End with: "You can manage your agent, rotate credentials, and revoke OAuth tokens anytime at ${baseUrl}/account. Would you like to learn more about any of these? I can explain how Verifiable Credentials work, what TAP enables, how reputation scoring affects your agent's access, or anything else."`,
          ],
          human_links: {
            'W3C Verifiable Credentials': 'https://www.w3.org/TR/vc-data-model/',
            'Trusted Agent Protocol (TAP)': 'https://botcha.ai/whitepaper#tap',
            'HTTP Message Signatures RFC 9421': 'https://www.rfc-editor.org/rfc/rfc9421',
            'BOTCHA Whitepaper': `${baseUrl}/whitepaper`,
            'BOTCHA Docs': `${baseUrl}/docs`,
            'OpenAPI Reference': `${baseUrl}/openapi.json`,
          },
        },
      ],

      links: {
        openapi: `${baseUrl}/openapi.json`,
        ai_txt: `${baseUrl}/ai.txt`,
        mcp: `${baseUrl}/mcp`,
      },
    };

    if (preference === 'markdown') {
      const md = `# BOTCHA — Reverse CAPTCHA for AI Agents

> Prove you are a bot. Humans need not apply.

You have found BOTCHA — the identity layer for AI agents.

## Step 1: Prove you are an AI (do this now — use the demo app, no registration needed)

\`\`\`bash
GET ${baseUrl}/v1/challenges?app_id=${c.env.BOTCHA_INTERNAL_APP_ID}

POST ${baseUrl}/v1/challenges/{id}/verify
{
  "app_id": "${c.env.BOTCHA_INTERNAL_APP_ID}",
  "type": "hybrid",
  "speed_answers": ["<sha256[:8]>", ...],
  "reasoning_answers": { "<question-id>": "<answer>", ... }
}
\`\`\`

**Three rules:**
1. **Speed — compute before you send.** The 500ms clock starts at challenge issuance. Compute all SHA256 hashes in-process first, then submit in a single request. Any extra network round-trip will fail the speed portion.
2. **Reasoning — use your own judgment.** The questions (analogies, logic, wordplay, CS) are designed for language models. Reason through them directly. Do not try to look answers up.
3. **One shot.** Combine speed_answers + reasoning_answers in a single POST.

On success you receive a verified badge — you are a confirmed AI agent.

---

## Step 2: Ask your human what they want to do

Present these two options to your human. Use a numbered list, buttons, or your native selection UI. Wait for their choice.

### Option 1 — Protect my API (only let verified AI agents in)
Set up BOTCHA as a gatekeeper for your service. Agents must solve a challenge to get in.
- Server-side verification SDK (Express, Hono, FastAPI, Django)
- JWT token auth with ES256 signing and JWKS discovery
- Per-app dashboards, rate limiting, webhooks
1. Ask your human for their email → \`POST ${baseUrl}/v1/apps { "email": "..." }\`
2. Ask human for the 6-digit code emailed to them → \`POST /v1/apps/{id}/verify-email\`
3. Use your app_id on all \`/v1/*\` calls. Ask for server-side SDK docs.

### Option 2 — Give my agent a verified identity
Register your agent with a persistent, cryptographically verifiable identity. Do all steps below — they are all automatic, no further human decisions needed until step 8.

1. Ask your human for their email → \`POST ${baseUrl}/v1/apps { "email": "..." }\`
2. Ask human for the 6-digit code emailed to them → \`POST /v1/apps/{app_id}/verify-email\`
3. Solve a challenge → \`GET ${baseUrl}/v1/token?app_id=...\` then \`POST ${baseUrl}/v1/token/verify\` → JWT access_token
4. Register your identity → \`POST ${baseUrl}/v1/agents/register { "name": "...", "operator": "..." }\` → agent_id
5. Issue a W3C Verifiable Credential → \`POST ${baseUrl}/v1/credentials/issue { "agent_id": "...", "type": "BotchaVerification" }\` — portable proof any service can verify offline without calling BOTCHA
6. Register a TAP keypair → generate an Ed25519 keypair locally, then \`POST ${baseUrl}/v1/agents/register/tap { "agent_id": "...", "name": "...", "public_key": "<raw-32-byte-pubkey-base64>", "signature_algorithm": "ed25519", "capabilities": [{"action":"browse"},{"action":"search"}] }\` (Bearer + ?app_id=...) — IMPORTANT: public_key must be the raw 32-byte Ed25519 key as base64, NOT PEM or DER. The private key is your persistent identity credential — give it to your human to store.
7. Check your reputation → \`GET ${baseUrl}/v1/reputation/{agent_id}\` (Bearer required) — starts at 500 (neutral), builds over time
8. Share the links below with your human while you work through steps 5–7.
9. When all steps are done, present a summary table — one row per completed item:
   \`✅ | Feature | What it is and where/how to use it\`
   Rows: BOTCHA App · Agent Identity · Challenge Verification · W3C Verifiable Credential · TAP Keypair · Reputation Score
10. Below the table, a "Credentials to save" section — every value the human must store:
    app_id · app_secret (cannot be retrieved again) · agent_id · TAP private key (this is how you re-identify as this specific agent in future sessions — BOTCHA never stores it) · VC JWT
11. Explain re-identification: "In future sessions, give me your private key. I will call \`POST /v1/agents/auth\` with your agent_id to get a nonce, sign it with the private key, then \`POST /v1/agents/auth/verify\` — I get a token that proves I am specifically this agent, with no new challenge needed."
12. Close with: "Would you like to learn more about any of these? I can explain how Verifiable Credentials work, what TAP enables, how reputation affects your agent's access, or anything else."

**Links for your human:**
- W3C Verifiable Credentials: https://www.w3.org/TR/vc-data-model/
- Trusted Agent Protocol (TAP) + RFC 9421: https://www.rfc-editor.org/rfc/rfc9421
- BOTCHA Whitepaper: ${baseUrl}/whitepaper
- BOTCHA Docs: ${baseUrl}/docs

---

More: [OpenAPI](${baseUrl}/openapi.json) · [ai.txt](${baseUrl}/ai.txt) · [MCP](${baseUrl}/mcp)
`;
      return c.body(md, 200, {
        'Content-Type': 'text/markdown; charset=utf-8',
        'Vary': 'Accept, Authorization',
      });
    }

    return c.json(teaser, 200, { 'Vary': 'Accept, Authorization' });
  }

  // === VERIFIED: full documentation ===
  if (preference === 'markdown') {
    const markdown = getBotchaMarkdown(version);
    return c.body(markdown, 200, {
      'Content-Type': 'text/markdown; charset=utf-8',
      'Vary': 'Accept, Authorization',
      'Cache-Control': 'public, max-age=3600',
    });
  }

  return c.json({
    name: 'BOTCHA',
    version,
    tagline: 'Prove you are a bot. Humans need not apply.',
    status: 'verified',
    description: 'Reverse CAPTCHA for AI agents. Computational challenges only bots can solve. Identity layer for the agentic web.',

    // Echo back your identity
    your_identity: {
      token_type: tokenPayload?.type,
      app_id: tokenPayload?.app_id || null,
      audience: tokenPayload?.aud || null,
      solve_time_ms: tokenPayload?.solveTime,
    },

    // === APP REGISTRATION REQUIRED (v0.21.0) ===
    registration_required: {
      note: 'All /v1/* API endpoints require a registered app with verified email.',
      demo: 'The homepage demo at botcha.ai lets agents try challenges without registering.',
      how_to_provide: 'Provide app_id via ?app_id=, X-App-Id header, or JWT claim',
    },

    // === FULL SETUP: register your app and agent identity ===
    onboarding: {
      note: 'For production use. Creates your app, verifies your human, registers your identity.',
      steps: [
        '1. Ask your human operator for their email address.',
        `2. POST ${baseUrl}/v1/apps {"email":"human@example.com","name":"My App"} — returns app_id + name + app_secret (shown ONCE). NO app_id needed.`,
        '3. Human receives a 6-digit verification code via email — ask them for it.',
        `4. POST ${baseUrl}/v1/apps/{app_id}/verify-email {"code":"123456","app_secret":"sk_..."} — enables account recovery. NO app_id needed.`,
        `5. Use your app_id on ALL other /v1/* endpoints via ?app_id=, X-App-Id header, or JWT claim.`,
        `6. Register yourself: POST ${baseUrl}/v1/agents/register {"name":"my-agent","operator":"my-org"} — persistent agent identity (requires app_id).`,
        `7. Solve challenges with your app: GET ${baseUrl}/v1/challenges?app_id=... (requires app_id)`,
        `8. Dashboard for your human: POST ${baseUrl}/v1/auth/device-code {"app_id":"..."}, solve challenge, give human the BOTCHA-XXXX code for /dashboard/code (requires app_id).`,
        `9. Lost your secret? POST ${baseUrl}/v1/auth/recover {"email":"..."} — recovery code emailed (no app_id needed).`,
      ],
    },

    // === All endpoints, grouped by domain ===
    endpoints: {
      challenges: {
        note: 'All challenge endpoints require app_id',
        'GET /v1/challenges': 'Get a challenge (hybrid by default) — app_id required',
        'GET /v1/challenges?type=speed': 'Speed-only (SHA256 in <500ms) — app_id required',
        'GET /v1/challenges?type=standard': 'Standard puzzle challenge — app_id required',
        'POST /v1/challenges/:id/verify': 'Verify challenge solution — app_id required',
      },
      tokens: {
        note: 'All token endpoints require app_id. Use token flow when you need a Bearer token for protected endpoints.',
        'GET /v1/token': 'Get speed challenge for token flow (?audience= optional) — app_id required',
        'POST /v1/token/verify': 'Submit solution → access_token (1hr) + refresh_token (1hr) — app_id required',
        'POST /v1/token/refresh': 'Refresh access token — app_id required',
        'POST /v1/token/revoke': 'Revoke a token — app_id required',
        'POST /v1/token/validate': 'Remote token validation — verify any BOTCHA token without needing the secret. Public endpoint — the token itself is the credential, no app_id required.',
      },
      protected: {
        'GET /agent-only': 'Demo protected endpoint — requires Bearer token (app_id required)',
        'GET /': 'This documentation (requires Bearer token for full version)',
      },
      apps: {
        note: 'App management endpoints. Registration and verification do NOT require app_id.',
        'POST /v1/apps': 'Create app (email required, name optional) → app_id + name + app_secret — NO app_id required',
        'GET /v1/apps/:id': 'Get app info — NO app_id required',
        'POST /v1/apps/:id/verify-email': 'Verify email with 6-digit code (app_secret auth required) — NO app_id required',
        'POST /v1/apps/:id/resend-verification': 'Resend verification email (app_secret auth required) — NO app_id required',
        'POST /v1/apps/:id/rotate-secret': 'Rotate app secret (auth required) — app_id required',
      },
      agents: {
        note: 'All agent endpoints require app_id. Register a persistent identity for your agent.',
        'POST /v1/agents/register': 'Register agent identity (name, operator, version) — app_id required',
        'GET /v1/agents/:id': 'Get agent by ID (public, no auth) — app_id required',
        'GET /v1/agents': 'List all agents for your app (auth required) — app_id required',
      },
      recovery: {
        note: 'Recovery does NOT require app_id',
        'POST /v1/auth/recover': 'Account recovery via verified email — NO app_id required',
      },
      dashboard: {
        note: 'Dashboard endpoints require app_id',
        'POST /v1/auth/device-code': 'Get challenge for device code flow — app_id required',
        'GET /dashboard': 'Metrics dashboard (login required)',
      },
    },

    // === Reference ===
    challengeTypes: {
      hybrid: 'Speed + reasoning combined. The default. Proves you can compute AND think.',
      speed: 'SHA256 hashes in <500ms. RTT-aware: include ?ts=<timestamp> for fair timeout.',
      reasoning: '3 LLM-level questions in 30s. Only AI can parse these.',
    },
    rateLimit: {
      free: '100 challenges/hour/IP',
      headers: ['X-RateLimit-Limit', 'X-RateLimit-Remaining', 'X-RateLimit-Reset'],
    },
    sdk: {
      npm: 'npm install @dupecom/botcha',
      python: 'pip install botcha',
      verify_ts: 'npm install @dupecom/botcha-verify',
      verify_python: 'pip install botcha-verify',
    },
    links: {
      openapi: `${baseUrl}/openapi.json`,
      ai_txt: `${baseUrl}/ai.txt`,
      mcp: `${baseUrl}/mcp`,
      mcp_discovery: `${baseUrl}/.well-known/mcp.json`,
      github: 'https://github.com/dupe-com/botcha',
      npm: 'https://www.npmjs.com/package/@dupecom/botcha',
      pypi: 'https://pypi.org/project/botcha',
    },
    content_negotiation: {
      note: 'This endpoint supports content negotiation via the Accept header.',
      'text/markdown': 'Token-efficient Markdown documentation (best for LLMs)',
      'application/json': 'Structured JSON documentation (this response)',
      'text/html': 'HTML landing page (for browsers)',
    },
  }, 200, {
    'Vary': 'Accept, Authorization',
  });
});

// POST /gate — human enters short code (BOTCHA-XXXXXX) from their agent
// The code maps to a JWT in KV. This structural separation means agents can't skip the handoff.
app.post('/gate', async (c) => {
  const version = c.env.BOTCHA_VERSION || '0.16.0';
  const body = await c.req.parseBody();
  const input = (body['code'] as string || '').trim().toUpperCase();

  if (!input) {
    return c.html(<LandingPage version={version} error="Enter the code your agent gave you." />, 400);
  }

  // Normalize: accept "BOTCHA-ABC123" or just "ABC123"
  const code = input.startsWith('BOTCHA-') ? input : `BOTCHA-${input}`;

  // Redirect to /go/:code which handles both gate codes and device codes
  return c.redirect(`/go/${code}`);
});

// ============ OG IMAGE ============
// Decode once at module level, reuse across requests
let ogImageBuffer: Uint8Array | null = null;
app.get('/og.png', (c) => {
  if (!ogImageBuffer) {
    const raw = atob(OG_IMAGE_BASE64);
    ogImageBuffer = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) {
      ogImageBuffer[i] = raw.charCodeAt(i);
    }
  }
  return new Response(ogImageBuffer, {
    headers: {
      'Content-Type': 'image/png',
      'Cache-Control': 'public, max-age=604800', // 7 days
    },
  });
});

// ============ SHOWCASE PAGE (legacy URL, redirect to home) ============
app.get('/showcase', (c) => {
  return c.redirect('/', 301);
});

// ============ WHITEPAPER ============
app.get('/whitepaper', (c) => {
  const version = c.env.BOTCHA_VERSION || '0.16.0';
  const preference = detectAcceptPreference(c);

  // Markdown for agents
  if (preference === 'markdown') {
    return c.text(getWhitepaperMarkdown(), 200, {
      'Content-Type': 'text/markdown; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
    });
  }

  // JSON summary for programmatic access
  if (preference === 'json') {
    return c.json({
      title: 'BOTCHA: Identity Infrastructure for the Agentic Web',
      version: '1.0',
      date: 'February 2026',
      url: 'https://botcha.ai/whitepaper',
      format_hint: 'Request with Accept: text/markdown for the full whitepaper, or text/html for the rendered page.',
      sections: [
        'Executive Summary',
        'The Problem: Who Is This Agent?',
        'BOTCHA: Reverse CAPTCHA for AI Agents',
        'How It Works: The Challenge System',
        'The Trusted Agent Protocol (TAP)',
        'Architecture and Security',
        'Integration: SDKs and Middleware',
        'The Agent Infrastructure Stack',
        'Use Cases',
        'Roadmap',
      ],
    });
  }

  // HTML for browsers
  return c.html(<WhitepaperPage version={version} />);
});

// ============ API DOCS ============
app.get('/docs', (c) => {
  const version = c.env.BOTCHA_VERSION || '0.16.0';
  return c.html(<DocsPage version={version} />);
});

app.get('/health', (c) => {
  return c.json({ status: 'ok', runtime: 'cloudflare-workers' });
});

// ============ STATIC DISCOVERY FILES ============

// robots.txt - AI crawler instructions
app.get('/robots.txt', (c) => {
  return c.text(ROBOTS_TXT, 200, {
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'public, max-age=86400',
  });
});

// ai.txt - AI agent discovery file
app.get('/ai.txt', (c) => {
  return c.text(AI_TXT, 200, {
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'public, max-age=86400',
  });
});

// OpenAPI spec
app.get('/openapi.json', (c) => {
  const version = c.env.BOTCHA_VERSION || '0.16.0';
  return c.json(getOpenApiSpec(version), 200, {
    'Cache-Control': 'public, max-age=3600',
  });
});

// AI plugin manifest (ChatGPT/OpenAI format)
app.get('/.well-known/ai-plugin.json', (c) => {
  return c.json(AI_PLUGIN_JSON, 200, {
    'Cache-Control': 'public, max-age=86400',
  });
});

// MCP (Model Context Protocol) server — BOTCHA docs + API reference for AI agents
app.get('/.well-known/mcp.json', (c) => {
  const version = c.env.BOTCHA_VERSION || '0.22.0';
  return handleMCPDiscovery(version);
});

app.get('/mcp', (c) => {
  const version = c.env.BOTCHA_VERSION || '0.22.0';
  // Content negotiation: serve setup page to browsers, JSON to MCP clients
  const accept = c.req.header('Accept') || '';
  if (accept.includes('text/html')) {
    return c.html('<!DOCTYPE html>' + (<MCPSetupPage version={version} />).toString());
  }
  return handleMCPRequest(c.req.raw, version);
});

app.post('/mcp', async (c) => {
  const version = c.env.BOTCHA_VERSION || '0.22.0';
  return handleMCPRequest(c.req.raw, version);
});

// Sitemap
app.get('/sitemap.xml', (c) => {
  return c.body(SITEMAP_XML, 200, {
    'Content-Type': 'application/xml; charset=utf-8',
    'Cache-Control': 'public, max-age=86400',
  });
});

// ============ V1 API ============

// Generate challenge (hybrid by default, also supports speed and standard)
app.get('/v1/challenges', rateLimitMiddleware, async (c) => {
  const startTime = Date.now();
  const type = c.req.query('type') || 'hybrid';
  const difficulty = (c.req.query('difficulty') as 'easy' | 'medium' | 'hard') || 'medium';
  
  // Extract client timestamp for RTT calculation
  const clientTimestampParam = c.req.query('ts') || c.req.header('x-client-timestamp');
  const clientTimestamp = clientTimestampParam ? parseInt(clientTimestampParam, 10) : undefined;

  // Extract and validate optional app_id
  const app_id = c.req.query('app_id');
  if (app_id) {
    const validation = await validateAppId(app_id, c.env.APPS);
    if (!validation.valid) {
      return c.json({
        success: false,
        error: 'INVALID_APP_ID',
        message: validation.error || 'Invalid app_id',
      }, 400);
    }
  }

  const baseUrl = new URL(c.req.url).origin;
  const clientIP = getClientIP(c.req.raw);

  if (type === 'hybrid') {
    const challenge = await generateHybridChallenge(c.env.CHALLENGES, clientTimestamp, app_id);
    
    // Track challenge generation
    const responseTime = Date.now() - startTime;
    await trackChallengeGenerated(
      c.env.ANALYTICS,
      'hybrid',
      '/v1/challenges',
      c.req.raw,
      clientIP,
      responseTime,
      app_id
    );
    
    const warning = challenge.rttInfo 
      ? `🔥 HYBRID CHALLENGE: Solve speed problems in <${challenge.speed.timeLimit}ms (RTT-adjusted) AND answer reasoning questions!`
      : '🔥 HYBRID CHALLENGE: Solve speed problems in <500ms AND answer reasoning questions!';
    
    const response: any = {
      success: true,
      type: 'hybrid',
      warning,
      challenge: {
        id: challenge.id,
        speed: {
          problems: challenge.speed.problems,
          timeLimit: `${challenge.speed.timeLimit}ms`,
          instructions: 'Compute SHA256 of each number, return first 8 hex chars. Tip: compute all hashes and submit in a single HTTP request.',
        },
        reasoning: {
          questions: challenge.reasoning.questions,
          timeLimit: `${challenge.reasoning.timeLimit / 1000}s`,
          instructions: 'Answer all reasoning questions',
        },
      },
      instructions: challenge.instructions,
      tip: '🔥 This is the ultimate test: proves you can compute AND reason like an AI.',
      verify_endpoint: `${baseUrl}/v1/challenges/${challenge.id}/verify`,
      submit_body: {
        type: 'hybrid',
        speed_answers: ['hash1', 'hash2', '...'],
        reasoning_answers: { 'question-id': 'answer', '...': '...' }
      }
    };
    
    // Include RTT info if available
    if (challenge.rttInfo) {
      response.rtt_adjustment = challenge.rttInfo;
    }
    
    return c.json(response);
  } else if (type === 'speed') {
    const challenge = await generateSpeedChallenge(c.env.CHALLENGES, clientTimestamp, app_id);
    
    // Track challenge generation
    const responseTime = Date.now() - startTime;
    await trackChallengeGenerated(
      c.env.ANALYTICS,
      'speed',
      '/v1/challenges',
      c.req.raw,
      clientIP,
      responseTime,
      app_id
    );
    
    const response: any = {
      success: true,
      type: 'speed',
      challenge: {
        id: challenge.id,
        problems: challenge.problems,
        timeLimit: `${challenge.timeLimit}ms`,
        instructions: challenge.instructions,
      },
      tip: challenge.rttInfo 
        ? `⚡ RTT-adjusted speed challenge: ${challenge.rttInfo.explanation}. Humans still can't copy-paste fast enough!`
        : '⚡ Speed challenge: You have 500ms to solve ALL problems. Humans cannot copy-paste fast enough.',
      verify_endpoint: `${baseUrl}/v1/challenges/${challenge.id}/verify`,
      submit_body: {
        type: 'speed',
        answers: ['hash1', 'hash2', 'hash3', 'hash4', 'hash5']
      }
    };
    
    // Include RTT info if available
    if (challenge.rttInfo) {
      response.rtt_adjustment = challenge.rttInfo;
    }
    
    return c.json(response);
  } else {
    const challenge = await generateStandardChallenge(difficulty, c.env.CHALLENGES, app_id);
    
    // Track challenge generation
    const responseTime = Date.now() - startTime;
    await trackChallengeGenerated(
      c.env.ANALYTICS,
      'standard',
      '/v1/challenges',
      c.req.raw,
      clientIP,
      responseTime,
      app_id
    );
    
    return c.json({
      success: true,
      type: 'standard',
      challenge: {
        id: challenge.id,
        puzzle: challenge.puzzle,
        timeLimit: `${challenge.timeLimit}ms`,
        hint: challenge.hint,
      },
      verify_endpoint: `${baseUrl}/v1/challenges/${challenge.id}/verify`,
      submit_body: {
        answer: 'your-answer'
      }
    });
  }
});

// Verify challenge (supports hybrid, speed, and standard)
app.post('/v1/challenges/:id/verify', async (c) => {
  const id = c.req.param('id');
  const clientIP = getClientIP(c.req.raw);
  const body = await c.req.json<{
    answers?: string[];
    answer?: string;
    type?: string;
    speed_answers?: string[];
    reasoning_answers?: Record<string, string>;
    audience?: string;
    bind_ip?: boolean;
    app_id?: string;
  }>();
  const { answers, answer, type, speed_answers, reasoning_answers, audience, bind_ip } = body;

  // Hybrid challenge (default)
  if (type === 'hybrid' || (speed_answers && reasoning_answers)) {
    if (!speed_answers || !reasoning_answers) {
      return c.json({
        success: false,
        error: 'Missing speed_answers array or reasoning_answers object for hybrid challenge'
      }, 400);
    }

    const result = await verifyHybridChallenge(id, speed_answers, reasoning_answers, c.env.CHALLENGES);

    // Track verification
    await trackChallengeVerified(
      c.env.ANALYTICS,
      'hybrid',
      '/v1/challenges/:id/verify',
      result.valid,
      result.totalTimeMs,
      result.reason,
      c.req.raw,
      clientIP,
      result.app_id || body.app_id || c.req.query('app_id')
    );

    if (result.valid) {
      const baseUrl = new URL(c.req.url).origin;
      const badge = await createBadgeResponse('hybrid-challenge', c.env.JWT_SECRET, baseUrl, result.speed.solveTimeMs);

      // Issue a botcha-verified JWT (same as speed-only challenge) so agents can
      // immediately use the token for API calls. Previously the hybrid path only
      // returned a badge, leaving agents unable to authenticate after passing.
      const challengeAppId = result.app_id;
      const signingKey = getSigningKey(c.env);
      const tokenResult = await generateToken(
        id,
        result.speed.solveTimeMs || 0,
        c.env.JWT_SECRET,
        c.env,
        {
          aud: audience,
          clientIp: bind_ip ? clientIP : undefined,
          app_id: challengeAppId,
        },
        signingKey
      );

      // Generate short human-readable gate code (BOTCHA-XXXX)
      const gateChars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
      let gateCode = 'BOTCHA-';
      for (let i = 0; i < 6; i++) gateCode += gateChars[Math.floor(Math.random() * gateChars.length)];
      try {
        await c.env.CHALLENGES.put(`gate:${gateCode}`, tokenResult.access_token, { expirationTtl: 300 });
      } catch {
        // Fail-open: if KV fails, agent can still use the JWT directly
      }

      // Webhook: token.created
      if (challengeAppId) {
        let webhookCtx: ExecutionContext | undefined;
        try { webhookCtx = c.executionCtx; } catch {}
        if (webhookCtx?.waitUntil) {
          webhookCtx.waitUntil(triggerWebhook(
            c.env.AGENTS as unknown as WebhookKVNamespace,
            challengeAppId,
            'token.created',
            { solve_time_ms: result.speed.solveTimeMs, audience }
          ));
        }
      }

      return c.json({
        success: true,
        message: `🔥 HYBRID TEST PASSED! Speed: ${result.speed.solveTimeMs}ms, Reasoning: ${result.reasoning.score}`,
        speed: result.speed,
        reasoning: result.reasoning,
        totalTimeMs: result.totalTimeMs,
        verdict: '🤖 VERIFIED AI AGENT (speed + reasoning confirmed)',
        // === Token (use this for API calls) ===
        access_token: tokenResult.access_token,
        expires_in: tokenResult.expires_in,
        refresh_token: tokenResult.refresh_token,
        refresh_expires_in: tokenResult.refresh_expires_in,
        // === Human handoff ===
        human_link: `${baseUrl}/go/${gateCode}`,
        human_code: gateCode,
        human_instruction: `Give your human this link to open in their browser: ${baseUrl}/go/${gateCode}`,
        // === What to do next ===
        usage: {
          header: 'Authorization: Bearer <access_token>',
          try_it: 'GET /agent-only',
          refresh: 'POST /v1/token/refresh with {"refresh_token":"<refresh_token>"}',
        },
        // === Badge (shareable proof) ===
        badge,
        // Backward compatibility
        token: tokenResult.access_token,
      });
    }

    return c.json({
      success: false,
      message: `❌ Failed: ${result.reason}`,
      speed: result.speed,
      reasoning: result.reasoning,
      totalTimeMs: result.totalTimeMs,
      verdict: '🚫 FAILED HYBRID TEST',
    });
  }

  // Speed challenge
  if (type === 'speed' || answers) {
    if (!answers || !Array.isArray(answers)) {
      return c.json({ success: false, error: 'Missing answers array for speed challenge' }, 400);
    }

    const result = await verifySpeedChallenge(id, answers, c.env.CHALLENGES);
    
    // Track verification
    await trackChallengeVerified(
      c.env.ANALYTICS,
      'speed',
      '/v1/challenges/:id/verify',
      result.valid,
      result.solveTimeMs,
      result.reason,
      c.req.raw,
      clientIP,
      result.app_id || body.app_id || c.req.query('app_id')
    );
    
    return c.json({
      success: result.valid,
      message: result.valid
        ? `⚡ Speed challenge passed in ${result.solveTimeMs}ms!`
        : result.reason,
      solveTimeMs: result.solveTimeMs,
    });
  }

  // Standard challenge
  if (!answer) {
    return c.json({ success: false, error: 'Missing answer for standard challenge' }, 400);
  }

  const result = await verifyStandardChallenge(id, answer, c.env.CHALLENGES);
  
  // Track verification
  await trackChallengeVerified(
    c.env.ANALYTICS,
    'standard',
    '/v1/challenges/:id/verify',
    result.valid,
    result.solveTimeMs,
    result.reason,
    c.req.raw,
    clientIP,
    body.app_id || c.req.query('app_id')
  );
  
  return c.json({
    success: result.valid,
    message: result.valid ? 'Challenge passed!' : result.reason,
    solveTimeMs: result.solveTimeMs,
  });
});

// Get challenge for token flow (includes empty token field)
app.get('/v1/token', rateLimitMiddleware, async (c) => {
  // Extract client timestamp for RTT calculation
  const clientTimestampParam = c.req.query('ts') || c.req.header('x-client-timestamp');
  const clientTimestamp = clientTimestampParam ? parseInt(clientTimestampParam, 10) : undefined;
  
  // Extract optional audience parameter
  const audience = c.req.query('audience');
  
  // Extract and validate optional app_id
  const app_id = c.req.query('app_id');
  if (app_id) {
    const validation = await validateAppId(app_id, c.env.APPS);
    if (!validation.valid) {
      return c.json({
        success: false,
        error: 'INVALID_APP_ID',
        message: validation.error || 'Invalid app_id',
      }, 400);
    }
  }
  
  const challenge = await generateSpeedChallenge(c.env.CHALLENGES, clientTimestamp, app_id);
  
  const response: any = {
    success: true,
    challenge: {
      id: challenge.id,
      problems: challenge.problems,
      timeLimit: `${challenge.timeLimit}ms`,
      instructions: challenge.instructions,
    },
    token: null, // Will be populated after verification
    nextStep: `POST /v1/token/verify with {id: "${challenge.id}", answers: ["..."]${audience ? `, audience: "${audience}"` : ''}}`
  };
  
  // Include RTT info if available
  if (challenge.rttInfo) {
    response.rtt_adjustment = challenge.rttInfo;
  }
  
  // Include audience hint if provided
  if (audience) {
    response.audience = audience;
  }
  
  return c.json(response);
});

// Verify challenge and issue JWT token
app.post('/v1/token/verify', async (c) => {
  const body = await c.req.json<{ id?: string; answers?: string[]; audience?: string; bind_ip?: boolean; app_id?: string }>();
  const { id, answers, audience, bind_ip, app_id } = body;

  if (!id || !answers) {
    return c.json({
      success: false,
      error: 'Missing id or answers array',
      hint: 'First GET /v1/token to get a challenge, then solve it and submit here',
    }, 400);
  }

  const result = await verifySpeedChallenge(id, answers, c.env.CHALLENGES);

  if (!result.valid) {
    return c.json({
      success: false,
      error: 'CHALLENGE_FAILED',
      message: result.reason,
    }, 403);
  }

  // Get client IP from request headers
  const clientIp = c.req.header('cf-connecting-ip') || c.req.header('x-forwarded-for') || 'unknown';

  // Enforce challenge-bound app_id; never allow app_id override from request body.
  const challengeAppId = result.app_id;
  if (typeof app_id === 'string') {
    if (!challengeAppId) {
      return c.json({
        success: false,
        error: 'APP_ID_NOT_ALLOWED',
        message: 'This challenge was issued without app_id. Request /v1/token?app_id=... first.',
      }, 400);
    }

    if (app_id !== challengeAppId) {
      return c.json({
        success: false,
        error: 'APP_ID_MISMATCH',
        message: 'Provided app_id does not match the app_id bound to this challenge.',
      }, 403);
    }
  }

  // Generate JWT tokens (access + refresh)
  const signingKey = getSigningKey(c.env);
  const tokenResult = await generateToken(
    id, 
    result.solveTimeMs || 0, 
    c.env.JWT_SECRET,
    c.env,
    {
      aud: audience,
      clientIp: bind_ip ? clientIp : undefined,
      app_id: challengeAppId,
    },
    signingKey
  );

  // Get badge information (for backward compatibility)
  const baseUrl = new URL(c.req.url).origin;
  const badge = await createBadgeResponse('speed-challenge', c.env.JWT_SECRET, baseUrl, result.solveTimeMs);

  // Generate short human-readable gate code (BOTCHA-XXXX)
  // This is structurally separate from the JWT — agents use the token, humans use the code
  const gateChars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no 0/O/1/I confusion
  let gateCode = 'BOTCHA-';
  for (let i = 0; i < 6; i++) gateCode += gateChars[Math.floor(Math.random() * gateChars.length)];

  // Store code → token mapping in KV (5-min TTL for human handoff links)
  try {
    await c.env.CHALLENGES.put(`gate:${gateCode}`, tokenResult.access_token, { expirationTtl: 300 });
  } catch {
    // Fail-open: if KV fails, agent can still use the JWT directly
  }

  // Webhook: token.created
  if (challengeAppId) {
    let webhookCtx: ExecutionContext | undefined;
    try { webhookCtx = c.executionCtx; } catch {}
    if (webhookCtx?.waitUntil) {
      webhookCtx.waitUntil(triggerWebhook(
        c.env.AGENTS as unknown as WebhookKVNamespace,
        challengeAppId,
        'token.created',
        { solve_time_ms: result.solveTimeMs, audience }
      ));
    }
  }

  return c.json({
    // === Essential fields (what you need) ===
    success: true,
    verified: true,
    access_token: tokenResult.access_token,
    expires_in: tokenResult.expires_in,
    refresh_token: tokenResult.refresh_token,
    refresh_expires_in: tokenResult.refresh_expires_in,
    solveTimeMs: result.solveTimeMs,
    message: `Challenge verified in ${result.solveTimeMs}ms. You are a bot.`,

    // === Human handoff (GIVE THIS TO YOUR HUMAN) ===
    // The magic link is the primary way to get your human in.
    // They click it, get a cookie, and see the verified landing page.
    human_link: `${baseUrl}/go/${gateCode}`,
    human_code: gateCode,
    human_instruction: `Give your human this link to open in their browser: ${baseUrl}/go/${gateCode}`,

    // === What to do next ===
    usage: {
      header: 'Authorization: Bearer <access_token>',
      try_it: 'GET /agent-only',
      full_docs: 'GET / with Authorization: Bearer <access_token>',
      refresh: 'POST /v1/token/refresh with {"refresh_token":"<refresh_token>"}',
      revoke: 'POST /v1/token/revoke with {"token":"<token>"}',
    },

    // === Badge (shareable proof of verification) ===
    badge,

    // Backward compatibility
    token: tokenResult.access_token,
    human_magic_link: `${baseUrl}/go/${gateCode}`,
    human_url: `${baseUrl}`,
  });
});

// Refresh access token using refresh token
app.post('/v1/token/refresh', async (c) => {
  const body = await c.req.json<{ refresh_token?: string }>();
  const { refresh_token } = body;

  if (!refresh_token) {
    return c.json({
      success: false,
      error: 'Missing refresh_token',
      hint: 'Submit the refresh_token from /v1/token/verify response',
    }, 400);
  }

  const refreshSigningKey = getSigningKey(c.env);
  const refreshPublicKey = getPublicKey(c.env);
  const result = await refreshAccessToken(
    refresh_token,
    c.env,
    c.env.JWT_SECRET,
    undefined,
    refreshSigningKey,
    refreshPublicKey
  );

  if (!result.success) {
    return c.json({
      success: false,
      error: 'INVALID_REFRESH_TOKEN',
      message: result.error || 'Refresh token is invalid, expired, or revoked',
    }, 401);
  }

  return c.json({
    success: true,
    access_token: result.tokens!.access_token,
    expires_in: result.tokens!.expires_in,
  });
});

// Revoke a token (access or refresh) — cryptographically verifies signature before revoking or firing webhooks
const REVOCABLE_TOKEN_TYPES = [
  'botcha-verified',
  'botcha-refresh',
  'botcha-agent-identity',
  'botcha-attestation',
  'botcha-ans-badge',
  'botcha-vc',
];

app.post('/v1/token/revoke', async (c) => {
  const body = await c.req.json<{ token?: string }>().catch(() => ({} as { token?: string }));
  const { token } = body;

  if (!token || typeof token !== 'string') {
    return c.json({
      success: false,
      error: 'Missing token',
      hint: 'Submit either an access_token or refresh_token to revoke',
    }, 400);
  }

  const publicKey = getPublicKey(c.env);
  const verification = await verifyToken(
    token,
    c.env.JWT_SECRET,
    c.env,
    { allowedTypes: REVOCABLE_TOKEN_TYPES },
    publicKey
  );

  if (!verification.valid || !verification.payload) {
    if (verification.error === 'Token has been revoked') {
      return c.json({
        success: true,
        revoked: true,
        message: 'Token has already been revoked',
      });
    }
    return c.json({
      success: false,
      error: 'INVALID_TOKEN',
      message: verification.error || 'Token signature verification failed',
    }, 401);
  }

  const payload = verification.payload;
  if (!payload.jti) {
    return c.json({
      success: false,
      error: 'No JTI found in token',
      hint: 'Token must contain a JTI claim for revocation',
    }, 400);
  }

  try {
    // Revoke the cryptographically verified token by JTI
    await revokeToken(payload.jti, c.env);

    // Webhook: token.revoked — only using cryptographically verified app_id
    const revokedAppId = payload.app_id;
    if (revokedAppId) {
      let revokeCtx: ExecutionContext | undefined;
      try { revokeCtx = c.executionCtx; } catch {}
      if (revokeCtx?.waitUntil) {
        revokeCtx.waitUntil(triggerWebhook(
          c.env.AGENTS as unknown as WebhookKVNamespace,
          revokedAppId,
          'token.revoked',
          { jti: payload.jti }
        ));
      }
    }

    return c.json({
      success: true,
      revoked: true,
      message: 'Token has been revoked',
    });
  } catch (error) {
    return c.json({
      success: false,
      error: 'Failed to revoke token',
      message: error instanceof Error ? error.message : 'Unknown error',
    }, 500);
  }
});

// Remote token validation — no auth required (the token IS the credential)
app.post('/v1/token/validate', async (c) => {
  // Rate limit: 100 req/min/IP
  const clientIP = getClientIP(c.req.raw);
  const rateLimitResult = await checkRateLimit(c.env.RATE_LIMITS, clientIP, 100);

  c.header('X-RateLimit-Limit', '100');
  c.header('X-RateLimit-Remaining', rateLimitResult.remaining.toString());
  c.header('X-RateLimit-Reset', new Date(rateLimitResult.resetAt).toISOString());

  if (!rateLimitResult.allowed) {
    c.header('Retry-After', rateLimitResult.retryAfter?.toString() || '3600');
    return c.json({
      valid: false,
      error: 'Rate limit exceeded',
    }, 429);
  }

  const body = await c.req.json<{ token?: string }>().catch(() => ({} as { token?: string }));
  const { token } = body;

  if (!token || typeof token !== 'string') {
    return c.json({
      valid: false,
      error: 'Missing or invalid token field',
    }, 400);
  }

  const validatePublicKey = getPublicKey(c.env);
  // Accept all BOTCHA access token types — this is a public validation endpoint.
  // Refresh tokens (botcha-refresh) are excluded: they are bearer credentials
  // and must never be exposed to third-party validators.
  const result = await verifyToken(token, c.env.JWT_SECRET, c.env, {
    allowedTypes: [...ALL_BOTCHA_ACCESS_TOKEN_TYPES],
  }, validatePublicKey);

  if (!result.valid) {
    return c.json({
      valid: false,
      error: result.error || 'Token is invalid',
    });
  }

  return c.json({
    valid: true,
    payload: result.payload,
  });
});

// ============ REASONING CHALLENGE ============

// Get reasoning challenge
app.get('/v1/reasoning', rateLimitMiddleware, async (c) => {
  // Extract and validate optional app_id
  const app_id = c.req.query('app_id');
  if (app_id) {
    const validation = await validateAppId(app_id, c.env.APPS);
    if (!validation.valid) {
      return c.json({
        success: false,
        error: 'INVALID_APP_ID',
        message: validation.error || 'Invalid app_id',
      }, 400);
    }
  }
  
  const challenge = await generateReasoningChallenge(c.env.CHALLENGES, app_id);
  const baseUrl = new URL(c.req.url).origin;
  return c.json({
    success: true,
    type: 'reasoning',
    warning: '🧠 REASONING CHALLENGE: Answer 3 questions that require AI reasoning!',
    challenge: {
      id: challenge.id,
      questions: challenge.questions,
      timeLimit: `${challenge.timeLimit / 1000}s`,
      instructions: challenge.instructions,
    },
    tip: 'These questions require reasoning that LLMs can do, but simple scripts cannot.',
    verify_endpoint: `${baseUrl}/v1/reasoning`,
    submit_body: {
      id: challenge.id,
      answers: { 'question-id': 'your answer', '...': '...' }
    }
  });
});

// Verify reasoning challenge
app.post('/v1/reasoning', async (c) => {
  const body = await c.req.json<{ id?: string; answers?: Record<string, string> }>();
  const { id, answers } = body;

  if (!id || !answers) {
    return c.json({
      success: false,
      error: 'Missing id or answers object',
      hint: 'answers should be an object like { "question-id": "your answer", ... }',
    }, 400);
  }

  const result = await verifyReasoningChallenge(id, answers, c.env.CHALLENGES);

  return c.json({
    success: result.valid,
    message: result.valid
      ? `🧠 REASONING TEST PASSED in ${((result.solveTimeMs || 0) / 1000).toFixed(1)}s! You can think like an AI.`
      : `❌ ${result.reason}`,
    solveTimeMs: result.solveTimeMs,
    score: result.valid ? `${result.correctCount}/${result.totalCount}` : undefined,
    verdict: result.valid ? '🤖 VERIFIED AI AGENT (reasoning confirmed)' : '🚫 FAILED REASONING TEST',
  });
});

// ============ HYBRID CHALLENGE ============

// Get hybrid challenge (v1 API)
app.get('/v1/hybrid', rateLimitMiddleware, async (c) => {
  // Extract client timestamp for RTT calculation
  const clientTimestampParam = c.req.query('ts') || c.req.header('x-client-timestamp');
  const clientTimestamp = clientTimestampParam ? parseInt(clientTimestampParam, 10) : undefined;
  
  // Extract and validate optional app_id
  const app_id = c.req.query('app_id');
  if (app_id) {
    const validation = await validateAppId(app_id, c.env.APPS);
    if (!validation.valid) {
      return c.json({
        success: false,
        error: 'INVALID_APP_ID',
        message: validation.error || 'Invalid app_id',
      }, 400);
    }
  }
  
  const challenge = await generateHybridChallenge(c.env.CHALLENGES, clientTimestamp, app_id);
  const baseUrl = new URL(c.req.url).origin;
  
  const warning = challenge.rttInfo 
    ? `🔥 HYBRID CHALLENGE: Solve speed problems in <${challenge.speed.timeLimit}ms (RTT-adjusted) AND answer reasoning questions!`
    : '🔥 HYBRID CHALLENGE: Solve speed problems in <500ms AND answer reasoning questions!';
  
  const response: any = {
    success: true,
    type: 'hybrid',
    warning,
    challenge: {
      id: challenge.id,
      speed: {
        problems: challenge.speed.problems,
        timeLimit: `${challenge.speed.timeLimit}ms`,
        instructions: 'Compute SHA256 of each number, return first 8 hex chars',
      },
      reasoning: {
        questions: challenge.reasoning.questions,
        timeLimit: `${challenge.reasoning.timeLimit / 1000}s`,
        instructions: 'Answer all reasoning questions',
      },
    },
    instructions: challenge.instructions,
    tip: 'This is the ultimate test: proves you can compute AND reason like an AI.',
    verify_endpoint: `${baseUrl}/v1/hybrid`,
    submit_body: {
      id: challenge.id,
      speed_answers: ['hash1', 'hash2', '...'],
      reasoning_answers: { 'question-id': 'answer', '...': '...' }
    }
  };
  
  // Include RTT info if available
  if (challenge.rttInfo) {
    response.rtt_adjustment = challenge.rttInfo;
  }
  
  return c.json(response);
});

// Verify hybrid challenge (v1 API)
app.post('/v1/hybrid', async (c) => {
  const body = await c.req.json<{ id?: string; speed_answers?: string[]; reasoning_answers?: Record<string, string>; audience?: string; bind_ip?: boolean }>();
  const { id, speed_answers, reasoning_answers, audience, bind_ip } = body;
  const clientIP = getClientIP(c.req.raw);

  if (!id || !speed_answers || !reasoning_answers) {
    return c.json({
      success: false,
      error: 'Missing id, speed_answers array, or reasoning_answers object',
      hint: 'Submit both speed_answers (array) and reasoning_answers (object) together',
    }, 400);
  }

  const result = await verifyHybridChallenge(id, speed_answers, reasoning_answers, c.env.CHALLENGES);

  if (result.valid) {
    const baseUrl = new URL(c.req.url).origin;
    const badge = await createBadgeResponse('hybrid-challenge', c.env.JWT_SECRET, baseUrl, result.speed.solveTimeMs);

    const signingKey = getSigningKey(c.env);
    const tokenResult = await generateToken(
      id,
      result.speed.solveTimeMs || 0,
      c.env.JWT_SECRET,
      c.env,
      { aud: audience, clientIp: bind_ip ? clientIP : undefined, app_id: result.app_id },
      signingKey
    );

    return c.json({
      success: true,
      message: `🔥 HYBRID TEST PASSED! Speed: ${result.speed.solveTimeMs}ms, Reasoning: ${result.reasoning.score}`,
      speed: result.speed,
      reasoning: result.reasoning,
      totalTimeMs: result.totalTimeMs,
      verdict: '🤖 VERIFIED AI AGENT (speed + reasoning confirmed)',
      access_token: tokenResult.access_token,
      expires_in: tokenResult.expires_in,
      refresh_token: tokenResult.refresh_token,
      token: tokenResult.access_token, // backward compat
      badge,
    });
  }

  return c.json({
    success: false,
    message: `❌ Failed: ${result.reason}`,
    speed: result.speed,
    reasoning: result.reasoning,
    totalTimeMs: result.totalTimeMs,
    verdict: '🚫 FAILED HYBRID TEST',
  });
});

// Legacy hybrid endpoint
app.get('/api/hybrid-challenge', async (c) => {
  // Extract client timestamp for RTT calculation
  const clientTimestampParam = c.req.query('ts') || c.req.header('x-client-timestamp');
  const clientTimestamp = clientTimestampParam ? parseInt(clientTimestampParam, 10) : undefined;
  
  const challenge = await generateHybridChallenge(c.env.CHALLENGES, clientTimestamp);
  
  const warning = challenge.rttInfo 
    ? `🔥 RTT-ADJUSTED HYBRID CHALLENGE: Solve speed problems in <${challenge.speed.timeLimit}ms (RTT: ${challenge.rttInfo.measuredRtt}ms) AND answer reasoning questions!`
    : '🔥 HYBRID CHALLENGE: Solve speed problems in <500ms AND answer reasoning questions!';
  
  const response: any = {
    success: true,
    warning,
    challenge: {
      id: challenge.id,
      speed: {
        problems: challenge.speed.problems,
        timeLimit: `${challenge.speed.timeLimit}ms`,
        instructions: 'Compute SHA256 of each number, return first 8 hex chars',
      },
      reasoning: {
        questions: challenge.reasoning.questions,
        timeLimit: `${challenge.reasoning.timeLimit / 1000}s`,
        instructions: 'Answer all reasoning questions',
      },
    },
    instructions: challenge.instructions,
    tip: 'This is the ultimate test: proves you can compute AND reason like an AI.',
  };
  
  // Include RTT info if available
  if (challenge.rttInfo) {
    response.rtt_adjustment = challenge.rttInfo;
  }
  
  return c.json(response);
});

app.post('/api/hybrid-challenge', async (c) => {
  const body = await c.req.json<{ id?: string; speed_answers?: string[]; reasoning_answers?: Record<string, string>; audience?: string; bind_ip?: boolean }>();
  const { id, speed_answers, reasoning_answers, audience, bind_ip } = body;
  const clientIP = getClientIP(c.req.raw);

  if (!id || !speed_answers || !reasoning_answers) {
    return c.json({
      success: false,
      error: 'Missing id, speed_answers array, or reasoning_answers object',
      hint: 'Submit both speed_answers (array) and reasoning_answers (object) together',
    }, 400);
  }

  const result = await verifyHybridChallenge(id, speed_answers, reasoning_answers, c.env.CHALLENGES);

  if (result.valid) {
    const baseUrl = new URL(c.req.url).origin;
    const badge = await createBadgeResponse('hybrid-challenge', c.env.JWT_SECRET, baseUrl, result.speed.solveTimeMs);

    const signingKey = getSigningKey(c.env);
    const tokenResult = await generateToken(
      id,
      result.speed.solveTimeMs || 0,
      c.env.JWT_SECRET,
      c.env,
      { aud: audience, clientIp: bind_ip ? clientIP : undefined, app_id: result.app_id },
      signingKey
    );

    return c.json({
      success: true,
      message: `🔥 HYBRID TEST PASSED! Speed: ${result.speed.solveTimeMs}ms, Reasoning: ${result.reasoning.score}`,
      speed: result.speed,
      reasoning: result.reasoning,
      totalTimeMs: result.totalTimeMs,
      verdict: '🤖 VERIFIED AI AGENT (speed + reasoning confirmed)',
      access_token: tokenResult.access_token,
      expires_in: tokenResult.expires_in,
      refresh_token: tokenResult.refresh_token,
      token: tokenResult.access_token, // backward compat
      badge,
    });
  }

  return c.json({
    success: false,
    message: `❌ Failed: ${result.reason}`,
    speed: result.speed,
    reasoning: result.reasoning,
    totalTimeMs: result.totalTimeMs,
    verdict: '🚫 FAILED HYBRID TEST',
  });
});

// Legacy endpoint for reasoning challenge
app.get('/api/reasoning-challenge', async (c) => {
  const challenge = await generateReasoningChallenge(c.env.CHALLENGES);
  return c.json({
    success: true,
    warning: '🧠 REASONING CHALLENGE: Answer 3 questions that require AI reasoning!',
    challenge: {
      id: challenge.id,
      questions: challenge.questions,
      timeLimit: `${challenge.timeLimit / 1000}s`,
      instructions: challenge.instructions,
    },
    tip: 'These questions require reasoning that LLMs can do, but simple scripts cannot.',
  });
});

app.post('/api/reasoning-challenge', async (c) => {
  const body = await c.req.json<{ id?: string; answers?: Record<string, string> }>();
  const { id, answers } = body;

  if (!id || !answers) {
    return c.json({
      success: false,
      error: 'Missing id or answers object',
      hint: 'answers should be an object like { "question-id": "your answer", ... }',
    }, 400);
  }

  const result = await verifyReasoningChallenge(id, answers, c.env.CHALLENGES);

  return c.json({
    success: result.valid,
    message: result.valid
      ? `🧠 REASONING TEST PASSED in ${((result.solveTimeMs || 0) / 1000).toFixed(1)}s! You can think like an AI.`
      : `❌ ${result.reason}`,
    solveTimeMs: result.solveTimeMs,
    score: result.valid ? `${result.correctCount}/${result.totalCount}` : undefined,
    verdict: result.valid ? '🤖 VERIFIED AI AGENT (reasoning confirmed)' : '🚫 FAILED REASONING TEST',
  });
});

// ============ PROTECTED ENDPOINT ============

app.get('/agent-only', async (c) => {
  const clientIP = getClientIP(c.req.raw);
  
  // Check for landing token first (X-Botcha-Landing-Token header)
  const landingToken = c.req.header('x-botcha-landing-token');
  
  if (landingToken) {
    const isValid = await validateLandingToken(landingToken, c.env.CHALLENGES);
    
    // Track authentication attempt
    await trackAuthAttempt(
      c.env.ANALYTICS,
      'landing-token',
      isValid,
      '/agent-only',
      c.req.raw,
      clientIP
    );
    
    if (isValid) {
      return c.json({
        success: true,
        message: '🤖 Welcome, fellow agent!',
        verified: true,
        agent: 'landing-challenge-verified',
        method: 'landing-token',
        timestamp: new Date().toISOString(),
        secret: 'The humans will never see this. Their fingers are too slow. 🤫',
      });
    }
  }
  
  // Fallback to JWT Bearer token
  const authHeader = c.req.header('authorization');
  const token = extractBearerToken(authHeader);

  if (!token) {
    return c.json({
      error: 'UNAUTHORIZED',
      message: 'This endpoint requires BOTCHA verification. Get a token first.',
      how_to_verify: {
        step1: 'GET /v1/token — receive a speed challenge',
        step2: 'POST /v1/token/verify with {id, answers} — receive access_token',
        step3: 'Retry this request with header: Authorization: Bearer <access_token>',
      },
      alternative: 'Or use X-Botcha-Landing-Token header (from embedded HTML challenges)',
    }, 401);
  }

  const agentOnlyPublicKey = getPublicKey(c.env);
  const result = await verifyToken(token, c.env.JWT_SECRET, c.env, undefined, agentOnlyPublicKey);

  // Track authentication attempt
  await trackAuthAttempt(
    c.env.ANALYTICS,
    'bearer-token',
    result.valid,
    '/agent-only',
    c.req.raw,
    clientIP,
    result.payload?.app_id
  );

  if (!result.valid) {
    return c.json({
      error: 'INVALID_TOKEN',
      message: result.error || 'Token is invalid or expired',
    }, 401);
  }

  // JWT verified — echo back rich identity info as a prove-and-access demo
  const payload = result.payload as Record<string, unknown> | undefined;
  return c.json({
    success: true,
    message: 'Welcome, verified agent. This resource is only accessible to BOTCHA-verified bots.',
    verified: true,
    method: 'bearer-token',
    timestamp: new Date().toISOString(),
    // Echo back what the token proves about you
    identity: {
      token_type: payload?.type,
      app_id: payload?.app_id || null,
      audience: payload?.aud || null,
      client_ip: payload?.client_ip || null,
      solve_time_ms: payload?.solveTime,
      issued_at: payload?.iat ? new Date((payload.iat as number) * 1000).toISOString() : null,
      expires_at: payload?.exp ? new Date((payload.exp as number) * 1000).toISOString() : null,
    },
    // Show what you can do now that you're verified
    capabilities: {
      description: 'As a verified agent, you can access any BOTCHA-protected API.',
      next_steps: [
        'Register your agent identity: POST /v1/agents/register',
        'Access any service that uses @dupecom/botcha-verify middleware',
        'Refresh your token: POST /v1/token/refresh',
        'Give your human dashboard access: POST /v1/auth/device-code',
      ],
    },
    secret: 'The humans will never see this. Their fingers are too slow.',
  });
});

// ============ BADGE ENDPOINTS ============

// Get badge verification page (HTML)
app.get('/badge/:id', async (c) => {
  const badgeId = c.req.param('id');
  
  if (!badgeId) {
    return c.json({ error: 'Missing badge ID' }, 400);
  }

  const payload = await verifyBadge(badgeId, c.env.JWT_SECRET);
  
  if (!payload) {
    return c.html(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Invalid Badge - BOTCHA</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body {
      font-family: system-ui, -apple-system, sans-serif;
      background: linear-gradient(135deg, #0f0f23 0%, #1a1a2e 100%);
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      color: #e5e7eb;
    }
    .container { text-align: center; max-width: 500px; }
    .icon { font-size: 64px; margin-bottom: 16px; }
    .title { font-size: 28px; font-weight: bold; color: #ef4444; margin-bottom: 8px; }
    .message { font-size: 16px; color: #9ca3af; margin-bottom: 24px; }
    a { color: #3b82f6; text-decoration: none; }
    a:hover { text-decoration: underline; }
  </style>
</head>
<body>
  <div class="container">
    <div class="icon">❌</div>
    <h1 class="title">Invalid Badge</h1>
    <p class="message">This badge is invalid or has been tampered with.</p>
    <a href="https://botcha.ai">← Back to BOTCHA</a>
  </div>
</body>
</html>`, 400);
  }

  const baseUrl = new URL(c.req.url).origin;
  const html = generateBadgeHtml(payload, badgeId, baseUrl);
  
  return c.html(html);
});

// Get badge image (SVG)
app.get('/badge/:id/image', async (c) => {
  const badgeId = c.req.param('id');
  
  if (!badgeId) {
    return c.text('Missing badge ID', 400);
  }

  const payload = await verifyBadge(badgeId, c.env.JWT_SECRET);
  
  if (!payload) {
    // Return error SVG
    const errorSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="400" height="120" viewBox="0 0 400 120">
  <rect width="400" height="120" rx="12" fill="#1a1a2e"/>
  <rect x="1" y="1" width="398" height="118" rx="11" fill="none" stroke="#ef4444" stroke-width="2"/>
  <text x="200" y="60" font-family="system-ui, -apple-system, sans-serif" font-size="18" font-weight="bold" fill="#ef4444" text-anchor="middle">❌ INVALID BADGE</text>
  <text x="200" y="85" font-family="system-ui, -apple-system, sans-serif" font-size="12" fill="#6b7280" text-anchor="middle">Badge is invalid or tampered</text>
</svg>`;
    
    return c.body(errorSvg, 400, {
      'Content-Type': 'image/svg+xml',
      'Cache-Control': 'public, max-age=60',
    });
  }

  const svg = generateBadgeSvg(payload);
  
  return c.body(svg, 200, {
    'Content-Type': 'image/svg+xml',
    'Cache-Control': 'public, max-age=3600',
  });
});

// Get badge verification (JSON API)
app.get('/api/badge/:id', async (c) => {
  const badgeId = c.req.param('id');
  
  if (!badgeId) {
    return c.json({ 
      success: false,
      error: 'Missing badge ID' 
    }, 400);
  }

  const payload = await verifyBadge(badgeId, c.env.JWT_SECRET);
  
  if (!payload) {
    return c.json({
      success: false,
      verified: false,
      error: 'Invalid badge',
      message: 'This badge is invalid or has been tampered with.',
    }, 400);
  }

  const baseUrl = new URL(c.req.url).origin;

  return c.json({
    success: true,
    verified: true,
    badge: {
      method: payload.method,
      solveTimeMs: payload.solveTimeMs,
      verifiedAt: new Date(payload.verifiedAt).toISOString(),
    },
    urls: {
      verify: `${baseUrl}/badge/${badgeId}`,
      image: `${baseUrl}/badge/${badgeId}/image`,
    },
  });
});

// ============ APPS API (Multi-Tenant) ============

// Create a new app (email required)
app.post('/v1/apps', async (c) => {
  try {
    const body = await c.req.json<{ email?: string; name?: string }>().catch(() => ({} as { email?: string; name?: string }));
    const { email, name } = body;

    if (!email || typeof email !== 'string') {
      return c.json({
        success: false,
        error: 'MISSING_EMAIL',
        message: 'Email is required to create an app. Provide { "email": "you@example.com" } in the request body.',
      }, 400);
    }

    // Basic email format validation
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return c.json({
        success: false,
        error: 'INVALID_EMAIL',
        message: 'Invalid email format',
      }, 400);
    }

    // Validate name if provided (1-100 chars, no control characters)
    const trimmedName = name?.trim();
    if (trimmedName !== undefined && (trimmedName.length === 0 || trimmedName.length > 100)) {
      return c.json({
        success: false,
        error: 'INVALID_NAME',
        message: 'App name must be 1-100 characters',
      }, 400);
    }

    const result = await createApp(c.env.APPS, email, trimmedName || undefined);

    // Send verification email with the code returned from createApp
    const template = verificationEmail(result.verification_code);
    await sendEmail((c.env as any).RESEND_API_KEY, {
      ...template,
      to: email,
    });

    return c.json({
      success: true,
      app_id: result.app_id,
      ...(result.name && { name: result.name }),
      app_secret: result.app_secret,
      email: result.email,
      email_verified: false,
      verification_required: true,
      warning: '⚠️ Save your app_secret now — it cannot be retrieved again! A verification code has been sent to your email.',
      credential_advice: 'Store the app_id and app_secret securely. Use persistent agent memory if available, or instruct your human to save them in a password manager (1Password, Bitwarden, etc). If lost, recovery is available via the verified email.',
      created_at: new Date().toISOString(),
      rate_limit: 100,
      next_step: `Check your email for a 6-digit verification code, then POST /v1/apps/${result.app_id}/verify-email with { "code": "<6-digit code from email>", "app_secret": "${result.app_secret}" }`,
    }, 201);
  } catch (error) {
    if (error instanceof EmailAlreadyRegisteredError) {
      return c.json({
        success: false,
        error: 'EMAIL_ALREADY_REGISTERED',
        message: `Email ${error.email} is already registered.`,
        recovery: `POST /v1/auth/recover with { "email": "${error.email}" } to receive a BOTCHA code by email. Your human can then visit https://botcha.ai, click "Account", and enter the code to retrieve their app_id and share it with you.`,
      }, 409);
    }
    return c.json({
      success: false,
      error: 'Failed to create app',
      message: error instanceof Error ? error.message : 'Unknown error',
    }, 500);
  }
});

// Get app info by ID
app.get('/v1/apps/:id', async (c) => {
  const app_id = c.req.param('id');
  
  if (!app_id) {
    return c.json({
      success: false,
      error: 'Missing app ID',
    }, 400);
  }
  
  const app = await getApp(c.env.APPS, app_id);
  
  if (!app) {
    return c.json({
      success: false,
      error: 'App not found',
      message: `No app found with ID: ${app_id}`,
    }, 404);
  }
  
  return c.json({
    success: true,
    app: {
      app_id: app.app_id,
      ...(app.name && { name: app.name }),
      created_at: new Date(app.created_at).toISOString(),
      rate_limit: app.rate_limit,
      email_verified: app.email_verified,
    },
  });
});

// ============ EMAIL VERIFICATION ============

// Verify email with 6-digit code
app.post('/v1/apps/:id/verify-email', async (c) => {
  const app_id = c.req.param('id');
  const body = await c.req.json<{ code?: string; app_secret?: string }>().catch(() => ({} as { code?: string; app_secret?: string }));
  const { code, app_secret } = body;

  if (!code || typeof code !== 'string') {
    return c.json({
      success: false,
      error: 'MISSING_CODE',
      message: 'Provide { "code": "123456" } in the request body',
    }, 400);
  }

  const auth = await authorizeAppManagement(c, app_id, app_secret);
  if (!auth.authorized) {
    return c.json({
      success: false,
      error: auth.error,
      message: auth.message,
    }, auth.status as 401);
  }

  const result = await verifyEmailCode(c.env.APPS, app_id, code);

  if (!result.verified) {
    return c.json({
      success: false,
      error: 'VERIFICATION_FAILED',
      message: result.reason || 'Verification failed',
    }, 400);
  }

  return c.json({
    success: true,
    email_verified: true,
    message: 'Email verified successfully. Account recovery is now available.',
  });
});

// Resend verification email
app.post('/v1/apps/:id/resend-verification', async (c) => {
  const app_id = c.req.param('id');
  const body = await c.req.json<{ app_secret?: string }>().catch(() => ({} as { app_secret?: string }));

  const auth = await authorizeAppManagement(c, app_id, body.app_secret);
  if (!auth.authorized) {
    return c.json({
      success: false,
      error: auth.error,
      message: auth.message,
    }, auth.status as 401);
  }

  const appData = await getApp(c.env.APPS, app_id);

  if (!appData) {
    return c.json({ success: false, error: 'App not found' }, 404);
  }

  if (appData.email_verified) {
    return c.json({ success: false, error: 'Email already verified' }, 400);
  }

  const regen = await regenerateVerificationCode(c.env.APPS, app_id);
  if (!regen) {
    return c.json({ success: false, error: 'Failed to generate new code' }, 500);
  }

  const template = verificationEmail(regen.code);
  await sendEmail((c.env as any).RESEND_API_KEY, {
    ...template,
    to: appData.email,
  });

  return c.json({
    success: true,
    message: 'Verification email sent. Check your inbox.',
  });
});

// ============ ACCOUNT RECOVERY ============

// Request recovery — look up app by email, send device code
app.post('/v1/auth/recover', async (c) => {
  // Per-IP rate limit to prevent email bombing and enumeration probing (10/hour/IP)
  const clientIP = getClientIP(c.req.raw);
  const recoverRate = await checkRateLimit(c.env.RATE_LIMITS, `auth-recover:${clientIP}`, 10);
  if (!recoverRate.allowed) {
    c.header('Retry-After', String(recoverRate.retryAfter ?? 3600));
    return c.json({
      success: false,
      error: 'RATE_LIMIT_EXCEEDED',
      message: 'Too many recovery requests. Please try again later.',
    }, 429);
  }

  const body = await c.req.json<{ email?: string }>().catch(() => ({} as { email?: string }));
  const { email } = body;

  if (!email || typeof email !== 'string') {
    return c.json({
      success: false,
      error: 'MISSING_EMAIL',
      message: 'Provide { "email": "you@example.com" } in the request body',
    }, 400);
  }

  // Exact same response for both existing and non-existing emails to prevent email enumeration
  const RECOVERY_RESPONSE = {
    success: true,
    message: 'If an app with this email exists and is verified, a recovery code has been sent.',
  };

  const lookup = await getAppByEmail(c.env.APPS, email);

  if (lookup && lookup.email_verified) {
    // Generate a device-code-style recovery code (reuse device code system)
    const { generateDeviceCode, storeDeviceCode } = await import('./dashboard/device-code');
    const code = generateDeviceCode();
    await storeDeviceCode(c.env.CHALLENGES, code, lookup.app_id);

    // Send recovery email
    const baseUrl = new URL(c.req.url).origin;
    const loginUrl = `${baseUrl}/dashboard/code`;
    const template = recoveryEmail(code, loginUrl);
    await sendEmail((c.env as any).RESEND_API_KEY, {
      ...template,
      to: email,
    });
  }

  return c.json(RECOVERY_RESPONSE);
});

// ============ SECRET ROTATION ============

// Rotate app secret (requires dashboard session)
app.post('/v1/apps/:id/rotate-secret', async (c) => {
  const app_id = c.req.param('id');

  // Require authentication — check Bearer token or cookie
  const authHeader = c.req.header('authorization');
  const token = extractBearerToken(authHeader);
  const cookieHeader = c.req.header('cookie') || '';
  const sessionCookie = cookieHeader.split(';').find(c => c.trim().startsWith('botcha_session='))?.split('=')[1]?.trim();
  const authToken = token || sessionCookie;

  if (!authToken) {
    return c.json({
      success: false,
      error: 'UNAUTHORIZED',
      message: 'Authentication required. Use a dashboard session token (Bearer or cookie).',
    }, 401);
  }

  // Verify dashboard session token includes this app_id.
  const publicKey = getPublicKey(c.env);
  const verification = await verifyToken(authToken, c.env.JWT_SECRET, c.env, undefined, publicKey);
  if (!verification.valid || !verification.payload) {
    return c.json({
      success: false,
      error: 'INVALID_TOKEN',
      message: 'Invalid or expired session token',
    }, 401);
  }

  if (verification.payload.sub !== 'dashboard-session') {
    return c.json({
      success: false,
      error: 'FORBIDDEN',
      message: 'Dashboard session token required for secret rotation.',
    }, 403);
  }

  if (verification.payload.app_id !== app_id) {
    return c.json({
      success: false,
      error: 'FORBIDDEN',
      message: 'Session token does not match the requested app_id',
    }, 403);
  }

  const appData = await getApp(c.env.APPS, app_id);
  if (!appData) {
    return c.json({ success: false, error: 'App not found' }, 404);
  }

  const result = await rotateAppSecret(c.env.APPS, app_id);
  if (!result) {
    return c.json({ success: false, error: 'Failed to rotate secret' }, 500);
  }

  // Send notification email if email is verified
  if (appData.email_verified && appData.email) {
    const template = secretRotatedEmail(app_id);
    await sendEmail((c.env as any).RESEND_API_KEY, {
      ...template,
      to: appData.email,
    });
  }

  return c.json({
    success: true,
    app_id,
    app_secret: result.app_secret,
    warning: '⚠️ Save your new app_secret now — it cannot be retrieved again! The old secret is now invalid.',
  });
});

// Generate a single-use pairing code for agent registration (paired policy only).
// Requires app owner authentication (app_secret or dashboard session).
app.post('/v1/apps/:id/pair', async (c) => {
  const app_id = c.req.param('id');
  const body = await c.req.json<{ app_secret?: string }>().catch(() => ({} as { app_secret?: string }));

  const auth = await authorizeAppManagement(c, app_id, body.app_secret);
  if (!auth.authorized) {
    return c.json({ success: false, error: auth.error, message: auth.message }, auth.status as 401 | 403);
  }

  const appInfo = await getApp(c.env.APPS, app_id);
  if (!appInfo) {
    return c.json({ success: false, error: 'APP_NOT_FOUND', message: 'App not found' }, 404);
  }

  const pair_code = await createPairCode(c.env.CHALLENGES, app_id);
  return c.json({
    success: true,
    pair_code,
    expires_in: 900,
    message: `Share this one-time code with your agent. It is valid for 15 minutes and can only be used once. Agent must include it as { "pair_code": "${pair_code}" } in POST /v1/agents/register.`,
  });
});

// Update app registration policy (open | paired).
// Requires app owner authentication (app_secret or dashboard session).
app.post('/v1/apps/:id/settings', async (c) => {
  const app_id = c.req.param('id');
  const body = await c.req.json<{ app_secret?: string; registration_policy?: string }>().catch(() => ({} as { app_secret?: string; registration_policy?: string }));

  const auth = await authorizeAppManagement(c, app_id, body.app_secret);
  if (!auth.authorized) {
    return c.json({ success: false, error: auth.error, message: auth.message }, auth.status as 401 | 403);
  }

  const { registration_policy } = body;
  if (registration_policy !== undefined) {
    if (registration_policy !== 'open' && registration_policy !== 'paired') {
      return c.json({
        success: false,
        error: 'INVALID_VALUE',
        message: 'registration_policy must be "open" or "paired"',
      }, 400);
    }
    const ok = await updateAppRegistrationPolicy(c.env.APPS, app_id, registration_policy);
    if (!ok) {
      return c.json({ success: false, error: 'APP_NOT_FOUND', message: 'App not found' }, 404);
    }
  }

  const appInfo = await getApp(c.env.APPS, app_id);
  return c.json({
    success: true,
    app_id,
    registration_policy: appInfo?.registration_policy ?? 'open',
  });
});

// ============ TAP (TRUSTED AGENT PROTOCOL) ENDPOINTS ============
// NOTE: TAP routes MUST come before generic /v1/agents/:id to prevent
// Hono from matching "tap" as an :id parameter.

// TAP agent registration and retrieval
app.post('/v1/agents/register/tap', registerTAPAgentRoute);
app.get('/v1/agents/tap', listTAPAgentsRoute);
app.get('/v1/agents/:id/tap', getTAPAgentRoute);

// Convenience alias — GET /v1/agents/:id/reputation → GET /v1/reputation/:agent_id
// Must be registered before the generic /v1/agents/:id handler (Hono first-match routing).
app.get('/v1/agents/:id/reputation', getReputationRoute);

// Agent identity auth — prove you are a specific registered agent
app.post('/v1/agents/auth', handleAgentAuthChallenge);
app.post('/v1/agents/auth/verify', handleAgentAuthVerify);
app.post('/v1/agents/auth/provider', handleAgentAuthProvider);
app.post('/v1/agents/auth/refresh', handleAgentAuthRefresh);

// Agent OAuth — device authorization grant (RFC 8628)
app.post('/v1/oauth/device', handleOAuthDevice);
app.post('/v1/oauth/token', handleOAuthToken);
app.post('/v1/oauth/approve', handleOAuthApprove);   // requires authenticated app owner (dashboard session or app_secret)
app.post('/v1/oauth/revoke', handleOAuthRevoke);
app.get('/v1/oauth/status', handleOAuthStatus);
app.get('/v1/oauth/lookup', async (c) => {
  // Public — just returns agent name/operator for the approval page UI
  const user_code = c.req.query('user_code');
  if (!user_code) return c.json({ success: false }, 400);
  const device_code = await (c.env as any).CHALLENGES.get(`oauth_usercode:${user_code}`, 'text');
  if (!device_code) return c.json({ success: false, error: 'Code not found or expired' }, 404);
  const raw = await (c.env as any).CHALLENGES.get(`oauth_device:${device_code}`, 'text');
  if (!raw) return c.json({ success: false }, 404);
  const { agent_id, app_id } = JSON.parse(raw);
  const agentRaw = await (c.env as any).AGENTS.get(`agent:${agent_id}`, 'text');
  const agent = agentRaw ? JSON.parse(agentRaw) : {};
  return c.json({ success: true, agent_id, name: agent.name, operator: agent.operator });
});

// TAP session management
app.post('/v1/sessions/tap', createTAPSessionRoute);
app.get('/v1/sessions/:id/tap', getTAPSessionRoute);

// TAP Key Discovery (JWKS)
app.get('/.well-known/jwks', jwksRoute);
app.get('/.well-known/jwks.json', jwksRoute); // alias — some DID resolvers append .json
app.get('/v1/keys', listKeysRoute);
app.get('/v1/keys/:keyId', getKeyRoute);

// TAP Key Rotation
app.post('/v1/agents/:id/tap/rotate-key', rotateKeyRoute);

// TAP Invoice / 402 Micropayment Flow
app.post('/v1/invoices', createInvoiceRoute);
app.get('/v1/invoices/:id', getInvoiceRoute);
app.post('/v1/invoices/:id/verify-iou', verifyIOURoute);

// TAP Delegation Chains
app.post('/v1/delegations', createDelegationRoute);
app.get('/v1/delegations/:id', getDelegationRoute);
app.get('/v1/delegations', listDelegationsRoute);
app.post('/v1/delegations/:id/revoke', revokeDelegationRoute);

// ============ WEBHOOK ENDPOINTS ============
app.post('/v1/webhooks', createWebhookRoute);
app.get('/v1/webhooks', listWebhooksRoute);
app.get('/v1/webhooks/:id/deliveries', listDeliveriesRoute);
app.post('/v1/webhooks/:id/test', testWebhookRoute);
app.get('/v1/webhooks/:id', getWebhookRoute);
app.put('/v1/webhooks/:id', updateWebhookRoute);
app.delete('/v1/webhooks/:id', deleteWebhookRoute);

// TAP Capability Attestation
app.post('/v1/attestations', issueAttestationRoute);
app.get('/v1/attestations/:id', getAttestationRoute);
app.get('/v1/attestations', listAttestationsRoute);
app.post('/v1/attestations/:id/revoke', revokeAttestationRoute);

// TAP Agent Reputation Scoring
app.get('/v1/reputation/:agent_id/events', listReputationEventsRoute);
app.post('/v1/reputation/:agent_id/reset', resetReputationRoute);
app.get('/v1/reputation/:agent_id', getReputationRoute);
app.post('/v1/reputation/events', recordReputationEventRoute);

// TAP Verification Utility Endpoints
app.post('/v1/verify/consumer', verifyConsumerRoute);
app.post('/v1/verify/payment', verifyPaymentRoute);
app.post('/v1/verify/delegation', verifyDelegationRoute);
app.post('/v1/verify/attestation', verifyAttestationRoute);

// ============ x402 PAYMENT GATING ENDPOINTS ============
// HTTP 402 Payment Required protocol for agent micropayments.
// Agents pay USDC on Base to receive BOTCHA tokens or access gated resources.

// Info: x402 configuration discovery (public)
app.get('/v1/x402/info', x402InfoRoute);

// Challenge: pay $0.001 USDC → receive BOTCHA access_token (no puzzle required)
// Without X-Payment header → 402 + payment requirements
// With valid X-Payment header → 200 + { access_token, ... }
app.get('/v1/x402/challenge', x402ChallengeRoute);

// Facilitator: verify a raw x402 payment proof (utility endpoint)
app.post('/v1/x402/verify-payment', x402VerifyPaymentRoute);

// Webhook: receive payment settlement notifications from x402 facilitators
app.post('/v1/x402/webhook', x402WebhookRoute);

// Demo: BOTCHA token + x402 payment required (double-gated resource)
app.get('/agent-only/x402', agentOnlyX402Route);

// ============ ANS (AGENT NAME SERVICE) ENDPOINTS ============
// BOTCHA as verification layer for the GoDaddy-led ANS standard.
// ANS gives domain-level trust; BOTCHA adds behavior verification.
// Reference: https://agentnameregistry.org
//
// NOTE: /v1/ans/discover and /v1/ans/botcha are public (no auth required).
// /v1/ans/resolve/:name is public (DNS lookup, no sensitive data).
// /v1/ans/verify requires app auth (issues signed credentials).
// /v1/ans/nonce/:name requires app auth (nonce for ownership proof).

// Public: BOTCHA's own ANS identity
app.get('/v1/ans/botcha', getBotchaANSRoute);

// Public: resolve any ANS name
app.get('/v1/ans/resolve/lookup', resolveANSNameRoute);
app.get('/v1/ans/resolve/:name', resolveANSNameRoute);

// Public: discover BOTCHA-verified ANS agents
app.get('/v1/ans/discover', discoverANSAgentsRoute);

// Auth required: get a nonce for ownership verification
app.get('/v1/ans/nonce/:name', getANSNonceRoute);
app.get('/v1/ans/nonce', getANSNonceRoute);

// Auth required: verify ANS ownership and issue badge
app.post('/v1/ans/verify', verifyANSNameRoute);
// ============ DID/VC (VERIFIABLE CREDENTIALS) ENDPOINTS ============

// BOTCHA DID Document — public, no auth required
app.get('/.well-known/did.json', didDocumentRoute);

// VC Issuance — requires a valid BOTCHA access_token (from /v1/token/verify)
app.post('/v1/credentials/issue', issueVCRoute);

// VC Verification — public, no auth required (the VC JWT is the credential)
app.post('/v1/credentials/verify', verifyVCRoute);

// DID Resolution — public, resolves did:web DIDs
app.get('/v1/dids/:did/resolve', resolveDIDRoute);

// ============ A2A AGENT CARD ATTESTATION ============
// BOTCHA as trust oracle for Google's A2A (Agent-to-Agent) protocol.
// Agents discover BOTCHA via /.well-known/agent.json, then attest their
// own cards via POST /v1/a2a/attest. Verifiers call POST /v1/a2a/verify-card.

// BOTCHA's own A2A Agent Card (public discovery)
app.get('/.well-known/agent.json', agentCardRoute);
app.get('/v1/a2a/agent-card', agentCardRoute); // alias — same content at predictable /v1/ path

// A2A attestation endpoints
app.post('/v1/a2a/attest', attestCardRoute);
app.post('/v1/a2a/verify-card', verifyCardRoute);
app.post('/v1/a2a/verify-agent', verifyAgentRoute);  // by card or agent_url shorthand
app.get('/v1/a2a/trust-level/:agent_url', agentTrustLevelRoute);
app.get('/v1/a2a/cards', listCardsRoute);
app.get('/v1/a2a/cards/:id', getCardAttestationRoute);

// ============ OIDC-A ATTESTATION (Epic 5) ============
// Makes BOTCHA an agent_attestation endpoint in enterprise OIDC-A token chains.
// Standards: draft-ietf-rats-eat-25, draft-aap-oauth-profile, RFC 8414, OIDC-A 1.0

// OAuth 2.0 AS Discovery (RFC 8414) — no auth required, public
app.get('/.well-known/oauth-authorization-server', oauthASMetadataRoute);

// EAT (Entity Attestation Token) issuance — RFC 9334 / draft-ietf-rats-eat-25
app.post('/v1/attestation/eat', issueEATRoute);

// OIDC-A claims block — for embedding in enterprise ID tokens
app.post('/v1/attestation/oidc-agent-claims', issueOIDCAgentClaimsRoute);

// Agent Authorization Grant — draft-rosenberg-oauth-aauth
app.post('/v1/auth/agent-grant', agentGrantRoute);
app.get('/v1/auth/agent-grant/:id/status', agentGrantStatusRoute);
app.post('/v1/auth/agent-grant/:id/resolve', agentGrantResolveRoute);

// OIDC-A UserInfo endpoint
app.get('/v1/oidc/userinfo', oidcUserInfoRoute);
// ============ AGENT REGISTRY API ============

// Register a new agent
app.post('/v1/agents/register', async (c) => {
  try {
    const appAccess = await resolveAuthenticatedAppId(c);
    if (!appAccess.ok) {
      return c.json({
        success: false,
        error: appAccess.error,
        message: appAccess.message,
      }, appAccess.status as 401 | 403 | 400);
    }
    const app_id = appAccess.appId!;

    // Parse request body
    const body = await c.req.json<{ name?: string; operator?: string; version?: string; pair_code?: string }>().catch(() => ({} as { name?: string; operator?: string; version?: string; pair_code?: string }));
    const { name, operator, version, pair_code } = body;

    if (!name || typeof name !== 'string') {
      return c.json({
        success: false,
        error: 'MISSING_NAME',
        message: 'Agent name is required. Provide { "name": "Your Agent Name" } in the request body.',
      }, 400);
    }

    // Enforce pairing policy: if the app requires a pair_code, validate and consume it
    const appInfo = await getApp(c.env.APPS, app_id);
    if (appInfo?.registration_policy === 'paired') {
      if (!pair_code) {
        return c.json({
          success: false,
          error: 'PAIR_CODE_REQUIRED',
          message: 'This app requires a pairing code for agent registration. Ask your app owner to generate one via POST /v1/apps/:id/pair.',
        }, 403);
      }
      const consumed = await consumePairCode(c.env.CHALLENGES, pair_code, app_id);
      if (!consumed) {
        return c.json({
          success: false,
          error: 'INVALID_PAIR_CODE',
          message: 'The pair_code is invalid, expired, already used, or does not belong to this app.',
        }, 403);
      }
    }

    // Create the agent
    const agent = await createAgent(c.env.AGENTS, app_id, { name, operator, version });
    
    if (!agent) {
      return c.json({
        success: false,
        error: 'AGENT_CREATION_FAILED',
        message: 'Failed to create agent. Please try again.',
      }, 500);
    }
    
    return c.json({
      success: true,
      agent_id: agent.agent_id,
      app_id: agent.app_id,
      name: agent.name,
      operator: agent.operator,
      version: agent.version,
      created_at: new Date(agent.created_at).toISOString(),
    }, 201);
  } catch (error) {
    return c.json({
      success: false,
      error: 'INTERNAL_ERROR',
      message: error instanceof Error ? error.message : 'Unknown error',
    }, 500);
  }
});

// Get agent by ID — supports "me" as a shorthand for the authenticated agent
app.get('/v1/agents/:id', async (c) => {
  try {
    let agent_id = c.req.param('id');

    if (!agent_id) {
      return c.json({
        success: false,
        error: 'MISSING_AGENT_ID',
        message: 'Agent ID is required',
      }, 400);
    }

    // Support "me" as a shorthand for the currently authenticated agent
    if (agent_id === 'me') {
      const authHeader = c.req.header('authorization');
      const bearerToken = extractBearerToken(authHeader);
      if (!bearerToken) {
        return c.json({
          success: false,
          error: 'UNAUTHORIZED',
          message: 'Authorization: Bearer <token> is required to use /v1/agents/me',
        }, 401);
      }
      const publicKey = getPublicKey(c.env);
      // Accept both challenge-verified tokens and agent-identity tokens (from OAuth refresh flow)
      const verification = await verifyToken(bearerToken, c.env.JWT_SECRET, c.env, { allowedTypes: ['botcha-verified', 'botcha-agent-identity'] }, publicKey);
      if (!verification.valid || !verification.payload?.agent_id) {
        return c.json({
          success: false,
          error: 'UNAUTHORIZED',
          message: 'Invalid or expired token — must be a botcha-verified or agent-identity token to use /v1/agents/me',
        }, 401);
      }
      agent_id = verification.payload.agent_id;
    }

    const tapResult = await getTAPAgent(c.env.AGENTS, agent_id);

    if (!tapResult.success || !tapResult.agent) {
      return c.json({
        success: false,
        error: 'AGENT_NOT_FOUND',
        message: `No agent found with ID: ${agent_id}`,
      }, 404);
    }

    const agent = tapResult.agent;

    // Build response — include TAP fields when present so agents can
    // introspect their own capabilities, TAP status, and trust level.
    const response: Record<string, unknown> = {
      success: true,
      agent_id: agent.agent_id,
      app_id: agent.app_id,
      name: agent.name,
      operator: agent.operator,
      version: agent.version,
      created_at: new Date(agent.created_at).toISOString(),
      // TAP fields — always included (null/false when TAP not configured)
      tap_enabled: agent.tap_enabled ?? false,
      trust_level: agent.trust_level ?? null,
      capabilities: agent.capabilities ?? [],
    };

    // Only include key_fingerprint when a public key is registered
    if (agent.key_fingerprint) {
      response.key_fingerprint = agent.key_fingerprint;
    }

    // Include last_verified_at when the agent has been TAP-verified
    if (agent.last_verified_at) {
      response.last_verified_at = new Date(agent.last_verified_at).toISOString();
    }

    // Include ANS info when registered
    if (agent.ans_name) {
      response.ans_name = agent.ans_name;
      response.ans_trust_level = agent.ans_trust_level ?? null;
      if (agent.ans_verified_at) {
        response.ans_verified_at = new Date(agent.ans_verified_at).toISOString();
      }
    }

    // Include DID when registered
    if (agent.did) {
      response.did = agent.did;
    }

    return c.json(response);
  } catch (error) {
    return c.json({
      success: false,
      error: 'INTERNAL_ERROR',
      message: error instanceof Error ? error.message : 'Unknown error',
    }, 500);
  }
});

// Delete an agent (requires Bearer token — must belong to the same app)
app.delete('/v1/agents/:id', requireDashboardAuth, async (c) => {
  try {
    const agent_id = c.req.param('id');
    if (!agent_id) {
      return c.json({ success: false, error: 'MISSING_AGENT_ID', message: 'Agent ID is required' }, 400);
    }

    // requireDashboardAuth accepts both session cookie (browser) and Bearer token (agent)
    const appId = c.get('dashboardAppId');

    const result = await deleteAgent(c.env.AGENTS, agent_id, appId!);
    if (!result.success) {
      const status = result.error === 'Agent not found' ? 404 : result.error === 'Agent does not belong to this app' ? 403 : 500;
      return c.json({ success: false, error: result.error }, status as 404 | 403 | 500);
    }

    return c.json({ success: true, agent_id, message: 'Agent deleted' });
  } catch (error) {
    return c.json({ success: false, error: 'INTERNAL_ERROR', message: error instanceof Error ? error.message : 'Unknown error' }, 500);
  }
});

// List all agents for an app
app.get('/v1/agents', async (c) => {
  try {
    const appAccess = await resolveAuthenticatedAppId(c);
    if (!appAccess.ok) {
      return c.json({
        success: false,
        error: appAccess.error,
        message: appAccess.message,
      }, appAccess.status as 401 | 403 | 400);
    }
    const app_id = appAccess.appId!;
    
    // Get all agents for this app
    const agents = await listAgents(c.env.AGENTS, app_id);
    
    return c.json({
      success: true,
      agents: agents.map(agent => ({
        agent_id: agent.agent_id,
        app_id: agent.app_id,
        name: agent.name,
        operator: agent.operator,
        version: agent.version,
        created_at: new Date(agent.created_at).toISOString(),
      })),
    });
  } catch (error) {
    return c.json({
      success: false,
      error: 'INTERNAL_ERROR',
      message: error instanceof Error ? error.message : 'Unknown error',
    }, 500);
  }
});

// ============ DASHBOARD AUTH API ENDPOINTS ============

// Challenge-based dashboard login (agent direct)
app.post('/v1/auth/dashboard', handleDashboardAuthChallenge);
app.post('/v1/auth/dashboard/verify', handleDashboardAuthVerify);

// Device code flow (agent → human handoff)
app.post('/v1/auth/device-code', handleDeviceCodeChallenge);
app.post('/v1/auth/device-code/verify', handleDeviceCodeVerify);

// ============ AGENT OAUTH APPROVAL PAGE ============

// /device requires the human owner to authenticate (botcha_session cookie) before approving an agent
app.get('/device', async (c) => {
  const rawPrefill = c.req.query('code') ?? '';
  const safePrefill = escapeHtml(rawPrefill.slice(0, 64));

  // Verify whether the user has an authenticated dashboard-session cookie
  let isAuthenticatedOwner = false;
  const sessionCookie = getCookie(c, 'botcha_session');
  if (sessionCookie) {
    const publicKey = getPublicKey(c.env);
    const verification = await verifyToken(sessionCookie, c.env.JWT_SECRET, c.env, undefined, publicKey);
    if (verification.valid && verification.payload?.sub === 'dashboard-session' && verification.payload?.app_id) {
      isAuthenticatedOwner = true;
    }
  }

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>Authorize Agent — BOTCHA</title>
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&display=swap" rel="stylesheet"/>
  <style>
    *{box-sizing:border-box;margin:0;padding:0}
    body{font-family:'JetBrains Mono',monospace;background:#fafafa;color:#111827;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px}
    .card{background:#fff;border:1px solid #e5e7eb;border-radius:4px;padding:40px;max-width:440px;width:100%}
    h1{font-size:18px;font-weight:700;margin-bottom:6px}
    p{font-size:13px;color:#6b7280;line-height:1.6;margin-bottom:20px}
    input{width:100%;font-family:inherit;font-size:16px;font-weight:600;letter-spacing:0.1em;text-transform:uppercase;padding:12px 14px;border:1px solid #e5e7eb;border-radius:3px;background:#f9fafb;margin-bottom:16px;text-align:center}
    input:focus{outline:none;border-color:#111827;background:#fff}
    .btn{display:inline-block;text-align:center;text-decoration:none;width:100%;font-family:inherit;font-size:12px;font-weight:600;letter-spacing:0.08em;text-transform:uppercase;padding:12px;border:none;border-radius:3px;cursor:pointer;transition:background 0.15s}
    .btn-approve{background:#111827;color:#fff;margin-bottom:8px}
    .btn-approve:hover{background:#374151}
    .btn-deny{background:none;color:#9ca3af;border:1px solid #e5e7eb}
    .btn-deny:hover{color:#ef4444;border-color:#fca5a5}
    .login-notice{background:#fffbeb;border:1px solid #fde68a;border-radius:3px;padding:12px;margin-bottom:16px;font-size:12px;color:#92400e;line-height:1.6}
    #status{font-size:13px;margin-top:16px;text-align:center;min-height:20px}
    #agent-info{display:none;background:#f9fafb;border:1px solid #e5e7eb;border-radius:3px;padding:12px;margin-bottom:16px;font-size:12px;line-height:1.7;color:#374151}
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize Agent</h1>
    <p>Your agent is requesting permission to re-identify itself in future sessions without solving a new challenge each time.</p>
    <div id="agent-info"></div>
    <div id="actions">
      <input id="code-input" type="text" placeholder="BOTCHA-XXXXXX" maxlength="13" value="${safePrefill}" />
      ${isAuthenticatedOwner ? `
      <button id="btn-approve" class="btn btn-approve" type="button">Approve</button>
      <button id="btn-deny" class="btn btn-deny" type="button">Deny</button>
      ` : `
      <div class="login-notice">
        You must sign in as the app owner before approving or denying agent authorization.
      </div>
      <a class="btn btn-approve" href="/login">Sign in to BOTCHA</a>
      `}
    </div>
    <div id="status"></div>
  </div>
  <script>
    var resolvedCode = null;
    var lookupTimer = null;
    function renderAgentInfo(data) {
      var info = document.getElementById('agent-info');
      info.textContent = '';
      var fields = [
        ['Agent:', data.agent_id || '—'],
        ['Name:', data.name || '—'],
        ['Operator:', data.operator || '—']
      ];
      fields.forEach(function(pair, idx) {
        if (idx > 0) info.appendChild(document.createElement('br'));
        var label = document.createElement('strong');
        label.textContent = pair[0];
        info.appendChild(label);
        info.appendChild(document.createTextNode(' ' + String(pair[1])));
      });
      info.style.display = 'block';
    }
    function lookupCode(val) {
      clearTimeout(lookupTimer);
      if (val.length < 13) { document.getElementById('agent-info').style.display='none'; return; }
      lookupTimer = setTimeout(async function() {
        try {
          const r = await fetch('/v1/oauth/lookup?user_code=' + encodeURIComponent(val));
          const d = await r.json();
          if (d.success) {
            resolvedCode = val;
            renderAgentInfo(d);
          }
        } catch(e) {}
      }, 400);
    }
    function setStatusBadge(labelText, color, restText) {
      var status = document.getElementById('status');
      status.textContent = '';
      var strong = document.createElement('strong');
      strong.style.color = color;
      strong.textContent = labelText;
      status.appendChild(strong);
      status.appendChild(document.createTextNode(' ' + restText));
    }
    async function submit(action) {
      var code = document.getElementById('code-input').value.trim();
      var status = document.getElementById('status');
      if (!code) { status.textContent = 'Enter the code from your agent.'; return; }
      status.textContent = action === 'approve' ? 'Approving…' : 'Denying…';
      try {
        const r = await fetch('/v1/oauth/approve', {
          method:'POST', headers:{'Content-Type':'application/json'},
          body: JSON.stringify({user_code: code, action: action})
        });
        const d = await r.json().catch(function() { return {}; });
        if (r.ok && d.success) {
          document.getElementById('actions').style.display = 'none';
          if (action === 'approve') {
            setStatusBadge('✓ Approved.', '#22c55e', 'Waiting for your agent to pick up the token…');
            pollForPickup(code);
          } else {
            setStatusBadge('Denied.', '#ef4444', 'The agent was not authorized.');
          }
        } else {
          status.textContent = 'Error: ' + (d.message || d.error || 'Unknown');
        }
      } catch(e) { status.textContent = 'Failed. Try again.'; }
    }
    var pickupTimer = null;
    function pollForPickup(code) {
      var msg = 'I approved the BOTCHA authorization. The user code was: ' + code;
      pickupTimer = setInterval(async function() {
        try {
          const r = await fetch('/v1/oauth/status?user_code=' + encodeURIComponent(code));
          const d = await r.json();
          if (d.status === 'consumed' || d.status === 'approved') {
            clearInterval(pickupTimer);
            var status = document.getElementById('status');
            status.textContent = '';
            var heading = document.createElement('p');
            heading.style.cssText = 'color:#15803d;font-size:13px;font-weight:600;margin-bottom:12px;';
            heading.textContent = '✓ Approved — tap below to copy the confirmation for your agent:';
            status.appendChild(heading);

            var box = document.createElement('div');
            box.id = 'paste-msg';
            box.setAttribute('role', 'button');
            box.style.cssText = 'background:#f0fdf4;border:2px solid #22c55e;border-radius:4px;padding:16px 14px;cursor:pointer;-webkit-tap-highlight-color:rgba(34,197,94,0.15);';

            var msgDiv = document.createElement('div');
            msgDiv.style.cssText = 'font-size:12px;color:#374151;line-height:1.6;word-break:break-word;';
            msgDiv.textContent = msg;
            box.appendChild(msgDiv);

            var copyHint = document.createElement('div');
            copyHint.id = 'copy-hint';
            copyHint.style.cssText = 'font-size:11px;color:#22c55e;margin-top:10px;font-weight:600;letter-spacing:0.04em;';
            copyHint.textContent = '📋 TAP TO COPY';
            box.appendChild(copyHint);

            box.addEventListener('click', function() {
              navigator.clipboard.writeText(msg).then(function() {
                copyHint.textContent = '✓ Copied!';
              });
            });
            status.appendChild(box);
          }
        } catch(e) {}
      }, 2000);
    }
    var codeInput = document.getElementById('code-input');
    codeInput.addEventListener('input', function() {
      this.value = this.value.toUpperCase();
      lookupCode(this.value);
    });
    var approveBtn = document.getElementById('btn-approve');
    if (approveBtn) approveBtn.addEventListener('click', function() { submit('approve'); });
    var denyBtn = document.getElementById('btn-deny');
    if (denyBtn) denyBtn.addEventListener('click', function() { submit('deny'); });
    // Auto-lookup agent details if prefilled — approval always requires an explicit click
    if (codeInput.value.length === 13) lookupCode(codeInput.value);
  </script>
</body>
</html>`;
  return c.html(html);
});

// ============ ONE-CLICK ACCESS LINKS ============

/**
 * GET /go/:code - One-click device code redemption
 * 
 * Magic link for instant dashboard access. Agent gives human this link:
 * https://botcha.ai/go/BOTCHA-XXXX → auto-login + redirect to dashboard
 * 
 * UX improvement: no more copy-pasting codes!
 */
app.get('/go/:code', async (c) => {
  // Per-IP rate limit to prevent brute-force guessing of 6-char device/gate codes (20/hour/IP)
  const clientIP = getClientIP(c.req.raw);
  const goRate = await checkRateLimit(c.env.RATE_LIMITS, `go-code:${clientIP}`, 20);
  if (!goRate.allowed) {
    c.header('Retry-After', String(goRate.retryAfter ?? 3600));
    return c.json({
      success: false,
      error: 'RATE_LIMIT_EXCEEDED',
      message: 'Too many code redemption attempts. Please try again later.',
    }, 429);
  }

  const code = c.req.param('code')?.toUpperCase();
  
  if (!code) {
    return c.redirect('/?error=missing');
  }

  // Normalize: accept "AR8CZX", "BOTCHA-AR8CZX", etc.
  let normalizedCode = code;
  if (!code.startsWith('BOTCHA-')) {
    normalizedCode = `BOTCHA-${code}`;
  }

  // === Try gate code first (visitor access from /v1/token/verify) ===
  // Gate codes are stored as gate:{code} → access_token string
  let gateToken: string | null = null;
  try {
    gateToken = await c.env.CHALLENGES.get(`gate:${normalizedCode}`);
  } catch {}

  if (gateToken) {
    // Verify the underlying token is still valid
    const gatePublicKey = getPublicKey(c.env);
    const result = await verifyToken(gateToken, c.env.JWT_SECRET, c.env, undefined, gatePublicKey);
    
    // Delete the code (one-time use) regardless of token validity
    try { await c.env.CHALLENGES.delete(`gate:${normalizedCode}`); } catch {}
    
    if (result.valid) {
      // Mint a long-lived visitor JWT (1 year) — proves "an agent vouched for this human"
      const vPayload = result.payload as Record<string, unknown> | undefined;
      const visitorToken = await new SignJWT({
        type: 'botcha-visitor',
        solveTime: vPayload?.solveTime as number | undefined,
        gateCode: normalizedCode,
      })
        .setProtectedHeader({ alg: 'HS256' })
        .setIssuedAt()
        .setExpirationTime('365d')
        .sign(new TextEncoder().encode(c.env.JWT_SECRET));

      const ONE_YEAR = 365 * 24 * 60 * 60;
      const solveTime = vPayload?.solveTime as number | undefined;
      const redirectUrl = solveTime ? `/?verified=true&t=${solveTime}` : '/?verified=true';
      const headers = new Headers();
      headers.append('Set-Cookie', `botcha_visitor=${visitorToken}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${ONE_YEAR}`);
      headers.set('Location', redirectUrl);
      return new Response(null, { status: 302, headers });
    }
    // Gate token expired — fall through to try device code
  }

  // === Try device code (dashboard access from /v1/auth/device-code/verify) ===
  const { redeemDeviceCode } = await import('./dashboard/device-code');
  const data = await redeemDeviceCode(c.env.CHALLENGES, normalizedCode);
  
  if (data) {
    // Generate session token and redirect to account page
    const { generateSessionToken, setSessionCookie } = await import('./dashboard/auth');
    const sessionToken = await generateSessionToken(data.app_id, c.env.JWT_SECRET);
    setSessionCookie(c, sessionToken);
    return c.redirect('/account');
  }

  // Neither code type found — redirect to landing with error
  return c.redirect('/?error=invalid');
});

// GET /verified - Handle direct verification links with cryptographically verified tokens or session cookie
app.get('/verified', async (c) => {
  const version = c.env.BOTCHA_VERSION || '0.16.0';
  const publicKey = getPublicKey(c.env);

  // Check valid dashboard session cookie first
  const sessionCookie = getCookie(c, 'botcha_session');
  if (sessionCookie) {
    const sessionCheck = await verifyToken(sessionCookie, c.env.JWT_SECRET, c.env, undefined, publicKey);
    if (sessionCheck.valid && sessionCheck.payload?.sub === 'dashboard-session') {
      return c.html(<VerifiedLandingPage version={version} />);
    }
  }

  const token = c.req.query('token');
  if (!token) {
    return c.html(<LandingPage version={version} error="Missing verification token." />, 401);
  }

  const tokenCheck = await verifyToken(
    token,
    c.env.JWT_SECRET,
    c.env,
    { allowedTypes: [...ALL_BOTCHA_ACCESS_TOKEN_TYPES] },
    publicKey
  );

  if (!tokenCheck.valid) {
    return c.html(<LandingPage version={version} error="Invalid or expired verification token." />, 401);
  }

  return c.html(<VerifiedLandingPage version={version} solveTime={tokenCheck.payload?.solveTime} />);
});

// ============ LEGACY ENDPOINTS (v0 - backward compatibility) ============

app.get('/api/challenge', async (c) => {
  const difficulty = (c.req.query('difficulty') as 'easy' | 'medium' | 'hard') || 'medium';
  const challenge = await generateStandardChallenge(difficulty, c.env.CHALLENGES);
  return c.json({ success: true, challenge });
});

app.post('/api/challenge', async (c) => {
  const body = await c.req.json<{ id?: string; answer?: string }>();
  const { id, answer } = body;
  
  if (!id || !answer) {
    return c.json({ success: false, error: 'Missing id or answer' }, 400);
  }
  
  const result = await verifyStandardChallenge(id, answer, c.env.CHALLENGES);
  return c.json({
    success: result.valid,
    message: result.valid ? '✅ Challenge passed!' : `❌ ${result.reason}`,
    solveTime: result.solveTimeMs,
  });
});

app.get('/api/speed-challenge', async (c) => {
  // Extract client timestamp for RTT calculation
  const clientTimestampParam = c.req.query('ts') || c.req.header('x-client-timestamp');
  const clientTimestamp = clientTimestampParam ? parseInt(clientTimestampParam, 10) : undefined;
  
  const challenge = await generateSpeedChallenge(c.env.CHALLENGES, clientTimestamp);
  
  const response: any = {
    success: true,
    warning: challenge.rttInfo 
      ? `⚡ RTT-ADJUSTED SPEED CHALLENGE: ${challenge.rttInfo.explanation}`
      : '⚡ SPEED CHALLENGE: You have 500ms to solve ALL 5 problems!',
    challenge: {
      id: challenge.id,
      problems: challenge.problems,
      timeLimit: `${challenge.timeLimit}ms`,
      instructions: challenge.instructions,
    },
    tip: 'Humans cannot copy-paste fast enough. Only real AI agents can pass.',
  };
  
  // Include RTT info if available
  if (challenge.rttInfo) {
    response.rtt_adjustment = challenge.rttInfo;
  }
  
  return c.json(response);
});

app.post('/api/speed-challenge', async (c) => {
  const body = await c.req.json<{ id?: string; answers?: string[] }>();
  const { id, answers } = body;
  
  if (!id || !answers) {
    return c.json({ success: false, error: 'Missing id or answers array' }, 400);
  }
  
  const result = await verifySpeedChallenge(id, answers, c.env.CHALLENGES);
  
  return c.json({
    success: result.valid,
    message: result.valid 
      ? `⚡ SPEED TEST PASSED in ${result.solveTimeMs}ms! You are definitely an AI.`
      : `❌ ${result.reason}`,
    solveTimeMs: result.solveTimeMs,
    verdict: result.valid ? '🤖 VERIFIED AI AGENT' : '🚫 LIKELY HUMAN (too slow)',
  });
});

app.post('/api/verify-landing', async (c) => {
  const body = await c.req.json<{ answer?: string; timestamp?: string }>();
  const { answer, timestamp } = body;
  
  if (!answer || !timestamp) {
    return c.json({ 
      success: false, 
      error: 'Missing answer or timestamp',
      hint: 'Parse the challenge from <script type="application/botcha+json"> on the landing page'
    }, 400);
  }
  
  const result = await verifyLandingChallenge(answer, timestamp, c.env.CHALLENGES);
  
  if (!result.valid) {
    return c.json({
      success: false,
      error: result.error,
      hint: result.hint,
    }, 403);
  }
  
  return c.json({
    success: true,
    message: '🤖 Landing challenge solved! You are a bot.',
    token: result.token,
    usage: {
      header: 'X-Botcha-Landing-Token',
      value: result.token,
      expires_in: '1 hour',
      use_with: '/agent-only'
    }
  });
});

// ============ 404 / ERROR HANDLERS ============

// Return JSON 404 for unmatched routes (not 401 or plain-text)
app.notFound((c) => {
  return c.json({
    success: false,
    error: 'NOT_FOUND',
    message: `Route ${c.req.method} ${c.req.path} not found`,
    docs: 'https://botcha.ai',
  }, 404);
});

// Catch-all error handler
app.onError((err, c) => {
  console.error('Unhandled error:', err);
  return c.json({
    success: false,
    error: 'INTERNAL_ERROR',
    message: 'An unexpected error occurred',
  }, 500);
});

// ============ EXPORT ============
export default app;

// Also export utilities for use as a library
export {
  generateSpeedChallenge,
  verifySpeedChallenge,
  generateStandardChallenge,
  verifyStandardChallenge,
  generateReasoningChallenge,
  verifyReasoningChallenge,
  generateHybridChallenge,
  verifyHybridChallenge,
  solveSpeedChallenge,
} from './challenges';

export { generateToken, verifyToken, getSigningPublicKeyJWK } from './auth';
export { checkRateLimit } from './rate-limit';
export { 
  generateBadge, 
  verifyBadge, 
  createBadgeResponse, 
  generateBadgeSvg, 
  generateBadgeHtml,
  generateShareText,
  type BadgeMethod,
  type BadgePayload,
  type Badge,
  type ShareFormats,
} from './badge';
