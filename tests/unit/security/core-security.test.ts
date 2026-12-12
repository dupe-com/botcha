/**
 * Core Security Regression Tests (P0 Vulnerabilities)
 *
 * Covers:
 * 1. SSRF protection in safe-fetch.ts & webhooks.ts + app-owner webhook auth
 * 2. Dashboard auth boundary (requireDashboardAuth, app_secret on /v1/auth/dashboard & /device-code, recovery verification, rate limiting)
 * 3. OAuth device flow (owner auth on approve/revoke, explicit action check, hashed refresh tokens, revocation & deletion enforcement)
 * 4. Core Worker API (cryptographic /v1/token/revoke, requireAppId cross-checks, /device XSS & no auto-approve, /v1/auth/recover anti-enumeration, /v1/challenge/stream gating, /verified crypto check, security headers & scoped CORS)
 * 5. Dashboard account XSS escaping & SESSIONS KV binding
 * 6. Agents KV index preservation on read error
 * 7. MCP search_docs ReDoS & regex metacharacter safety
 * 8. Multi-tenant analytics isolation & SQL injection prevention
 */

import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest';
import { Hono } from 'hono';
import { SignJWT } from 'jose';
import workerApp from '../../../packages/cloudflare-workers/src/index.tsx';
import {
  validateExternalUrl,
  safeFetch,
} from '../../../packages/cloudflare-workers/src/safe-fetch.js';
import {
  validateWebhookUrl,
  triggerWebhook,
  createWebhookRoute,
  listWebhooksRoute,
  ALL_EVENT_TYPES,
} from '../../../packages/cloudflare-workers/src/webhooks.js';
import {
  generateSessionToken,
  requireDashboardAuth,
  handleDashboardAuthChallenge,
  handleDashboardAuthVerify,
  handleDeviceCodeChallenge,
  handleDeviceCodeVerify,
  handleDeviceCodeRedeem,
  handleLogin,
  handleEmailLogin,
  handleLogout,
} from '../../../packages/cloudflare-workers/src/dashboard/auth.tsx';
import { handleAccountPage } from '../../../packages/cloudflare-workers/src/dashboard/account.tsx';
import {
  handleOverview,
  handleVolume,
  handleTypes,
  handlePerformance,
  handleErrors,
  handleGeo,
  validateTenantAppId,
} from '../../../packages/cloudflare-workers/src/dashboard/api.js';
import {
  logAnalyticsEvent,
  trackChallengeGenerated,
} from '../../../packages/cloudflare-workers/src/analytics.js';
import {
  handleOAuthDevice,
  handleOAuthApprove,
  handleOAuthToken,
  handleAgentAuthRefresh,
  handleOAuthRevoke,
} from '../../../packages/cloudflare-workers/src/oauth-agent.js';
import { createAgent } from '../../../packages/cloudflare-workers/src/agents.js';
import { handleMCPRequest } from '../../../packages/cloudflare-workers/src/mcp.js';
import { createApp, verifyEmailCode } from '../../../packages/cloudflare-workers/src/apps.js';

const JWT_SECRET = 'test-jwt-secret-for-security-suite-0123456789';

class MockKV {
  store = new Map<string, string>();
  failGetKeys = new Set<string>();
  putCalls: Array<{ key: string; value: string }> = [];

  async get(key: string, _type?: any): Promise<string | null> {
    if (this.failGetKeys.has(key)) {
      throw new Error(`Simulated KV read failure for ${key}`);
    }
    return this.store.get(key) ?? null;
  }

  async put(key: string, value: string, _opts?: { expirationTtl?: number }): Promise<void> {
    this.putCalls.push({ key, value });
    this.store.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }
}

function makeEnv() {
  return {
    CHALLENGES: new MockKV(),
    RATE_LIMITS: new MockKV(),
    APPS: new MockKV(),
    AGENTS: new MockKV(),
    SESSIONS: new MockKV(),
    NONCES: new MockKV(),
    INVOICES: new MockKV(),
    JWT_SECRET,
    BOTCHA_VERSION: '0.22.0',
    BOTCHA_INTERNAL_APP_ID: 'app_internal_demo',
    BOTCHA_BASE_URL: 'https://botcha.ai',
  };
}

async function seedVerifiedApp(appsKv: MockKV, email: string) {
  const created = await createApp(appsKv as any, email, 'Test App');
  const ver = await verifyEmailCode(appsKv as any, created.app_id, created.verification_code);
  expect(ver.verified).toBe(true);
  return created;
}

async function makeBotchaJwt(
  type: string,
  claims: Record<string, unknown>,
  sub = 'challenge-123',
  secret = JWT_SECRET
) {
  return new SignJWT({ type, jti: crypto.randomUUID(), ...claims })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(sub)
    .setIssuer('botcha.ai')
    .setIssuedAt()
    .setExpirationTime('1h')
    .sign(new TextEncoder().encode(secret));
}

async function sha256First8(n: number): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(n)));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .slice(0, 8);
}

// ============================================================================
// 1. SSRF Protection & Webhooks App-Owner Auth
// ============================================================================

describe('1. SSRF Protection (safe-fetch.ts & webhooks.ts) and Webhook Auth', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  test('blocks IPv6 loopback, IPv4-mapped IPv6, link-local, metadata IP, self-targeting, and embedded creds', () => {
    const unsafeUrls = [
      'https://[::1]/hook',
      'https://[::ffff:127.0.0.1]/hook',
      'https://[::ffff:7f00:1]/hook',
      'https://[fe80::1]/hook',
      'https://[fc00::1]/hook',
      'https://169.254.169.254/latest/meta-data/',
      'https://127.0.0.1/hook',
      'https://10.0.0.1/hook',
      'https://192.168.1.1/hook',
      'https://172.16.0.1/hook',
      'https://botcha.ai/v1/webhooks',
      'https://api.botcha.ai/internal',
      'https://user:pass@example.com/hook',
      'http://example.com/hook',
      'https://localhost/hook',
      'https://metadata.google.internal/computeMetadata/v1/',
    ];

    for (const url of unsafeUrls) {
      expect(validateExternalUrl(url).valid, `expected unsafe: ${url}`).toBe(false);
      expect(validateWebhookUrl(url).valid, `expected webhook unsafe: ${url}`).toBe(false);
    }

    expect(validateExternalUrl('https://hooks.example.com/botcha').valid).toBe(true);
    expect(validateWebhookUrl('https://hooks.example.com/botcha').valid).toBe(true);
  });

  test('blocks IPv6 transition/embedded-IPv4 bypasses (IPv4-compatible, SIIT, NAT64 local, 6to4) while allowing public IPv6', async () => {
    const blockedIPv6Urls = [
      'https://[::127.0.0.1]/',
      'https://[::169.254.169.254]/',
      'https://[::ffff:0:127.0.0.1]/',
      'https://[64:ff9b:1::127.0.0.1]/',
      'https://[2002:7f00:1::]/',
    ];

    const fetchSpy = vi.fn();
    globalThis.fetch = fetchSpy as any;

    for (const url of blockedIPv6Urls) {
      expect(validateExternalUrl(url).valid, `expected unsafe IPv6: ${url}`).toBe(false);
      await expect(safeFetch(url)).rejects.toThrow(/SSRF_BLOCKED/);
    }
    expect(fetchSpy).not.toHaveBeenCalled();

    // Public IPv6 literal (Cloudflare 2606:4700:4700::1111) must still be allowed
    expect(validateExternalUrl('https://[2606:4700:4700::1111]/').valid).toBe(true);

    const mockOk = new Response(JSON.stringify({ ok: true }), { status: 200 });
    globalThis.fetch = vi.fn().mockResolvedValue(mockOk) as any;
    const res = await safeFetch('https://[2606:4700:4700::1111]/');
    expect(res.status).toBe(200);
  });

  test('safeFetch rejects 302 and 307 redirect responses and passes redirect: manual', async () => {
    for (const status of [301, 302, 307, 308]) {
      const cancelSpy = vi.fn().mockResolvedValue(undefined);
      const mockResp = {
        status,
        body: { cancel: cancelSpy },
      } as unknown as Response;

      const fetchSpy = vi.fn().mockResolvedValue(mockResp);
      globalThis.fetch = fetchSpy as any;

      await expect(safeFetch('https://hooks.example.com/redirect')).rejects.toThrow(/SSRF_BLOCKED.*Redirect/);
      expect(fetchSpy).toHaveBeenCalledWith(
        'https://hooks.example.com/redirect',
        expect.objectContaining({ redirect: 'manual' })
      );
      expect(cancelSpy).toHaveBeenCalledOnce();
    }
  });

  test('triggerWebhook blocks SSRF redirect and records failure in delivery log', async () => {
    const kv = new MockKV();
    const wh = {
      id: 'wh_redir',
      app_id: 'app_test',
      url: 'https://hooks.example.com/redir',
      events: [...ALL_EVENT_TYPES],
      enabled: true,
      created_at: Date.now(),
      updated_at: Date.now(),
      consecutive_failures: 0,
      suspended: false,
    };
    await kv.put(`webhook:${wh.id}`, JSON.stringify(wh));
    await kv.put(`webhook_secret:${wh.id}`, 'secret123');
    await kv.put(`app_webhooks:${wh.app_id}`, JSON.stringify([wh.id]));

    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(null, { status: 302, headers: { Location: 'http://169.254.169.254/latest/meta-data/' } })
    ) as any;

    await triggerWebhook(kv as any, wh.app_id, 'token.created', { test: true });

    const logs = JSON.parse((await kv.get(`webhook_deliveries:${wh.id}`))!);
    expect(logs.length).toBeGreaterThanOrEqual(1);
    expect(logs[0].success).toBe(false);
    expect(logs[0].error).toContain('SSRF_BLOCKED');
  });

  test('webhook routes reject botcha-verified & agent-identity tokens, accept dashboard-session & X-App-Secret', async () => {
    const env = makeEnv();
    const appData = await seedVerifiedApp(env.APPS, 'owner@example.com');

    const routeApp = new Hono<{ Bindings: typeof env }>();
    routeApp.post('/v1/webhooks', createWebhookRoute);
    routeApp.get('/v1/webhooks', listWebhooksRoute);

    // 1. Challenge-only botcha-verified JWT must be rejected (403)
    const agentJwt = await makeBotchaJwt('botcha-verified', { app_id: appData.app_id }, 'challenge-xyz');
    const resAgent = await routeApp.fetch(
      new Request('https://botcha.ai/v1/webhooks', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${agentJwt}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ url: 'https://hooks.example.com/wh' }),
      }),
      env
    );
    expect(resAgent.status).toBe(403);

    // 2. botcha-agent-identity JWT must also be rejected (403)
    const idJwt = await makeBotchaJwt('botcha-agent-identity', { app_id: appData.app_id, agent_id: 'agent_1' }, 'agent_1');
    const resId = await routeApp.fetch(
      new Request('https://botcha.ai/v1/webhooks', {
        method: 'GET',
        headers: { Authorization: `Bearer ${idJwt}` },
      }),
      env
    );
    expect(resId.status).toBe(403);

    // 3. Wrong X-App-Secret must be rejected (401)
    const resBadSecret = await routeApp.fetch(
      new Request('https://botcha.ai/v1/webhooks', {
        method: 'GET',
        headers: {
          'X-App-Id': appData.app_id,
          'X-App-Secret': 'sk_wrong_secret',
        },
      }),
      env
    );
    expect(resBadSecret.status).toBe(401);

    // 4. Valid X-App-Secret + X-App-Id succeeds
    const resGoodSecret = await routeApp.fetch(
      new Request('https://botcha.ai/v1/webhooks', {
        method: 'POST',
        headers: {
          'X-App-Id': appData.app_id,
          'X-App-Secret': appData.app_secret,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ url: 'https://hooks.example.com/wh1' }),
      }),
      env
    );
    expect(resGoodSecret.status).toBe(201);

    // 5. Valid dashboard-session JWT succeeds
    const dashJwt = await generateSessionToken(appData.app_id, JWT_SECRET);
    const resDash = await routeApp.fetch(
      new Request('https://botcha.ai/v1/webhooks', {
        method: 'GET',
        headers: { Authorization: `Bearer ${dashJwt}` },
      }),
      env
    );
    expect(resDash.status).toBe(200);
    const listBody = await resDash.json() as any;
    expect(listBody.webhooks).toHaveLength(1);
  });
});

// ============================================================================
// 2. Dashboard Auth Boundary
// ============================================================================

describe('2. Dashboard Auth Boundary (dashboard/auth.tsx)', () => {
  test('requireDashboardAuth rejects regular botcha-verified & agent-identity JWTs, accepts dashboard-session', async () => {
    const env = makeEnv();
    const appData = await seedVerifiedApp(env.APPS, 'dash@example.com');

    const testApp = new Hono<{ Bindings: typeof env; Variables: { dashboardAppId?: string } }>();
    testApp.use('/protected/*', requireDashboardAuth as any);
    testApp.get('/protected/ok', (c) => c.json({ ok: true, appId: c.get('dashboardAppId') }));

    const regularJwt = await makeBotchaJwt('botcha-verified', { app_id: appData.app_id }, 'challenge-1');
    const res1 = await testApp.fetch(
      new Request('https://botcha.ai/protected/ok', {
        headers: { Authorization: `Bearer ${regularJwt}`, Accept: 'application/json' },
      }),
      env
    );
    expect(res1.status).toBe(401);

    const agentIdentityJwt = await makeBotchaJwt('botcha-agent-identity', { app_id: appData.app_id, agent_id: 'agent_1' }, 'agent_1');
    const res2 = await testApp.fetch(
      new Request('https://botcha.ai/protected/ok', {
        headers: { Authorization: `Bearer ${agentIdentityJwt}`, Accept: 'application/json' },
      }),
      env
    );
    expect(res2.status).toBe(401);

    const dashJwt = await generateSessionToken(appData.app_id, JWT_SECRET);
    const res3 = await testApp.fetch(
      new Request('https://botcha.ai/protected/ok', {
        headers: { Authorization: `Bearer ${dashJwt}`, Accept: 'application/json' },
      }),
      env
    );
    expect(res3.status).toBe(200);
    expect((await res3.json() as any).appId).toBe(appData.app_id);
  });

  test('POST /v1/auth/dashboard & /v1/auth/device-code and /verify require valid app_secret', async () => {
    const env = makeEnv();
    const appData = await seedVerifiedApp(env.APPS, 'owner2@example.com');

    const authApp = new Hono<{ Bindings: typeof env }>();
    authApp.post('/v1/auth/dashboard', handleDashboardAuthChallenge as any);
    authApp.post('/v1/auth/dashboard/verify', handleDashboardAuthVerify as any);
    authApp.post('/v1/auth/device-code', handleDeviceCodeChallenge as any);
    authApp.post('/v1/auth/device-code/verify', handleDeviceCodeVerify as any);

    // Missing app_secret -> 401
    const resNoSecret = await authApp.fetch(
      new Request('https://botcha.ai/v1/auth/dashboard', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ app_id: appData.app_id }),
      }),
      env
    );
    expect(resNoSecret.status).toBe(401);

    // Wrong app_secret -> 401
    const resWrongSecret = await authApp.fetch(
      new Request('https://botcha.ai/v1/auth/device-code', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ app_id: appData.app_id, app_secret: 'sk_wrong' }),
      }),
      env
    );
    expect(resWrongSecret.status).toBe(401);

    // Valid app_secret -> gets challenge
    const resChallenge = await authApp.fetch(
      new Request('https://botcha.ai/v1/auth/dashboard', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ app_id: appData.app_id, app_secret: appData.app_secret }),
      }),
      env
    );
    expect(resChallenge.status).toBe(200);
    const challenge = await resChallenge.json() as { challenge_id: string; problems: number[] };
    const answers = await Promise.all(challenge.problems.map(sha256First8));

    // Verify WITHOUT app_secret -> 401 (does not issue token)
    const resVerifyNoSecret = await authApp.fetch(
      new Request('https://botcha.ai/v1/auth/dashboard/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ challenge_id: challenge.challenge_id, answers }),
      }),
      env
    );
    expect(resVerifyNoSecret.status).toBe(401);

    // Verify WITH valid app_secret -> 200 + session_token
    const resVerifyOk = await authApp.fetch(
      new Request('https://botcha.ai/v1/auth/dashboard/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-App-Secret': appData.app_secret },
        body: JSON.stringify({ challenge_id: challenge.challenge_id, answers }),
      }),
      env
    );
    expect(resVerifyOk.status).toBe(200);
    const verifyBody = await resVerifyOk.json() as any;
    expect(verifyBody.session_token).toBeTruthy();

    // Device-code flow: request challenge with valid app_secret
    const resDevChallenge = await authApp.fetch(
      new Request('https://botcha.ai/v1/auth/device-code', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ app_id: appData.app_id, app_secret: appData.app_secret }),
      }),
      env
    );
    expect(resDevChallenge.status).toBe(200);
    const devChallenge = await resDevChallenge.json() as { challenge_id: string; problems: number[] };
    const devAnswers = await Promise.all(devChallenge.problems.map(sha256First8));

    // POST /v1/auth/device-code/verify WITHOUT app_secret -> 401
    const resDevVerifyNoSecret = await authApp.fetch(
      new Request('https://botcha.ai/v1/auth/device-code/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ challenge_id: devChallenge.challenge_id, answers: devAnswers }),
      }),
      env
    );
    expect(resDevVerifyNoSecret.status).toBe(401);

    // POST /v1/auth/device-code/verify WITH wrong app_secret -> 401
    const resDevVerifyWrongSecret = await authApp.fetch(
      new Request('https://botcha.ai/v1/auth/device-code/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-App-Secret': 'sk_wrong_secret' },
        body: JSON.stringify({ challenge_id: devChallenge.challenge_id, answers: devAnswers }),
      }),
      env
    );
    expect(resDevVerifyWrongSecret.status).toBe(401);

    // Fresh device-code challenge verified WITH valid app_secret -> 200 + BOTCHA-XXXXXX code
    const resDevChallenge2 = await authApp.fetch(
      new Request('https://botcha.ai/v1/auth/device-code', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ app_id: appData.app_id, app_secret: appData.app_secret }),
      }),
      env
    );
    const devChallenge2 = await resDevChallenge2.json() as { challenge_id: string; problems: number[] };
    const devAnswers2 = await Promise.all(devChallenge2.problems.map(sha256First8));
    const resDevVerifyOk = await authApp.fetch(
      new Request('https://botcha.ai/v1/auth/device-code/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-App-Secret': appData.app_secret },
        body: JSON.stringify({ challenge_id: devChallenge2.challenge_id, answers: devAnswers2 }),
      }),
      env
    );
    expect(resDevVerifyOk.status).toBe(200);
    const devVerifyBody = await resDevVerifyOk.json() as any;
    expect(devVerifyBody.code).toMatch(/^BOTCHA-/);
  });

  test('POST /dashboard/code rejects invalid recovery code with 400 JSON when Accept: application/json', async () => {
    const env = makeEnv();
    const authApp = new Hono<{ Bindings: typeof env }>();
    authApp.post('/dashboard/code', handleDeviceCodeRedeem as any);

    const res = await authApp.fetch(
      new Request('https://botcha.ai/dashboard/code', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: 'code=000000',
      }),
      env
    );
    expect(res.status).toBe(400);
    const data = await res.json() as any;
    expect(data.success).toBe(false);
    expect(data.error).toBe('INVALID_CODE');
  });

  test('GET /dashboard/logout deletes cookie with matching HttpOnly & SameSite=Lax options', async () => {
    const env = makeEnv();
    const authApp = new Hono<{ Bindings: typeof env }>();
    authApp.get('/dashboard/logout', handleLogout as any);

    const res = await authApp.fetch(new Request('https://botcha.ai/dashboard/logout'), env);
    expect(res.status).toBe(302);
    const setCookie = res.headers.get('set-cookie') || '';
    expect(setCookie).toContain('botcha_session=');
    expect(setCookie).toContain('Path=/');
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('SameSite=Lax');
  });

  test('POST /dashboard/login and /dashboard/email-login enforce per-IP rate limiting', async () => {
    const env = makeEnv();
    const authApp = new Hono<{ Bindings: typeof env }>();
    authApp.post('/dashboard/login', handleLogin as any);
    authApp.post('/dashboard/email-login', handleEmailLogin as any);

    // Exhaust /dashboard/login limit (20/hr/IP)
    for (let i = 0; i < 20; i++) {
      const r = await authApp.fetch(
        new Request('https://botcha.ai/dashboard/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '203.0.113.11' },
          body: 'app_id=app_nonexistent&app_secret=sk_wrong',
        }),
        env
      );
      expect(r.status).toBe(302);
    }
    const rLoginBlocked = await authApp.fetch(
      new Request('https://botcha.ai/dashboard/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '203.0.113.11' },
        body: 'app_id=app_nonexistent&app_secret=sk_wrong',
      }),
      env
    );
    expect(rLoginBlocked.status).toBe(429);
    expect((await rLoginBlocked.json() as any).error).toBe('RATE_LIMIT_EXCEEDED');

    // Exhaust email-login limit (10/hr/IP)
    for (let i = 0; i < 10; i++) {
      const r = await authApp.fetch(
        new Request('https://botcha.ai/dashboard/email-login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '203.0.113.10' },
          body: 'email=nobody@example.com',
        }),
        env
      );
      expect(r.status).toBe(302);
    }
    const rBlocked = await authApp.fetch(
      new Request('https://botcha.ai/dashboard/email-login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '203.0.113.10' },
        body: 'email=nobody@example.com',
      }),
      env
    );
    expect(rBlocked.status).toBe(429);
  });
});

// ============================================================================
// 3. OAuth Device Flow Security & Revocation
// ============================================================================

describe('3. OAuth Device Flow Takeover & Revocation (oauth-agent.ts)', () => {
  test('approve requires app-owner auth, validates action strictly, stores hashed refresh token, and revocation kills refresh', async () => {
    const env = makeEnv();
    const app1 = await seedVerifiedApp(env.APPS, 'app1@example.com');
    const app2 = await seedVerifiedApp(env.APPS, 'app2@example.com');
    const agent = (await createAgent(env.AGENTS as any, app1.app_id, { name: 'MyAgent' }))!;

    const oauthApp = new Hono<{ Bindings: typeof env }>();
    oauthApp.post('/v1/oauth/device', handleOAuthDevice as any);
    oauthApp.post('/v1/oauth/approve', handleOAuthApprove as any);
    oauthApp.post('/v1/oauth/token', handleOAuthToken as any);
    oauthApp.post('/v1/agents/auth/refresh', handleAgentAuthRefresh as any);
    oauthApp.post('/v1/oauth/revoke', handleOAuthRevoke as any);

    // Step 1: Initiate device flow
    const devRes = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/device', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agent_id: agent.agent_id, app_id: app1.app_id }),
      }),
      env
    );
    expect(devRes.status).toBe(200);
    const { device_code, user_code } = await devRes.json() as any;

    // 2a. Reject missing/invalid action (must NOT fail-open to approved!)
    const badActionRes = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/approve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-App-Secret': app1.app_secret },
        body: JSON.stringify({ user_code, action: 'bogus' }),
      }),
      env
    );
    expect(badActionRes.status).toBe(400);

    // 2b. Reject unauthenticated self-approval (401)
    const unauthApproveRes = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/approve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ user_code, action: 'approve' }),
      }),
      env
    );
    expect(unauthApproveRes.status).toBe(401);

    // 2c. Reject cross-app dashboard session (403)
    const app2Session = await generateSessionToken(app2.app_id, JWT_SECRET);
    const crossAppRes = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/approve', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: `botcha_session=${app2Session}`,
        },
        body: JSON.stringify({ user_code, action: 'approve' }),
      }),
      env
    );
    expect(crossAppRes.status).toBe(403);

    // 2d. Succeed with owner's dashboard session cookie
    const app1Session = await generateSessionToken(app1.app_id, JWT_SECRET);
    const approveRes = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/approve', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: `botcha_session=${app1Session}`,
        },
        body: JSON.stringify({ user_code, action: 'approve' }),
      }),
      env
    );
    expect(approveRes.status).toBe(200);

    // Step 3: Poll token -> deletes BOTH device_code and user_code, stores HASHED refresh token
    const tokRes = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          device_code,
          grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
        }),
      }),
      env
    );
    expect(tokRes.status).toBe(200);
    const { refresh_token } = await tokRes.json() as any;
    expect(refresh_token).toMatch(/^brt_/);

    // Both oauth_device and oauth_usercode must be deleted
    expect(await env.CHALLENGES.get(`oauth_device:${device_code}`)).toBeNull();
    expect(await env.CHALLENGES.get(`oauth_usercode:${user_code}`)).toBeNull();
    // Plaintext refresh token must NOT be a KV key
    expect(await env.CHALLENGES.get(`oauth_refresh:${refresh_token}`)).toBeNull();

    // Non-string refresh_token must return 400 (not 500)
    const badTypeRes = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/agents/auth/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refresh_token: { nested: true } }),
      }),
      env
    );
    expect(badTypeRes.status).toBe(400);

    // Valid refresh works before revocation
    const refOk = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/agents/auth/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refresh_token }),
      }),
      env
    );
    expect(refOk.status).toBe(200);

    // Step 4: Revoke MUST require app-owner auth
    const unauthRevoke = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agent_id: agent.agent_id, app_id: app1.app_id }),
      }),
      env
    );
    expect(unauthRevoke.status).toBe(401);

    const crossRevoke = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${app2Session}` },
        body: JSON.stringify({ agent_id: agent.agent_id, app_id: app1.app_id }),
      }),
      env
    );
    expect(crossRevoke.status).toBe(403);

    // Owner revokes -> refresh MUST now fail with 401!
    const revokeOk = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${app1Session}` },
        body: JSON.stringify({ agent_id: agent.agent_id, app_id: app1.app_id }),
      }),
      env
    );
    expect(revokeOk.status).toBe(200);

    const refAfterRevoke = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/agents/auth/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refresh_token }),
      }),
      env
    );
    expect(refAfterRevoke.status).toBe(401);
  });

  test('handleAgentAuthRefresh rejects refresh token when agent has been deleted', async () => {
    const env = makeEnv();
    const app1 = await seedVerifiedApp(env.APPS, 'delagent@example.com');
    const agent = (await createAgent(env.AGENTS as any, app1.app_id, { name: 'DoomedAgent' }))!;

    const oauthApp = new Hono<{ Bindings: typeof env }>();
    oauthApp.post('/v1/oauth/device', handleOAuthDevice as any);
    oauthApp.post('/v1/oauth/approve', handleOAuthApprove as any);
    oauthApp.post('/v1/oauth/token', handleOAuthToken as any);
    oauthApp.post('/v1/agents/auth/refresh', handleAgentAuthRefresh as any);

    const { device_code, user_code } = await (await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/device', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agent_id: agent.agent_id, app_id: app1.app_id }),
      }),
      env
    )).json() as any;

    await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/approve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-App-Secret': app1.app_secret },
        body: JSON.stringify({ user_code, action: 'approve' }),
      }),
      env
    );

    const { refresh_token } = await (await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          device_code,
          grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
        }),
      }),
      env
    )).json() as any;

    // Delete agent from AGENTS KV
    await env.AGENTS.delete(`agent:${agent.agent_id}`);

    const refRes = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/agents/auth/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refresh_token }),
      }),
      env
    );
    expect(refRes.status).toBe(401);
    expect((await refRes.json() as any).error).toBe('TOKEN_REVOKED');
  });

  test('POST /v1/oauth/device enforces per-agent and per-IP rate limiting against device-code spam', async () => {
    const env = makeEnv();
    const app1 = await seedVerifiedApp(env.APPS, 'ratelimit-oauth@example.com');
    const agent = (await createAgent(env.AGENTS as any, app1.app_id, { name: 'RateLimitedAgent' }))!;

    const oauthApp = new Hono<{ Bindings: typeof env }>();
    oauthApp.post('/v1/oauth/device', handleOAuthDevice as any);

    // Exhaust per-agent limit (10/hr) across distinct IPs
    for (let i = 0; i < 10; i++) {
      const r = await oauthApp.fetch(
        new Request('https://botcha.ai/v1/oauth/device', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': `198.51.100.${i + 1}` },
          body: JSON.stringify({ agent_id: agent.agent_id, app_id: app1.app_id }),
        }),
        env
      );
      expect(r.status).toBe(200);
    }
    const agentBlocked = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/device', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.99' },
        body: JSON.stringify({ agent_id: agent.agent_id, app_id: app1.app_id }),
      }),
      env
    );
    expect(agentBlocked.status).toBe(429);
    expect((await agentBlocked.json() as any).error).toBe('slow_down');

    // Exhaust per-IP limit (20/hr) even with invalid/random agent_ids
    for (let i = 0; i < 20; i++) {
      const r = await oauthApp.fetch(
        new Request('https://botcha.ai/v1/oauth/device', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.77' },
          body: JSON.stringify({ agent_id: `agent_missing_${i}`, app_id: app1.app_id }),
        }),
        env
      );
      expect(r.status).toBe(404);
    }
    const ipBlocked = await oauthApp.fetch(
      new Request('https://botcha.ai/v1/oauth/device', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.77' },
        body: JSON.stringify({ agent_id: 'agent_missing_final', app_id: app1.app_id }),
      }),
      env
    );
    expect(ipBlocked.status).toBe(429);
    expect((await ipBlocked.json() as any).error).toBe('slow_down');
  });
});

// ============================================================================
// 4. Core Worker API Fixes (index.tsx)
// ============================================================================

describe('4. Core Worker API Security (index.tsx)', () => {
  test('POST /v1/token/revoke rejects unsigned forged JWT with 401 and does not write to KV', async () => {
    const env = makeEnv();
    const appData = await seedVerifiedApp(env.APPS, 'revoke@example.com');

    // Forge an unsigned JWT with victim app_id and arbitrary jti
    const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).replace(/=/g, '');
    const payload = btoa(JSON.stringify({ type: 'botcha-verified', jti: 'forged-jti-123', app_id: appData.app_id })).replace(/=/g, '');
    const forgedToken = `${header}.${payload}.forged_signature_bytes`;

    const res = await workerApp.fetch(
      new Request(`https://botcha.ai/v1/token/revoke?app_id=${appData.app_id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: forgedToken }),
      }),
      env as any
    );
    expect(res.status).toBe(401);
    expect((await res.json() as any).error).toBe('INVALID_TOKEN');
    expect(await env.CHALLENGES.get('revoked:forged-jti-123')).toBeNull();

    // Legitimately signed token IS revoked
    const realJwt = await makeBotchaJwt('botcha-verified', { app_id: appData.app_id, jti: 'real-jti-456' });
    const resOk = await workerApp.fetch(
      new Request(`https://botcha.ai/v1/token/revoke?app_id=${appData.app_id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: realJwt }),
      }),
      env as any
    );
    expect(resOk.status).toBe(200);
    expect(await env.CHALLENGES.get('revoked:real-jti-456')).not.toBeNull();
  });

  test('requireAppId rejects X-App-Id mismatch with JWT and enforces email_verified on jwtAppId', async () => {
    const env = makeEnv();
    const verifiedApp = await seedVerifiedApp(env.APPS, 'verified@example.com');
    const unverifiedApp = await createApp(env.APPS as any, 'unverified@example.com', 'Unverified');

    const unverifiedJwt = await makeBotchaJwt('botcha-verified', { app_id: unverifiedApp.app_id });

    // Passing verified victim X-App-Id header with unverified app's JWT -> 403 APP_ID_MISMATCH
    const resMismatch = await workerApp.fetch(
      new Request('https://botcha.ai/v1/agents', {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${unverifiedJwt}`,
          'X-App-Id': verifiedApp.app_id,
        },
      }),
      env as any
    );
    expect(resMismatch.status).toBe(403);
    expect((await resMismatch.json() as any).error).toBe('APP_ID_MISMATCH');

    // Passing unverified JWT alone -> 403 EMAIL_NOT_VERIFIED
    const resUnverified = await workerApp.fetch(
      new Request('https://botcha.ai/v1/agents', {
        method: 'GET',
        headers: { Authorization: `Bearer ${unverifiedJwt}` },
      }),
      env as any
    );
    expect(resUnverified.status).toBe(403);
    expect((await resUnverified.json() as any).error).toBe('EMAIL_NOT_VERIFIED');

    // Conflicting non-JWT sources: ?app_id=<verified> + X-App-Id: <unverified> on /v1/webhooks -> 403 APP_ID_MISMATCH
    const resQueryHeaderMismatch = await workerApp.fetch(
      new Request(`https://botcha.ai/v1/webhooks?app_id=${verifiedApp.app_id}`, {
        method: 'GET',
        headers: {
          'X-App-Id': unverifiedApp.app_id,
          'X-App-Secret': unverifiedApp.app_secret,
        },
      }),
      env as any
    );
    expect(resQueryHeaderMismatch.status).toBe(403);
    expect((await resQueryHeaderMismatch.json() as any).error).toBe('APP_ID_MISMATCH');

    // Conflicting non-JWT sources: ?app_id=<verified> + body.app_id: <unverified> on /v1/auth/dashboard -> 403 APP_ID_MISMATCH
    const resQueryBodyMismatch = await workerApp.fetch(
      new Request(`https://botcha.ai/v1/auth/dashboard?app_id=${verifiedApp.app_id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          app_id: unverifiedApp.app_id,
          app_secret: unverifiedApp.app_secret,
        }),
      }),
      env as any
    );
    expect(resQueryBodyMismatch.status).toBe(403);
    expect((await resQueryBodyMismatch.json() as any).error).toBe('APP_ID_MISMATCH');
  });

  test('cookie-authenticated botcha_session requests to GET/POST /v1/webhooks pass requireAppId without redundant app_id', async () => {
    const env = makeEnv();
    const appData = await seedVerifiedApp(env.APPS, 'cookiewebhook@example.com');
    const dashJwt = await generateSessionToken(appData.app_id, JWT_SECRET);

    const postRes = await workerApp.fetch(
      new Request('https://botcha.ai/v1/webhooks', {
        method: 'POST',
        headers: {
          Cookie: `botcha_session=${dashJwt}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ url: 'https://hooks.example.com/from-cookie' }),
      }),
      env as any
    );
    expect(postRes.status).toBe(201);

    const getRes = await workerApp.fetch(
      new Request('https://botcha.ai/v1/webhooks', {
        method: 'GET',
        headers: {
          Cookie: `botcha_session=${dashJwt}`,
        },
      }),
      env as any
    );
    expect(getRes.status).toBe(200);
    const body = await getRes.json() as any;
    expect(body.webhooks).toHaveLength(1);
    expect(body.webhooks[0].url).toBe('https://hooks.example.com/from-cookie');
  });

  test('GET /device escapes reflected XSS, removes .innerHTML and auto-approve, and prompts login when unauthenticated', async () => {
    const env = makeEnv();
    const xssPayload = '"><script>alert(1)</script>';
    const res = await workerApp.fetch(
      new Request(`https://botcha.ai/device?code=${encodeURIComponent(xssPayload)}`),
      env as any
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    // Reflected XSS must be escaped
    expect(html).not.toContain('"><script>alert(1)</script>');
    expect(html).toContain('&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;');
    // No .innerHTML anywhere in /device script
    expect(html).not.toContain('.innerHTML');
    // No clickless auto-approve countdown
    expect(html).not.toContain('Auto-approving');
    expect(html).not.toContain('startCountdown');
    // Unauthenticated visitors prompted to sign in at /login
    expect(html).toContain('href="/login"');
    expect(html).not.toContain('id="btn-approve"');

    // Security headers present and NO wildcard CORS on /device
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('referrer-policy')).toBe('strict-origin-when-cross-origin');
    expect(res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
  });

  test('POST /v1/auth/recover returns identical JSON for unknown vs known verified email', async () => {
    const env = makeEnv();
    await seedVerifiedApp(env.APPS, 'known@example.com');

    const resUnknown = await workerApp.fetch(
      new Request('https://botcha.ai/v1/auth/recover', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.1' },
        body: JSON.stringify({ email: 'unknown@example.com' }),
      }),
      env as any
    );
    const resKnown = await workerApp.fetch(
      new Request('https://botcha.ai/v1/auth/recover', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.2' },
        body: JSON.stringify({ email: 'known@example.com' }),
      }),
      env as any
    );

    expect(resUnknown.status).toBe(200);
    expect(resKnown.status).toBe(200);
    expect(await resKnown.json()).toEqual(await resUnknown.json());
  });

  test('GET /v1/challenge/stream is gated by requireAppId and receives X-Botcha-* & security headers', async () => {
    const env = makeEnv();
    const res = await workerApp.fetch(
      new Request('https://botcha.ai/v1/challenge/stream'),
      env as any
    );
    expect(res.status).toBe(401);
    expect((await res.json() as any).error).toBe('APP_REGISTRATION_REQUIRED');
    expect(res.headers.get('x-botcha-enabled')).toBe('true');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
  });

  test('GET /verified rejects forged base64 token and accepts valid signed JWT', async () => {
    const env = makeEnv();
    const forgedBase64 = btoa('hwt_attacker:fake:verified');
    const resForged = await workerApp.fetch(
      new Request(`https://botcha.ai/verified?token=${encodeURIComponent(forgedBase64)}`),
      env as any
    );
    expect(resForged.status).toBe(401);

    const validJwt = await makeBotchaJwt('botcha-verified', { solveTime: 42 });
    const resValid = await workerApp.fetch(
      new Request(`https://botcha.ai/verified?token=${encodeURIComponent(validJwt)}`),
      env as any
    );
    expect(resValid.status).toBe(200);
  });

  test('GET /go/:code enforces per-IP rate limiting', async () => {
    const env = makeEnv();
    for (let i = 0; i < 20; i++) {
      const r = await workerApp.fetch(
        new Request('https://botcha.ai/go/BOTCHA-AAAAAA', {
          headers: { 'CF-Connecting-IP': '198.51.100.77' },
        }),
        env as any
      );
      expect(r.status).toBe(302);
    }
    const blocked = await workerApp.fetch(
      new Request('https://botcha.ai/go/BOTCHA-AAAAAA', {
        headers: { 'CF-Connecting-IP': '198.51.100.77' },
      }),
      env as any
    );
    expect(blocked.status).toBe(429);
  });
});

// ============================================================================
// 5. Dashboard Account Stored XSS & SESSIONS KV
// ============================================================================

describe('5. Dashboard Account XSS Escaping (dashboard/account.tsx)', () => {
  test('escapes stored XSS in agent name/operator and email without raw script injection', async () => {
    const env = makeEnv();
    const appData = await seedVerifiedApp(env.APPS, "x'</script><script>alert(1)</script>@example.com");
    await createAgent(env.AGENTS as any, appData.app_id, {
      name: '<img src=x onerror=alert(1)>',
      operator: '"><script>evil()</script>',
    });

    const dashJwt = await generateSessionToken(appData.app_id, JWT_SECRET);
    const accApp = new Hono<{ Bindings: typeof env; Variables: { dashboardAppId?: string } }>();
    accApp.get('/account', requireDashboardAuth as any, handleAccountPage as any);

    const res = await accApp.fetch(
      new Request('https://botcha.ai/account', {
        headers: { Cookie: `botcha_session=${dashJwt}`, Accept: 'text/html' },
      }),
      env
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<img src=x onerror=alert(1)>');
    expect(html).not.toContain('<script>evil()</script>');
    expect(html).not.toContain('</script><script>alert(1)</script>');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(html).toContain("'Accept': 'application/json'");
  });

  test('reads TAP agent reputation score from env.SESSIONS (not env.AGENTS) and renders real score', async () => {
    const env = makeEnv();
    const appData = await seedVerifiedApp(env.APPS, 'rep@example.com');
    const agent = (await createAgent(env.AGENTS as any, appData.app_id, {
      name: 'HighRepAgent',
      operator: 'Acme',
    }))!;

    // Seed real reputation score ONLY in env.SESSIONS (not env.AGENTS)
    const now = Date.now();
    await env.SESSIONS.put(
      `reputation:${agent.agent_id}`,
      JSON.stringify({
        agent_id: agent.agent_id,
        app_id: appData.app_id,
        score: 820,
        tier: 'excellent',
        event_count: 14,
        positive_events: 14,
        negative_events: 0,
        last_event_at: now,
        created_at: now,
        updated_at: now,
        category_scores: {
          verification: 100,
          attestation: 80,
          delegation: 60,
          session: 40,
          violation: 0,
          endorsement: 40,
        },
      })
    );
    expect(await env.AGENTS.get(`reputation:${agent.agent_id}`)).toBeNull();

    const dashJwt = await generateSessionToken(appData.app_id, JWT_SECRET);
    const accApp = new Hono<{ Bindings: typeof env; Variables: { dashboardAppId?: string } }>();
    accApp.get('/account', requireDashboardAuth as any, handleAccountPage as any);

    const res = await accApp.fetch(
      new Request('https://botcha.ai/account', {
        headers: { Cookie: `botcha_session=${dashJwt}`, Accept: 'text/html' },
      }),
      env
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).toContain('820');
    expect(html).toContain('excellent');
    expect(html).toContain('14 events');
    expect(html).not.toContain('>500 &middot;');
  });
});

// ============================================================================
// 6. Agents KV Index Preservation
// ============================================================================

describe('6. Agents KV Index Data-Loss Prevention (agents.ts)', () => {
  test('KV read error on agents:{app_id} does NOT overwrite or wipe existing index', async () => {
    const kv = new MockKV();
    const appId = 'app_preserve';
    const existingIds = ['agent_existing1', 'agent_existing2'];
    await kv.put(`agents:${appId}`, JSON.stringify(existingIds));
    await kv.put(`app_agents:${appId}`, JSON.stringify(existingIds));
    kv.putCalls = [];

    // Simulate transient KV read error on agents:{appId}
    kv.failGetKeys.add(`agents:${appId}`);

    const created = await createAgent(kv as any, appId, { name: 'NewAgent' });
    expect(created).not.toBeNull();

    // Agent record itself was written, and app_agents was updated,
    // but agents:{appId} was NOT overwritten!
    const overwrittenAgentsIndex = kv.putCalls.some((c) => c.key === `agents:${appId}`);
    expect(overwrittenAgentsIndex).toBe(false);

    kv.failGetKeys.clear();
    const preserved = JSON.parse((await kv.get(`agents:${appId}`))!);
    expect(preserved).toEqual(existingIds);
  });
});

// ============================================================================
// 7. MCP ReDoS & RegExp Crash Prevention
// ============================================================================

describe('7. MCP search_docs ReDoS & Metacharacter Safety (mcp.ts)', () => {
  test('handles regex metacharacters and ReDoS patterns without throwing or hanging', async () => {
    const queries = [
      'how do I verify a token?',
      '(a+)+$',
      '[unclosed(group\\',
      'a'.repeat(5000) + ' ' + Array(100).fill('token?').join(' '),
    ];

    for (const query of queries) {
      const start = Date.now();
      const req = new Request('https://botcha.ai/mcp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'search_docs', arguments: { query } },
        }),
      });
      const res = await handleMCPRequest(req, '0.22.0');
      const elapsed = Date.now() - start;

      expect(res.status).toBe(200);
      expect(elapsed).toBeLessThan(1000);
      const data = await res.json() as any;
      expect(data.error).toBeUndefined();
      expect(data.result?.isError).not.toBe(true);
    }
  });
});

// ============================================================================
// 8. Multi-Tenant Analytics Isolation & SQL Injection Prevention
// ============================================================================

describe('8. Multi-Tenant Analytics Isolation (dashboard/api.ts & analytics.ts)', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  test('validateTenantAppId rejects SQL injection payloads and accepts valid app_ids', () => {
    expect(validateTenantAppId("app_abc' OR '1'='1")).toBeNull();
    expect(validateTenantAppId('app_abc; DROP TABLE botcha')).toBeNull();
    expect(validateTenantAppId('not_an_app')).toBeNull();
    expect(validateTenantAppId('')).toBeNull();
    expect(validateTenantAppId('app_a1b2c3d4e5f6a7b8')).toBe('app_a1b2c3d4e5f6a7b8');
  });

  test('all 6 analytics endpoints reject invalid appId (400) and include blob9 tenant filter in SQL', async () => {
    const capturedSqls: string[] = [];
    globalThis.fetch = vi.fn().mockImplementation(async (_url: string, init: RequestInit) => {
      capturedSqls.push(String(init.body || ''));
      return new Response(JSON.stringify({ data: [] }), { status: 200 });
    }) as any;

    const handlers = [
      handleOverview,
      handleVolume,
      handleTypes,
      handlePerformance,
      handleErrors,
      handleGeo,
    ];

    const env = { CF_ACCOUNT_ID: 'acc_123', CF_API_TOKEN: 'tok_123' };

    for (const handler of handlers) {
      const testApp = new Hono<{ Bindings: typeof env }>();
      testApp.get('/bad', (c) => handler(c as any, "app_x' OR '1'='1"));
      testApp.get('/good', (c) => handler(c as any, 'app_tenant_123'));

      const badRes = await testApp.fetch(new Request('https://botcha.ai/bad?period=24h'), env);
      expect(badRes.status).toBe(400);

      const goodRes = await testApp.fetch(new Request('https://botcha.ai/good?period=24h'), env);
      expect(goodRes.status).toBe(200);
    }

    expect(capturedSqls).toHaveLength(6);
    for (const sql of capturedSqls) {
      expect(sql).toContain("AND blob9 = 'app_tenant_123'");
    }
  });

  test('analytics.ts writes appId to blobs[8] (blob9) without shifting blob1-blob8', async () => {
    const written: any[] = [];
    const mockAnalytics = {
      writeDataPoint: (dp: any) => written.push(dp),
    };

    await logAnalyticsEvent(mockAnalytics, {
      eventType: 'challenge_generated',
      challengeType: 'hybrid',
      endpoint: '/v1/challenges',
      verificationResult: 'success',
      authMethod: 'bearer-token',
      clientIP: '1.2.3.4',
      country: 'US',
      errorType: '',
      appId: 'app_tenant_999',
    });

    expect(written).toHaveLength(1);
    expect(written[0].blobs).toHaveLength(9);
    expect(written[0].blobs[0]).toBe('challenge_generated'); // blob1
    expect(written[0].blobs[6]).toBe('US');                  // blob7 (country preserved!)
    expect(written[0].blobs[8]).toBe('app_tenant_999');      // blob9 (appId)

    await trackChallengeGenerated(
      mockAnalytics,
      'speed',
      '/v1/challenges',
      new Request('https://botcha.ai/v1/challenges', { headers: { 'cf-ipcountry': 'CA' } }),
      '5.6.7.8',
      12,
      'app_tenant_ca'
    );
    expect(written[1].blobs[6]).toBe('CA');
    expect(written[1].blobs[8]).toBe('app_tenant_ca');
  });
});
