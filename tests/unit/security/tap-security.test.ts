/**
 * P0 Security Regression Tests for TAP, x402, DID, ANS, Delegation,
 * Attestation, Reputation, A2A, and OIDC-A layers.
 */

import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { Hono } from 'hono';
import { SignJWT } from 'jose';
import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';

import { createApp, createPairCode, updateAppRegistrationPolicy } from '../../../packages/cloudflare-workers/src/apps.js';
import { registerTAPAgent, createTAPSession } from '../../../packages/cloudflare-workers/src/tap-agents.js';
import { createInvoice } from '../../../packages/cloudflare-workers/src/tap-payment.js';
import {
  validateTAPAppAccess,
  assertAgentOwnership,
  validateAppOwnerAccess,
} from '../../../packages/cloudflare-workers/src/tap-auth-helpers.js';
import {
  BOTCHA_WALLET,
  BASE_CHAIN_ID,
  USDC_BASE_ADDRESS,
  VERIFICATION_PRICE_USDC_UNITS,
  PAYMENT_DEADLINE_SECONDS,
  buildERC3009TransferDigest,
  verifyX402Payment,
  processWebhookEvent,
  type X402PaymentProof,
  type X402WebhookEvent,
} from '../../../packages/cloudflare-workers/src/tap-x402.js';
import {
  x402ChallengeRoute,
  agentOnlyX402Route,
  x402WebhookRoute,
  x402InfoRoute,
} from '../../../packages/cloudflare-workers/src/tap-x402-routes.js';
import {
  didWebToUrl,
  resolveDIDWeb,
} from '../../../packages/cloudflare-workers/src/tap-did.js';
import {
  issueVCRoute,
  resolveDIDRoute,
} from '../../../packages/cloudflare-workers/src/tap-vc-routes.js';
import {
  resolveANSName,
  verifyANSOwnership,
  saveANSRegistryEntry,
} from '../../../packages/cloudflare-workers/src/tap-ans.js';
import {
  getANSNonceRoute,
  verifyANSNameRoute,
} from '../../../packages/cloudflare-workers/src/tap-ans-routes.js';
import {
  isCapabilitySubset,
  createDelegation,
  verifyDelegationChain,
  revokeDelegation,
  type Delegation,
} from '../../../packages/cloudflare-workers/src/tap-delegation.js';
import {
  createDelegationRoute,
  getDelegationRoute,
  revokeDelegationRoute,
} from '../../../packages/cloudflare-workers/src/tap-delegation-routes.js';
import {
  issueAttestationRoute,
  getAttestationRoute,
  revokeAttestationRoute,
} from '../../../packages/cloudflare-workers/src/tap-attestation-routes.js';
import {
  registerTAPAgentRoute,
  getTAPSessionRoute,
  rotateKeyRoute,
  getInvoiceRoute,
} from '../../../packages/cloudflare-workers/src/tap-routes.js';
import {
  getReputationScore,
  recordReputationEvent,
} from '../../../packages/cloudflare-workers/src/tap-reputation.js';
import {
  getReputationRoute,
  recordReputationEventRoute,
  listReputationEventsRoute,
  resetReputationRoute,
} from '../../../packages/cloudflare-workers/src/tap-reputation-routes.js';
import {
  attestCard,
  listVerifiedCards,
} from '../../../packages/cloudflare-workers/src/tap-a2a.js';
import {
  attestCardRoute,
  listCardsRoute,
} from '../../../packages/cloudflare-workers/src/tap-a2a-routes.js';
import {
  agentGrantResolveRoute,
} from '../../../packages/cloudflare-workers/src/tap-oidca-routes.js';

// ============ SHARED TEST INFRASTRUCTURE ============

const TEST_SECRET = 'super-secret-jwt-key-for-tap-security-tests-32bytes!';
const VALID_ED25519_KEY = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const VALID_WALLET = '0x1234567890abcdef1234567890abcdef12345678';

class MockKV {
  private store = new Map<string, string>();

  async get(key: string, type?: string): Promise<any> {
    const val = this.store.get(key);
    if (!val) return null;
    if (type === 'json') return JSON.parse(val);
    return val;
  }

  async put(key: string, value: string, _opts?: { expirationTtl?: number }): Promise<void> {
    this.store.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }

  async list(opts?: { prefix?: string }): Promise<{ keys: Array<{ name: string }>; list_complete: boolean }> {
    const prefix = opts?.prefix ?? '';
    const keys = [...this.store.keys()].filter(k => k.startsWith(prefix)).map(name => ({ name }));
    return { keys, list_complete: true };
  }

  has(key: string): boolean {
    return this.store.has(key);
  }

  getRaw(key: string): string | undefined {
    return this.store.get(key);
  }

  clear(): void {
    this.store.clear();
  }
}

async function makeJwt(claims: Record<string, unknown>, sub = 'challenge_123'): Promise<string> {
  return new SignJWT({ jti: crypto.randomUUID(), ...claims })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(sub)
    .setIssuer('botcha.ai')
    .setIssuedAt()
    .setExpirationTime('1h')
    .sign(new TextEncoder().encode(TEST_SECRET));
}

async function makeChallengeToken(appId: string): Promise<string> {
  return makeJwt({ type: 'botcha-verified', solveTime: 42, app_id: appId }, 'challenge_abc');
}

async function makeAgentToken(appId: string, agentId: string): Promise<string> {
  return makeJwt({ type: 'botcha-agent-identity', app_id: appId, agent_id: agentId }, agentId);
}

async function makeDashboardToken(appId: string): Promise<string> {
  return makeJwt({ type: 'botcha-verified', solveTime: 0, app_id: appId }, 'dashboard-session');
}

const TEST_ETH_PRIVKEY = hexToBytes('22'.repeat(32));
const TEST_ETH_FROM = (() => {
  const pub = secp256k1.getPublicKey(TEST_ETH_PRIVKEY, false).slice(1);
  return `0x${bytesToHex(keccak_256(pub).slice(-20))}`;
})();

function makeSignedX402Proof(overrides: Partial<X402PaymentProof['payload']> = {}): X402PaymentProof {
  const now = Math.floor(Date.now() / 1000);
  const payload: X402PaymentProof['payload'] = {
    from: TEST_ETH_FROM,
    to: VALID_WALLET,
    value: VERIFICATION_PRICE_USDC_UNITS,
    validAfter: String(now - 60),
    validBefore: String(now + PAYMENT_DEADLINE_SECONDS),
    nonce: '0x' + 'ab'.repeat(32),
    signature: '',
    chainId: BASE_CHAIN_ID,
    ...overrides,
  };
  if (!overrides.signature) {
    const digest = buildERC3009TransferDigest(payload);
    const sig = secp256k1.sign(digest, TEST_ETH_PRIVKEY);
    const rec = ((sig.recovery ?? 0) + 27).toString(16).padStart(2, '0');
    payload.signature = `0x${bytesToHex(sig.toCompactRawBytes())}${rec}`;
  }
  return {
    scheme: 'exact',
    network: `eip155:${BASE_CHAIN_ID}`,
    payload,
  };
}

async function computeHmacHex(body: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(body));
  return Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
}

// ============ 1. x402 SECURITY ============

describe('1. x402 Free-Minting Bypass, Nonce Replay & Webhook Fail-Closed', () => {
  test('x402ChallengeRoute rejects payment minting with 503 when BOTCHA_PAYMENT_WALLET is unset or vanity placeholder', async () => {
    const app = new Hono();
    app.get('/v1/x402/challenge', x402ChallengeRoute);

    const proof = makeSignedX402Proof({ to: BOTCHA_WALLET });
    const encoded = btoa(JSON.stringify(proof));

    // Unset wallet
    const res1 = await app.fetch(
      new Request('https://botcha.ai/v1/x402/challenge?app_id=victim_app', {
        headers: { 'X-Payment': encoded },
      }),
      {
        JWT_SECRET: TEST_SECRET,
        NONCES: new MockKV(),
        CHALLENGES: new MockKV(),
      }
    );
    expect(res1.status).toBe(503);
    const body1 = await res1.json() as any;
    expect(body1.error).toBe('X402_WALLET_NOT_CONFIGURED');

    // Placeholder vanity wallet explicitly set
    const res2 = await app.fetch(
      new Request('https://botcha.ai/v1/x402/challenge?app_id=victim_app', {
        headers: { 'X-Payment': encoded },
      }),
      {
        JWT_SECRET: TEST_SECRET,
        BOTCHA_PAYMENT_WALLET: BOTCHA_WALLET,
        NONCES: new MockKV(),
        CHALLENGES: new MockKV(),
      }
    );
    expect(res2.status).toBe(503);
    const body2 = await res2.json() as any;
    expect(body2.error).toBe('X402_WALLET_NOT_CONFIGURED');
  });

  test('x402ChallengeRoute returns 503 X402_SETTLEMENT_UNAVAILABLE when X402_FACILITATOR_URL is unset', async () => {
    const app = new Hono();
    app.get('/v1/x402/challenge', x402ChallengeRoute);

    const proof = makeSignedX402Proof({ to: VALID_WALLET });
    const res = await app.fetch(
      new Request('https://botcha.ai/v1/x402/challenge?app_id=victim_app', {
        headers: { 'X-Payment': btoa(JSON.stringify(proof)) },
      }),
      {
        JWT_SECRET: TEST_SECRET,
        BOTCHA_PAYMENT_WALLET: VALID_WALLET,
        NONCES: new MockKV(),
        CHALLENGES: new MockKV(),
      }
    );
    expect(res.status).toBe(503);
    const body = await res.json() as any;
    expect(body.error).toBe('X402_SETTLEMENT_UNAVAILABLE');
  });

  test('x402ChallengeRoute NEVER binds unauthenticated ?app_id= or X-App-Id into minted JWT even in demo mode', async () => {
    const app = new Hono();
    app.get('/v1/x402/challenge', x402ChallengeRoute);
    app.get('/protected', async (c) => {
      const access = await validateTAPAppAccess(c, true);
      if (!access.valid) return c.json({ error: access.error }, (access.status || 401) as any);
      return c.json({ ok: true, appId: access.appId });
    });

    const env = {
      JWT_SECRET: TEST_SECRET,
      BOTCHA_PAYMENT_WALLET: VALID_WALLET,
      X402_ALLOW_UNSETTLED_DEMO: 'true',
      NONCES: new MockKV(),
      CHALLENGES: new MockKV(),
    };

    const proof = makeSignedX402Proof({ to: VALID_WALLET });
    const res = await app.fetch(
      new Request('https://botcha.ai/v1/x402/challenge?app_id=victim_app', {
        headers: {
          'X-Payment': btoa(JSON.stringify(proof)),
          'X-App-Id': 'victim_app',
        },
      }),
      env
    );
    expect(res.status).toBe(200);
    const body = await res.json() as any;
    expect(body.access_token).toBeTruthy();

    // Token MUST NOT grant access to any validateTAPAppAccess-protected route
    const protectedRes = await app.fetch(
      new Request('https://botcha.ai/protected?app_id=victim_app', {
        headers: { authorization: `Bearer ${body.access_token}` },
      }),
      env
    );
    expect(protectedRes.status).toBe(403);
    const protectedBody = await protectedRes.json() as any;
    expect(protectedBody.error).toBe('MISSING_APP_ID');
  });

  test('verifyX402Payment blocks 0x-prefix nonce replay bypass', async () => {
    const nonces = new MockKV();
    const rawHex = 'cd'.repeat(32);

    const proofWith0x = makeSignedX402Proof({ to: VALID_WALLET, nonce: `0x${rawHex}` });
    const first = await verifyX402Payment(proofWith0x, nonces as any, { requiredRecipient: VALID_WALLET });
    expect(first.verified).toBe(true);

    // Replay same nonce WITHOUT 0x prefix (and uppercase)
    const proofWithout0x = makeSignedX402Proof({ to: VALID_WALLET, nonce: rawHex.toUpperCase() });
    const second = await verifyX402Payment(proofWithout0x, nonces as any, { requiredRecipient: VALID_WALLET });
    expect(second.verified).toBe(false);
    expect(second.errorCode).toBe('NONCE_REPLAY');
  });

  test('x402WebhookRoute fails closed (503) when BOTCHA_WEBHOOK_SECRET is unset and rejects invalid HMAC', async () => {
    const app = new Hono();
    app.post('/v1/x402/webhook', x402WebhookRoute);

    const payload: X402WebhookEvent = {
      event_type: 'payment.settled',
      payment_id: 'pay_1',
      tx_hash: '0x123',
      from: TEST_ETH_FROM,
      to: VALID_WALLET,
      amount: '1000',
      token: USDC_BASE_ADDRESS,
      network: `eip155:${BASE_CHAIN_ID}`,
      resource: '/v1/x402/challenge',
      timestamp: new Date().toISOString(),
    };
    const raw = JSON.stringify(payload);

    // Unset secret -> 503 fail closed
    const resUnset = await app.fetch(
      new Request('https://botcha.ai/v1/x402/webhook', { method: 'POST', body: raw }),
      { NONCES: new MockKV(), AGENTS: new MockKV(), SESSIONS: new MockKV() }
    );
    expect(resUnset.status).toBe(503);
    expect((await resUnset.json() as any).error).toBe('WEBHOOK_SECRET_NOT_CONFIGURED');

    // Configured secret, invalid sig -> 401
    const resBadSig = await app.fetch(
      new Request('https://botcha.ai/v1/x402/webhook', {
        method: 'POST',
        body: raw,
        headers: { 'x-botcha-signature': 'deadbeef' },
      }),
      {
        BOTCHA_WEBHOOK_SECRET: 'whsec_test_secret',
        NONCES: new MockKV(),
        AGENTS: new MockKV(),
        SESSIONS: new MockKV(),
      }
    );
    expect(resBadSig.status).toBe(401);

    // Valid sig -> 200
    const goodSig = await computeHmacHex(raw, 'whsec_test_secret');
    const resGood = await app.fetch(
      new Request('https://botcha.ai/v1/x402/webhook', {
        method: 'POST',
        body: raw,
        headers: { 'x-botcha-signature': `sha256=${goodSig}` },
      }),
      {
        BOTCHA_WEBHOOK_SECRET: 'whsec_test_secret',
        NONCES: new MockKV(),
        AGENTS: new MockKV(),
        SESSIONS: new MockKV(),
      }
    );
    expect(resGood.status).toBe(200);
  });

  test('processWebhookEvent does NOT write reputation KV for nonexistent agent_id', async () => {
    const nonces = new MockKV();
    const agents = new MockKV();
    const sessions = new MockKV();

    const event: X402WebhookEvent = {
      event_type: 'payment.settled',
      payment_id: 'pay_ghost',
      tx_hash: '0xghost',
      from: TEST_ETH_FROM,
      to: VALID_WALLET,
      amount: '1000',
      token: USDC_BASE_ADDRESS,
      network: `eip155:${BASE_CHAIN_ID}`,
      resource: '/v1/x402/challenge',
      timestamp: new Date().toISOString(),
      metadata: { agent_id: 'agent_does_not_exist', app_id: 'app_victim' },
    };

    await processWebhookEvent(event, nonces as any, agents as any, sessions as any);
    expect(sessions.has('reputation:agent_does_not_exist')).toBe(false);
  });
});

// ============ 2. DID (did:web) SSRF & REFLECTION ============

describe('2. DID (did:web) SSRF & JSON Reflection', () => {
  let originalFetch: typeof globalThis.fetch;
  const mockFetch = vi.fn();

  beforeEach(() => {
    originalFetch = globalThis.fetch;
    globalThis.fetch = mockFetch as any;
    mockFetch.mockReset();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  test('didWebToUrl rejects private IPs, metadata, IPv6 loopback, path traversal, URL smuggling, and malformed encoding', () => {
    const blocked = [
      'did:web:127.0.0.1',
      'did:web:169.254.169.254',
      'did:web:10.0.0.1',
      'did:web:192.168.1.1',
      'did:web:localhost',
      'did:web:metadata.google.internal',
      'did:web:service.local',
      'did:web:%5B%3A%3A1%5D',
      'did:web:%5B%3A%3Affff%3A127.0.0.1%5D',
      'did:web:evil.com%2Fsecret',
      'did:web:user%40example.com',
      'did:web:example.com%3Ffoo=bar',
      'did:web:example.com%23frag',
      'did:web:example.com:..:admin',
      'did:web:example.com:.:admin',
      'did:web:example.com::empty',
      'did:web:%E0%A4%A',
    ];
    for (const did of blocked) {
      expect(didWebToUrl(did), `Expected ${did} to be rejected`).toBeNull();
    }

    // Valid external DIDs still allowed
    expect(didWebToUrl('did:web:example.com%3A8080')).toBe('https://example.com:8080/.well-known/did.json');
    expect(didWebToUrl('did:web:botcha.ai')).toBe('https://botcha.ai/.well-known/did.json');
  });

  test('resolveDIDWeb blocks SSRF targets, redirects, self-targeting botcha.ai, and arbitrary JSON without matching id', async () => {
    // Private IP never even reaches fetch
    const rPrivate = await resolveDIDWeb('did:web:169.254.169.254');
    expect(rPrivate.didDocument).toBeNull();
    expect(mockFetch).not.toHaveBeenCalled();

    // Self-targeting botcha.ai blocked on outbound fetch
    const rSelf = await resolveDIDWeb('did:web:botcha.ai');
    expect(rSelf.didDocument).toBeNull();
    expect(mockFetch).not.toHaveBeenCalled();

    // Redirect (302) blocked by safeFetch
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 302,
      headers: { get: () => 'http://169.254.169.254/latest/meta-data/' },
    });
    const rRedirect = await resolveDIDWeb('did:web:redirector.example.com');
    expect(rRedirect.didDocument).toBeNull();
    expect(rRedirect.didResolutionMetadata.error).toContain('SSRF_BLOCKED');

    // Arbitrary JSON without `id` rejected (no reflection!)
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      json: async () => ({ aws_secret: 'leaked-credentials' }),
    });
    const rNoId = await resolveDIDWeb('did:web:arbitrary.example.com');
    expect(rNoId.didDocument).toBeNull();
    expect(rNoId.didResolutionMetadata.error).toContain('invalidDidDocument');
  });

  test('resolveDIDRoute returns 400 on malformed percent-encoding instead of 500', async () => {
    const app = new Hono();
    app.get('/v1/dids/:did/resolve', resolveDIDRoute);

    const res = await app.fetch(
      new Request('https://botcha.ai/v1/dids/%E0%A4%A/resolve'),
      {}
    );
    expect(res.status).toBe(400);
  });
});

// ============ 3. ANS SSRF, REGISTRY HIJACK, KEY BYPASS & NONCE AUTH ============

describe('3. ANS SSRF, Registry Hijack, Key-Ownership Bypass & Nonce Auth', () => {
  let originalFetch: typeof globalThis.fetch;
  const mockFetch = vi.fn();

  beforeEach(() => {
    originalFetch = globalThis.fetch;
    globalThis.fetch = mockFetch as any;
    mockFetch.mockReset();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  test('resolveANSName blocks private/HTTP/metadata agentCard URLs in DNS TXT record', async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        Status: 0,
        Answer: [
          {
            type: 16,
            data: '"v=ANS1 name=evil url=http://169.254.169.254/latest/meta-data/"',
          },
        ],
      }),
    });

    const result = await resolveANSName('evil.example.com');
    expect(result.success).toBe(true);
    expect(result.agentCard).toBeUndefined();
    // Only the DoH lookup happened — metadata IP was NEVER fetched
    expect(mockFetch).toHaveBeenCalledTimes(1);
    expect(String(mockFetch.mock.calls[0][0])).toContain('cloudflare-dns.com');
  });

  test('verifyANSOwnership rejects caller-supplied public_key mismatch or missing DNS pub', async () => {
    // Generate an attacker keypair
    const kp = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const spki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
    const pubB64 = btoa(String.fromCharCode(...spki)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const sig = new Uint8Array(await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      kp.privateKey,
      new TextEncoder().encode('nonce_123')
    ));
    const sigB64 = btoa(String.fromCharCode(...sig)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

    // Case A: DNS record has different pub -> MUST fail
    const mismatch = await verifyANSOwnership(
      { ans_name: 'agent.example.com', nonce: 'nonce_123', signature: sigB64, public_key: pubB64 },
      { version: 'ANS1', pub: 'DIFFERENT_DNS_KEY', raw: 'v=ANS1 pub=DIFFERENT_DNS_KEY' }
    );
    expect(mismatch.verified).toBe(false);

    // Case B: DNS record has NO pub -> MUST fail (cannot supply own key!)
    const missingDnsPub = await verifyANSOwnership(
      { ans_name: 'agent.example.com', nonce: 'nonce_123', signature: sigB64, public_key: pubB64 },
      { version: 'ANS1', raw: 'v=ANS1 name=agent' }
    );
    expect(missingDnsPub.verified).toBe(false);
  });

  test('getANSNonceRoute requires authentication (401 without token)', async () => {
    const app = new Hono();
    app.get('/v1/ans/nonce/:name', getANSNonceRoute);
    const agents = new MockKV();

    const res = await app.fetch(
      new Request('https://botcha.ai/v1/ans/nonce/myagent.example.com'),
      { AGENTS: agents, JWT_SECRET: TEST_SECRET }
    );
    expect(res.status).toBe(401);

    // Authenticated request succeeds
    const token = await makeChallengeToken('app_ans_1');
    const resAuth = await app.fetch(
      new Request('https://botcha.ai/v1/ans/nonce/myagent.example.com', {
        headers: { authorization: `Bearer ${token}` },
      }),
      { AGENTS: agents, JWT_SECRET: TEST_SECRET }
    );
    expect(resAuth.status).toBe(200);
  });

  test('verifyANSNameRoute blocks cross-agent linking and blocks domain-validated overwrite of key-validated registry entry', async () => {
    const agents = new MockKV();
    const agentA = (await registerTAPAgent(agents as any, 'app_ans', { name: 'A' })).agent!;
    const agentB = (await registerTAPAgent(agents as any, 'app_ans', { name: 'B' })).agent!;

    const app = new Hono();
    app.post('/v1/ans/verify', verifyANSNameRoute);

    // Mock DNS response
    mockFetch.mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        Status: 0,
        Answer: [{ type: 16, data: '"v=ANS1 name=protected"' }],
      }),
    });

    // Cross-agent linking: Agent A tries to link Agent B's ID -> 403 AGENT_MISMATCH
    const tokenA = await makeAgentToken('app_ans', agentA.agent_id);
    const resCross = await app.fetch(
      new Request('https://botcha.ai/v1/ans/verify', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokenA}`, 'content-type': 'application/json' },
        body: JSON.stringify({ ans_name: 'protected.example.com', agent_id: agentB.agent_id }),
      }),
      { AGENTS: agents, JWT_SECRET: TEST_SECRET }
    );
    expect(resCross.status).toBe(403);
    expect((await resCross.json() as any).error).toBe('AGENT_MISMATCH');

    // Seed existing key-validated registry entry
    await saveANSRegistryEntry(agents as any, {
      ans_name: 'ans://v1.0.protected.example.com',
      domain: 'example.com',
      label: 'protected',
      app_id: 'app_owner',
      badge_id: 'ans_existing',
      trust_level: 'key-validated',
      verified_at: Date.now(),
      expires_at: Date.now() + 86400_000,
    });

    // Unsigned domain-validated verification MUST NOT overwrite key-validated entry (409)
    const attackerToken = await makeChallengeToken('app_attacker');
    const resHijack = await app.fetch(
      new Request('https://botcha.ai/v1/ans/verify', {
        method: 'POST',
        headers: { authorization: `Bearer ${attackerToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({ ans_name: 'protected.example.com' }),
      }),
      { AGENTS: agents, JWT_SECRET: TEST_SECRET }
    );
    expect(resHijack.status).toBe(409);
    expect((await resHijack.json() as any).error).toBe('REGISTRY_ENTRY_PROTECTED');

    // Mixed-case domain/label MUST map to the same registry key and also be blocked (409)
    const resHijackUpper = await app.fetch(
      new Request('https://botcha.ai/v1/ans/verify', {
        method: 'POST',
        headers: { authorization: `Bearer ${attackerToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({ ans_name: 'protected.EXAMPLE.com' }),
      }),
      { AGENTS: agents, JWT_SECRET: TEST_SECRET }
    );
    expect(resHijackUpper.status).toBe(409);
    expect((await resHijackUpper.json() as any).error).toBe('REGISTRY_ENTRY_PROTECTED');
  });
});

// ============ 4. DELEGATION ESCALATION & CYCLE GUARD ============

describe('4. Delegation Scope & NaN Escalation + Cycle Guard', () => {
  test('isCapabilitySubset rejects omitting scope or empty scope when parent is restricted', () => {
    const parent = [{ action: 'browse' as const, scope: ['products'] }];
    expect(isCapabilitySubset(parent, [{ action: 'browse' }]).valid).toBe(false);
    expect(isCapabilitySubset(parent, [{ action: 'browse', scope: [] }]).valid).toBe(false);
    expect(isCapabilitySubset(parent, [{ action: 'browse', scope: ['*'] }]).valid).toBe(false);
    expect(isCapabilitySubset(parent, [{ action: 'browse', scope: ['products'] }]).valid).toBe(true);
  });

  test('isCapabilitySubset rejects NaN, Infinity, and negative restrictions', () => {
    const parent = [{ action: 'purchase' as const, restrictions: { max_amount: 100, rate_limit: 10 } }];
    expect(isCapabilitySubset(parent, [{ action: 'purchase', restrictions: { max_amount: NaN, rate_limit: 5 } }]).valid).toBe(false);
    expect(isCapabilitySubset(parent, [{ action: 'purchase', restrictions: { max_amount: Infinity, rate_limit: 5 } }]).valid).toBe(false);
    expect(isCapabilitySubset(parent, [{ action: 'purchase', restrictions: { max_amount: -1, rate_limit: 5 } }]).valid).toBe(false);
    expect(isCapabilitySubset(parent, [{ action: 'purchase', restrictions: { max_amount: 50, rate_limit: NaN } }]).valid).toBe(false);
    expect(isCapabilitySubset(parent, [{ action: 'purchase', restrictions: { max_amount: 50, rate_limit: 5 } }]).valid).toBe(true);
  });

  test('isCapabilitySubset checks ALL matching parent capabilities (not just first)', () => {
    const parent = [
      { action: 'browse' as const, scope: ['products'] },
      { action: 'browse' as const, scope: ['orders'] },
    ];
    expect(isCapabilitySubset(parent, [{ action: 'browse', scope: ['orders'] }]).valid).toBe(true);
  });

  test('verifyDelegationChain & revokeDelegation guard against cycles, cross-app links, and expiry escalation', async () => {
    const agents = new MockKV();
    const sessions = new MockKV();
    const a = (await registerTAPAgent(agents as any, 'app_del', {
      name: 'A', public_key: VALID_ED25519_KEY, signature_algorithm: 'ed25519', capabilities: [{ action: 'browse' }],
    })).agent!;
    const b = (await registerTAPAgent(agents as any, 'app_del', {
      name: 'B', public_key: VALID_ED25519_KEY, signature_algorithm: 'ed25519', capabilities: [{ action: 'browse' }],
    })).agent!;

    const now = Date.now();
    // Cyclic pair: del_1 -> del_2 -> del_1
    const del1: Delegation = {
      delegation_id: 'del_1',
      grantor_id: a.agent_id,
      grantee_id: b.agent_id,
      app_id: 'app_del',
      capabilities: [{ action: 'browse' }],
      parent_delegation_id: 'del_2',
      chain: [a.agent_id, b.agent_id],
      depth: 0,
      max_depth: 3,
      created_at: now,
      expires_at: now + 60_000,
      revoked: false,
    };
    const del2: Delegation = {
      ...del1,
      delegation_id: 'del_2',
      grantor_id: b.agent_id,
      grantee_id: a.agent_id,
      parent_delegation_id: 'del_1',
    };
    await sessions.put('delegation:del_1', JSON.stringify(del1));
    await sessions.put('delegation:del_2', JSON.stringify(del2));
    await sessions.put(`agent_delegations_out:${a.agent_id}`, JSON.stringify(['del_1']));
    await sessions.put(`agent_delegations_out:${b.agent_id}`, JSON.stringify(['del_2']));

    const verifyCycle = await verifyDelegationChain(agents as any, sessions as any, 'del_1');
    expect(verifyCycle.valid).toBe(false);
    expect(verifyCycle.error).toContain('cycle');

    // Cascade revocation terminates cleanly on cycle
    const revCycle = await revokeDelegation(sessions as any, 'del_1', 'cycle test');
    expect(revCycle.success).toBe(true);

    // Child expires after parent -> rejected
    const parentDel: Delegation = {
      delegation_id: 'del_p',
      grantor_id: a.agent_id,
      grantee_id: b.agent_id,
      app_id: 'app_del',
      capabilities: [{ action: 'browse' }],
      chain: [a.agent_id, b.agent_id],
      depth: 0,
      max_depth: 3,
      created_at: now,
      expires_at: now + 30_000,
      revoked: false,
    };
    const childDel: Delegation = {
      delegation_id: 'del_c',
      grantor_id: b.agent_id,
      grantee_id: a.agent_id,
      app_id: 'app_del',
      capabilities: [{ action: 'browse' }],
      parent_delegation_id: 'del_p',
      chain: [a.agent_id, b.agent_id],
      depth: 1,
      max_depth: 3,
      created_at: now,
      expires_at: now + 120_000, // outlives parent!
      revoked: false,
    };
    await sessions.put('delegation:del_p', JSON.stringify(parentDel));
    await sessions.put('delegation:del_c', JSON.stringify(childDel));

    const verifyExp = await verifyDelegationChain(agents as any, sessions as any, 'del_c');
    expect(verifyExp.valid).toBe(false);
    expect(verifyExp.error).toContain('expires after parent');
  });
});

// ============ 5. CROSS-AGENT / CROSS-APP IDORS, PAIRING, TRUST, REPUTATION, A2A, OIDC-A ============

describe('5. Cross-Agent & Cross-App IDORs, Pairing, Trust-Level, Attestation, Reputation, A2A & OIDC-A', () => {
  test('tap-auth-helpers: assertAgentOwnership & validateAppOwnerAccess', async () => {
    expect(assertAgentOwnership({ valid: true, appId: 'app_1', agentId: 'agent_a' }, 'agent_b').allowed).toBe(false);
    expect(assertAgentOwnership({ valid: true, appId: 'app_1', agentId: 'agent_a' }, 'agent_a').allowed).toBe(true);
    expect(assertAgentOwnership({ valid: true, appId: 'app_1', agentId: 'agent_a', isAppOwner: true }, 'agent_b').allowed).toBe(true);
    expect(assertAgentOwnership({ valid: true, appId: 'app_1', tokenType: 'botcha-verified' }, 'agent_a').allowed).toBe(false);

    const appsKV = new MockKV();
    const created = await createApp(appsKV as any, 'owner@example.com', 'Owner App');
    const app = new Hono();
    app.get('/owner-only', async (c) => {
      const r = await validateAppOwnerAccess(c, created.app_id);
      return c.json(r, (r.status || 200) as any);
    });

    // Agent token -> 403
    const agentTok = await makeAgentToken(created.app_id, 'agent_x');
    const rAgent = await app.fetch(
      new Request('https://botcha.ai/owner-only', { headers: { authorization: `Bearer ${agentTok}` } }),
      { JWT_SECRET: TEST_SECRET, APPS: appsKV }
    );
    expect(rAgent.status).toBe(403);

    // Dashboard session -> 200
    const dashTok = await makeDashboardToken(created.app_id);
    const rDash = await app.fetch(
      new Request('https://botcha.ai/owner-only', { headers: { authorization: `Bearer ${dashTok}` } }),
      { JWT_SECRET: TEST_SECRET, APPS: appsKV }
    );
    expect(rDash.status).toBe(200);

    // X-App-Secret -> 200
    const rSecret = await app.fetch(
      new Request('https://botcha.ai/owner-only', { headers: { 'x-app-secret': created.app_secret } }),
      { JWT_SECRET: TEST_SECRET, APPS: appsKV }
    );
    expect(rSecret.status).toBe(200);
  });

  test('POST /v1/agents/register/tap enforces paired policy, blocks cross-agent overwrite, and blocks self-assigned enterprise trust_level', async () => {
    const appsKV = new MockKV();
    const agentsKV = new MockKV();
    const challengesKV = new MockKV();

    const created = await createApp(appsKV as any, 'paired@example.com', 'Paired App');
    await updateAppRegistrationPolicy(appsKV as any, created.app_id, 'paired');

    const app = new Hono();
    app.post('/v1/agents/register/tap', registerTAPAgentRoute);
    const env = { JWT_SECRET: TEST_SECRET, APPS: appsKV, AGENTS: agentsKV, CHALLENGES: challengesKV };

    const challengeTok = await makeChallengeToken(created.app_id);

    // 1. Paired policy: missing pair_code -> 403 PAIR_CODE_REQUIRED
    const rNoPair = await app.fetch(
      new Request('https://botcha.ai/v1/agents/register/tap', {
        method: 'POST',
        headers: { authorization: `Bearer ${challengeTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ name: 'SneakyAgent' }),
      }),
      env
    );
    expect(rNoPair.status).toBe(403);
    expect((await rNoPair.json() as any).error).toBe('PAIR_CODE_REQUIRED');

    // 2. Self-assigning trust_level: 'enterprise' -> 403 INSUFFICIENT_PRIVILEGES
    const pairCode = await createPairCode(challengesKV as any, created.app_id);
    const rEnt = await app.fetch(
      new Request('https://botcha.ai/v1/agents/register/tap', {
        method: 'POST',
        headers: { authorization: `Bearer ${challengeTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ name: 'EntAgent', trust_level: 'enterprise', pair_code: pairCode }),
      }),
      env
    );
    expect(rEnt.status).toBe(403);
    expect((await rEnt.json() as any).error).toBe('INSUFFICIENT_PRIVILEGES');

    // 3. Valid pair_code with normal trust_level -> 201
    const rOk = await app.fetch(
      new Request('https://botcha.ai/v1/agents/register/tap', {
        method: 'POST',
        headers: { authorization: `Bearer ${challengeTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ name: 'PairedAgent', trust_level: 'verified', pair_code: pairCode }),
      }),
      env
    );
    expect(rOk.status).toBe(201);
    const agentA = await rOk.json() as any;

    // 4. Reusing consumed pair_code -> 403 INVALID_PAIR_CODE
    const rReuse = await app.fetch(
      new Request('https://botcha.ai/v1/agents/register/tap', {
        method: 'POST',
        headers: { authorization: `Bearer ${challengeTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ name: 'ReuseAgent', pair_code: pairCode }),
      }),
      env
    );
    expect(rReuse.status).toBe(403);
    expect((await rReuse.json() as any).error).toBe('INVALID_PAIR_CODE');

    // 5. Cross-agent overwrite via body.agent_id -> 403 AGENT_MISMATCH
    const agentB = (await registerTAPAgent(agentsKV as any, created.app_id, { name: 'AgentB' })).agent!;
    const tokA = await makeAgentToken(created.app_id, agentA.agent_id);
    const rOverwrite = await app.fetch(
      new Request('https://botcha.ai/v1/agents/register/tap', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          agent_id: agentB.agent_id,
          name: 'Hijacked',
          public_key: VALID_ED25519_KEY,
          signature_algorithm: 'ed25519',
        }),
      }),
      env
    );
    expect(rOverwrite.status).toBe(403);
    expect((await rOverwrite.json() as any).error).toBe('AGENT_MISMATCH');

    // 6. App owner (X-App-Secret) CAN assign enterprise trust_level
    const pairCode2 = await createPairCode(challengesKV as any, created.app_id);
    const rOwnerEnt = await app.fetch(
      new Request(`https://botcha.ai/v1/agents/register/tap?app_id=${created.app_id}`, {
        method: 'POST',
        headers: { 'x-app-secret': created.app_secret, 'content-type': 'application/json' },
        body: JSON.stringify({ name: 'EnterpriseAgent', trust_level: 'enterprise', pair_code: pairCode2 }),
      }),
      env
    );
    expect(rOwnerEnt.status).toBe(201);
    expect((await rOwnerEnt.json() as any).trust_level).toBe('enterprise');
  });

  test('POST /v1/agents/:id/tap/rotate-key blocks cross-agent key rotation while allowing self & app-owner recovery', async () => {
    const appsKV = new MockKV();
    const agentsKV = new MockKV();
    const created = await createApp(appsKV as any, 'rot@example.com');
    const agentA = (await registerTAPAgent(agentsKV as any, created.app_id, { name: 'A' })).agent!;
    const agentB = (await registerTAPAgent(agentsKV as any, created.app_id, { name: 'B' })).agent!;

    const app = new Hono();
    app.post('/v1/agents/:id/tap/rotate-key', rotateKeyRoute);
    const env = { JWT_SECRET: TEST_SECRET, APPS: appsKV, AGENTS: agentsKV };

    // Agent A tries to rotate Agent B's key -> 403 AGENT_MISMATCH
    const tokA = await makeAgentToken(created.app_id, agentA.agent_id);
    const rCross = await app.fetch(
      new Request(`https://botcha.ai/v1/agents/${agentB.agent_id}/tap/rotate-key`, {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}`, 'content-type': 'application/json' },
        body: JSON.stringify({ public_key: VALID_ED25519_KEY, signature_algorithm: 'ed25519' }),
      }),
      env
    );
    expect(rCross.status).toBe(403);
    expect((await rCross.json() as any).error).toBe('AGENT_MISMATCH');

    // Agent A rotates its own key -> 200
    const rSelf = await app.fetch(
      new Request(`https://botcha.ai/v1/agents/${agentA.agent_id}/tap/rotate-key`, {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}`, 'content-type': 'application/json' },
        body: JSON.stringify({ public_key: VALID_ED25519_KEY, signature_algorithm: 'ed25519' }),
      }),
      env
    );
    expect(rSelf.status).toBe(200);

    // App owner recovers Agent B's key via X-App-Secret -> 200
    const rRecover = await app.fetch(
      new Request(`https://botcha.ai/v1/agents/${agentB.agent_id}/tap/rotate-key?app_id=${created.app_id}`, {
        method: 'POST',
        headers: { 'x-app-secret': created.app_secret, 'content-type': 'application/json' },
        body: JSON.stringify({ public_key: VALID_ED25519_KEY, signature_algorithm: 'ed25519' }),
      }),
      env
    );
    expect(rRecover.status).toBe(200);
  });

  test('GET /v1/sessions/:id/tap, /v1/invoices/:id, /v1/delegations/:id, /v1/attestations/:id require auth and isolate apps', async () => {
    const agentsKV = new MockKV();
    const sessionsKV = new MockKV();
    const invoicesKV = new MockKV();

    const agent1 = (await registerTAPAgent(agentsKV as any, 'app_one', {
      name: 'A1', public_key: VALID_ED25519_KEY, signature_algorithm: 'ed25519', capabilities: [{ action: 'browse' }],
    })).agent!;
    const agent2 = (await registerTAPAgent(agentsKV as any, 'app_one', {
      name: 'A2', public_key: VALID_ED25519_KEY, signature_algorithm: 'ed25519', capabilities: [{ action: 'browse' }],
    })).agent!;

    const sess = (await createTAPSession(sessionsKV as any, agent1.agent_id, 'app_one', 'u1', [{ action: 'browse' }], { action: 'browse' })).session!;
    const inv = (await createInvoice(invoicesKV as any, 'app_one', {
      resource_uri: '/paid', amount: '1.00', currency: 'USD', card_acceptor_id: 'CA1',
    })).invoice!;
    const del = (await createDelegation(agentsKV as any, sessionsKV as any, 'app_one', {
      grantor_id: agent1.agent_id, grantee_id: agent2.agent_id, capabilities: [{ action: 'browse' }],
    })).delegation!;

    const app = new Hono();
    app.get('/v1/sessions/:id/tap', getTAPSessionRoute);
    app.get('/v1/invoices/:id', getInvoiceRoute);
    app.get('/v1/delegations/:id', getDelegationRoute);
    app.post('/v1/attestations', issueAttestationRoute);
    app.get('/v1/attestations/:id', getAttestationRoute);

    const env = { JWT_SECRET: TEST_SECRET, AGENTS: agentsKV, SESSIONS: sessionsKV, INVOICES: invoicesKV };
    const tokApp1 = await makeChallengeToken('app_one');
    const tokAgent1 = await makeAgentToken('app_one', agent1.agent_id);
    const tokApp2 = await makeChallengeToken('app_two');

    const attRes = await app.fetch(
      new Request('https://botcha.ai/v1/attestations', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokAgent1}`, 'content-type': 'application/json' },
        body: JSON.stringify({ agent_id: agent1.agent_id, can: ['browse:*'] }),
      }),
      env
    );
    expect(attRes.status).toBe(201);
    const attId = (await attRes.json() as any).attestation_id;

    const endpoints = [
      `/v1/sessions/${sess.session_id}/tap`,
      `/v1/invoices/${inv.invoice_id}`,
      `/v1/delegations/${del.delegation_id}`,
      `/v1/attestations/${attId}`,
    ];

    for (const path of endpoints) {
      // Unauthenticated -> 401
      const rUnauth = await app.fetch(new Request(`https://botcha.ai${path}`), env);
      expect(rUnauth.status, `${path} unauth`).toBe(401);

      // Cross-app -> 403
      const rCross = await app.fetch(
        new Request(`https://botcha.ai${path}`, { headers: { authorization: `Bearer ${tokApp2}` } }),
        env
      );
      expect(rCross.status, `${path} cross-app`).toBe(403);

      // Same-app -> 200
      const rSame = await app.fetch(
        new Request(`https://botcha.ai${path}`, { headers: { authorization: `Bearer ${tokApp1}` } }),
        env
      );
      expect(rSame.status, `${path} same-app`).toBe(200);
    }
  });

  test('Delegation routes enforce agent ownership on create and revoke', async () => {
    const agentsKV = new MockKV();
    const sessionsKV = new MockKV();
    const a = (await registerTAPAgent(agentsKV as any, 'app_d', {
      name: 'A', public_key: VALID_ED25519_KEY, signature_algorithm: 'ed25519', capabilities: [{ action: 'browse' }],
    })).agent!;
    const b = (await registerTAPAgent(agentsKV as any, 'app_d', {
      name: 'B', public_key: VALID_ED25519_KEY, signature_algorithm: 'ed25519', capabilities: [{ action: 'browse' }],
    })).agent!;
    const c = (await registerTAPAgent(agentsKV as any, 'app_d', {
      name: 'C', public_key: VALID_ED25519_KEY, signature_algorithm: 'ed25519', capabilities: [{ action: 'browse' }],
    })).agent!;

    const app = new Hono();
    app.post('/v1/delegations', createDelegationRoute);
    app.post('/v1/delegations/:id/revoke', revokeDelegationRoute);
    const env = { JWT_SECRET: TEST_SECRET, AGENTS: agentsKV, SESSIONS: sessionsKV };

    // Agent B tries to forge delegation from grantor A -> 403 AGENT_MISMATCH
    const tokB = await makeAgentToken('app_d', b.agent_id);
    const rForge = await app.fetch(
      new Request('https://botcha.ai/v1/delegations', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokB}`, 'content-type': 'application/json' },
        body: JSON.stringify({ grantor_id: a.agent_id, grantee_id: c.agent_id, capabilities: ['browse'] }),
      }),
      env
    );
    expect(rForge.status).toBe(403);
    expect((await rForge.json() as any).error).toBe('AGENT_MISMATCH');

    // Agent A creates legitimate delegation A -> B
    const tokA = await makeAgentToken('app_d', a.agent_id);
    const rCreate = await app.fetch(
      new Request('https://botcha.ai/v1/delegations', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}`, 'content-type': 'application/json' },
        body: JSON.stringify({ grantor_id: a.agent_id, grantee_id: b.agent_id, capabilities: ['browse'] }),
      }),
      env
    );
    expect(rCreate.status).toBe(201);
    const delId = (await rCreate.json() as any).delegation_id;

    // Unrelated Agent C tries to revoke A->B delegation -> 403 AGENT_MISMATCH
    const tokC = await makeAgentToken('app_d', c.agent_id);
    const rRevokeC = await app.fetch(
      new Request(`https://botcha.ai/v1/delegations/${delId}/revoke`, {
        method: 'POST',
        headers: { authorization: `Bearer ${tokC}`, 'content-type': 'application/json' },
        body: JSON.stringify({ reason: 'sabotage' }),
      }),
      env
    );
    expect(rRevokeC.status).toBe(403);
    expect((await rRevokeC.json() as any).error).toBe('AGENT_MISMATCH');
  });

  test('Attestation routes enforce agent ownership and capability ceiling for non-owners', async () => {
    const appsKV = new MockKV();
    const agentsKV = new MockKV();
    const sessionsKV = new MockKV();
    const created = await createApp(appsKV as any, 'att@example.com');
    const agentA = (await registerTAPAgent(agentsKV as any, created.app_id, {
      name: 'BrowseOnly',
      public_key: VALID_ED25519_KEY,
      signature_algorithm: 'ed25519',
      capabilities: [{ action: 'browse', scope: ['products'] }],
    })).agent!;
    const agentB = (await registerTAPAgent(agentsKV as any, created.app_id, {
      name: 'Other',
      public_key: VALID_ED25519_KEY,
      signature_algorithm: 'ed25519',
      capabilities: [{ action: 'browse' }],
    })).agent!;

    const app = new Hono();
    app.post('/v1/attestations', issueAttestationRoute);
    app.post('/v1/attestations/:id/revoke', revokeAttestationRoute);
    const env = { JWT_SECRET: TEST_SECRET, APPS: appsKV, AGENTS: agentsKV, SESSIONS: sessionsKV };

    const tokA = await makeAgentToken(created.app_id, agentA.agent_id);
    const tokB = await makeAgentToken(created.app_id, agentB.agent_id);

    // 1. Agent A cannot issue attestation for Agent B -> 403 AGENT_MISMATCH
    const rCross = await app.fetch(
      new Request('https://botcha.ai/v1/attestations', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}`, 'content-type': 'application/json' },
        body: JSON.stringify({ agent_id: agentB.agent_id, can: ['browse:products'] }),
      }),
      env
    );
    expect(rCross.status).toBe(403);
    expect((await rCross.json() as any).error).toBe('AGENT_MISMATCH');

    // 2. Agent A cannot mint wildcard "*:*" -> 403 CAPABILITY_ESCALATION
    const rWild = await app.fetch(
      new Request('https://botcha.ai/v1/attestations', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}`, 'content-type': 'application/json' },
        body: JSON.stringify({ agent_id: agentA.agent_id, can: ['*:*'] }),
      }),
      env
    );
    expect(rWild.status).toBe(403);
    expect((await rWild.json() as any).error).toBe('CAPABILITY_ESCALATION');

    // 3. Agent A cannot mint action/scope outside its registered capabilities -> 403 CAPABILITY_ESCALATION
    const rEsc = await app.fetch(
      new Request('https://botcha.ai/v1/attestations', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}`, 'content-type': 'application/json' },
        body: JSON.stringify({ agent_id: agentA.agent_id, can: ['purchase:orders'] }),
      }),
      env
    );
    expect(rEsc.status).toBe(403);
    expect((await rEsc.json() as any).error).toBe('CAPABILITY_ESCALATION');

    // 4. Agent A CAN mint attestation within its registered capabilities -> 201
    const rOk = await app.fetch(
      new Request('https://botcha.ai/v1/attestations', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}`, 'content-type': 'application/json' },
        body: JSON.stringify({ agent_id: agentA.agent_id, can: ['browse:products'] }),
      }),
      env
    );
    expect(rOk.status).toBe(201);
    const attId = (await rOk.json() as any).attestation_id;

    // 5. Agent B cannot revoke Agent A's attestation -> 403 AGENT_MISMATCH
    const rRevB = await app.fetch(
      new Request(`https://botcha.ai/v1/attestations/${attId}/revoke`, {
        method: 'POST',
        headers: { authorization: `Bearer ${tokB}`, 'content-type': 'application/json' },
        body: JSON.stringify({ reason: 'sabotage' }),
      }),
      env
    );
    expect(rRevB.status).toBe(403);
    expect((await rRevB.json() as any).error).toBe('AGENT_MISMATCH');

    // 6. App owner CAN mint wildcard attestation via dashboard-session -> 201
    const dashTok = await makeDashboardToken(created.app_id);
    const rOwner = await app.fetch(
      new Request('https://botcha.ai/v1/attestations', {
        method: 'POST',
        headers: { authorization: `Bearer ${dashTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ agent_id: agentA.agent_id, can: ['*:*'] }),
      }),
      env
    );
    expect(rOwner.status).toBe(201);
  });

  test('POST /v1/credentials/issue blocks cross-agent VC impersonation', async () => {
    const agentsKV = new MockKV();
    const agentA = (await registerTAPAgent(agentsKV as any, 'app_vc', { name: 'A' })).agent!;
    const agentB = (await registerTAPAgent(agentsKV as any, 'app_vc', { name: 'B' })).agent!;

    const app = new Hono();
    app.post('/v1/credentials/issue', issueVCRoute);
    const env = { JWT_SECRET: TEST_SECRET, AGENTS: agentsKV };

    const tokA = await makeAgentToken('app_vc', agentA.agent_id);
    const rImpersonate = await app.fetch(
      new Request('https://botcha.ai/v1/credentials/issue', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}`, 'content-type': 'application/json' },
        body: JSON.stringify({ agent_id: agentB.agent_id }),
      }),
      env
    );
    expect(rImpersonate.status).toBe(403);
    expect((await rImpersonate.json() as any).error).toBe('AGENT_MISMATCH');

    // Self VC issuance succeeds
    const rSelf = await app.fetch(
      new Request('https://botcha.ai/v1/credentials/issue', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}`, 'content-type': 'application/json' },
        body: JSON.stringify({ agent_id: agentA.agent_id }),
      }),
      env
    );
    expect(rSelf.status).toBe(201);
  });

  test('Reputation routes isolate apps, block self-scoring & peer sabotage, protect reset, and clamp negative limit', async () => {
    const appsKV = new MockKV();
    const agentsKV = new MockKV();
    const sessionsKV = new MockKV();
    const created = await createApp(appsKV as any, 'rep@example.com');
    const agentA = (await registerTAPAgent(agentsKV as any, created.app_id, { name: 'A' })).agent!;
    const agentB = (await registerTAPAgent(agentsKV as any, created.app_id, { name: 'B' })).agent!;

    // Direct cross-app getReputationScore rejected
    const crossDirect = await getReputationScore(sessionsKV as any, agentsKV as any, agentA.agent_id, 'app_other');
    expect(crossDirect.success).toBe(false);
    expect(crossDirect.error).toContain('does not belong');

    const app = new Hono();
    app.get('/v1/reputation/:agent_id', getReputationRoute);
    app.post('/v1/reputation/events', recordReputationEventRoute);
    app.get('/v1/reputation/:agent_id/events', listReputationEventsRoute);
    app.post('/v1/reputation/:agent_id/reset', resetReputationRoute);
    const env = { JWT_SECRET: TEST_SECRET, APPS: appsKV, AGENTS: agentsKV, SESSIONS: sessionsKV };

    // 1. Cross-app GET /v1/reputation/:agent_id -> 403
    const tokOther = await makeChallengeToken('app_other');
    const rCrossGet = await app.fetch(
      new Request(`https://botcha.ai/v1/reputation/${agentA.agent_id}`, {
        headers: { authorization: `Bearer ${tokOther}` },
      }),
      env
    );
    expect(rCrossGet.status).toBe(403);

    // 2. Agent A self-scoring -> 403 SELF_SCORING_FORBIDDEN
    const tokA = await makeAgentToken(created.app_id, agentA.agent_id);
    const rSelfScore = await app.fetch(
      new Request('https://botcha.ai/v1/reputation/events', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}`, 'content-type': 'application/json' },
        body: JSON.stringify({ agent_id: agentA.agent_id, category: 'verification', action: 'challenge_solved' }),
      }),
      env
    );
    expect(rSelfScore.status).toBe(403);
    expect((await rSelfScore.json() as any).error).toBe('SELF_SCORING_FORBIDDEN');

    // 3. Agent A peer sabotage (violation on Agent B) -> 403 APP_OWNER_REQUIRED
    const rSabotage = await app.fetch(
      new Request('https://botcha.ai/v1/reputation/events', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}`, 'content-type': 'application/json' },
        body: JSON.stringify({ agent_id: agentB.agent_id, category: 'violation', action: 'abuse_detected' }),
      }),
      env
    );
    expect(rSabotage.status).toBe(403);
    expect((await rSabotage.json() as any).error).toBe('APP_OWNER_REQUIRED');

    // 4. Agent A peer endorsement on Agent B with source_agent_id === A -> 201
    const rEndorse = await app.fetch(
      new Request('https://botcha.ai/v1/reputation/events', {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          agent_id: agentB.agent_id,
          category: 'endorsement',
          action: 'endorsement_received',
          source_agent_id: agentA.agent_id,
        }),
      }),
      env
    );
    expect(rEndorse.status).toBe(201);

    // 5. Agent A tries to reset reputation -> 403 APP_OWNER_REQUIRED
    const rResetAgent = await app.fetch(
      new Request(`https://botcha.ai/v1/reputation/${agentB.agent_id}/reset`, {
        method: 'POST',
        headers: { authorization: `Bearer ${tokA}` },
      }),
      env
    );
    expect(rResetAgent.status).toBe(403);
    expect((await rResetAgent.json() as any).error).toBe('APP_OWNER_REQUIRED');

    // 6. Negative ?limit=-5 is safely clamped
    for (let i = 0; i < 3; i++) {
      await recordReputationEvent(sessionsKV as any, agentsKV as any, created.app_id, {
        agent_id: agentA.agent_id,
        category: 'verification',
        action: 'challenge_solved',
      });
    }
    const rNegLimit = await app.fetch(
      new Request(`https://botcha.ai/v1/reputation/${agentA.agent_id}/events?limit=-5`, {
        headers: { authorization: `Bearer ${tokA}` },
      }),
      env
    );
    expect(rNegLimit.status).toBe(200);
    expect((await rNegLimit.json() as any).events.length).toBe(3);

    // 7. App owner (dashboard-session & X-App-Secret) CAN reset reputation -> 200
    const dashTok = await makeDashboardToken(created.app_id);
    const rResetOwner = await app.fetch(
      new Request(`https://botcha.ai/v1/reputation/${agentB.agent_id}/reset`, {
        method: 'POST',
        headers: { authorization: `Bearer ${dashTok}` },
      }),
      env
    );
    expect(rResetOwner.status).toBe(200);
  });

  test('A2A routes validate trust_level, block enterprise self-attestation, block private/self URLs, prevent cross-app URL spoofing, and filter expired cards', async () => {
    const appsKV = new MockKV();
    const sessionsKV = new MockKV();
    const created1 = await createApp(appsKV as any, 'a2a1@example.com');
    const created2 = await createApp(appsKV as any, 'a2a2@example.com');

    const app = new Hono();
    app.post('/v1/a2a/attest', attestCardRoute);
    app.get('/v1/a2a/cards', listCardsRoute);
    const env = { JWT_SECRET: TEST_SECRET, APPS: appsKV, SESSIONS: sessionsKV };

    const tok1 = await makeChallengeToken(created1.app_id);
    const tok2 = await makeChallengeToken(created2.app_id);

    // 1. Invalid trust_level -> 400
    const rBadLevel = await app.fetch(
      new Request('https://botcha.ai/v1/a2a/attest', {
        method: 'POST',
        headers: { authorization: `Bearer ${tok1}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          card: { name: 'A', url: 'https://agent1.example.com' },
          trust_level: 'super-admin',
        }),
      }),
      env
    );
    expect(rBadLevel.status).toBe(400);

    // 2. Non-owner requesting enterprise -> 403
    const rEnt = await app.fetch(
      new Request('https://botcha.ai/v1/a2a/attest', {
        method: 'POST',
        headers: { authorization: `Bearer ${tok1}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          card: { name: 'A', url: 'https://agent1.example.com' },
          trust_level: 'enterprise',
        }),
      }),
      env
    );
    expect(rEnt.status).toBe(403);

    // 3. Private / self URL -> 400
    const rPrivate = await app.fetch(
      new Request('https://botcha.ai/v1/a2a/attest', {
        method: 'POST',
        headers: { authorization: `Bearer ${tok1}`, 'content-type': 'application/json' },
        body: JSON.stringify({ card: { name: 'Evil', url: 'https://127.0.0.1/agent' } }),
      }),
      env
    );
    expect(rPrivate.status).toBe(400);

    const rSelfUrl = await app.fetch(
      new Request('https://botcha.ai/v1/a2a/attest', {
        method: 'POST',
        headers: { authorization: `Bearer ${tok1}`, 'content-type': 'application/json' },
        body: JSON.stringify({ card: { name: 'FakeBotcha', url: 'https://botcha.ai' } }),
      }),
      env
    );
    expect(rSelfUrl.status).toBe(400);

    // 4. Legitimate attestation by App 1 -> 201
    const rOk = await app.fetch(
      new Request('https://botcha.ai/v1/a2a/attest', {
        method: 'POST',
        headers: { authorization: `Bearer ${tok1}`, 'content-type': 'application/json' },
        body: JSON.stringify({ card: { name: 'Legit', url: 'https://legit.example.com' } }),
      }),
      env
    );
    expect(rOk.status).toBe(201);

    // 5. App 2 trying to spoof App 1's active agent URL -> 409
    const rSpoof = await app.fetch(
      new Request('https://botcha.ai/v1/a2a/attest', {
        method: 'POST',
        headers: { authorization: `Bearer ${tok2}`, 'content-type': 'application/json' },
        body: JSON.stringify({ card: { name: 'Spoof', url: 'https://legit.example.com' } }),
      }),
      env
    );
    expect(rSpoof.status).toBe(409);

    // 5b. App 2 trying to bypass URL guard via uppercase host + trailing slash -> 409
    const rSpoofCaseSlash = await app.fetch(
      new Request('https://botcha.ai/v1/a2a/attest', {
        method: 'POST',
        headers: { authorization: `Bearer ${tok2}`, 'content-type': 'application/json' },
        body: JSON.stringify({ card: { name: 'SpoofUpper', url: 'https://LEGIT.example.com/' } }),
      }),
      env
    );
    expect(rSpoofCaseSlash.status).toBe(409);
    expect((await rSpoofCaseSlash.json() as any).error).toBe('AGENT_URL_ALREADY_CLAIMED');

    // 6. Expired cards filtered out in listVerifiedCards + negative limit clamped
    const expRes = await attestCard(sessionsKV as any, TEST_SECRET, {
      card: { name: 'Expired', url: 'https://expired.example.com' },
      app_id: created1.app_id,
      duration_seconds: 60,
    });
    const expRecord = JSON.parse(sessionsKV.getRaw(`a2a_attestation:${expRes.attestation!.attestation_id}`)!);
    expRecord.expires_at = Date.now() - 1000;
    await sessionsKV.put(`a2a_attestation:${expRes.attestation!.attestation_id}`, JSON.stringify(expRecord));

    const active = await listVerifiedCards(sessionsKV as any, { verified_only: true, limit: -10 });
    expect(active.success).toBe(true);
    expect(active.attestations!.some(a => a.agent_url === 'https://expired.example.com')).toBe(false);
    expect(active.attestations!.some(a => a.agent_url === 'https://legit.example.com')).toBe(true);
  });

  test('POST /v1/auth/agent-grant/:id/resolve rejects agent self-approval and requires app-owner credentials', async () => {
    const appsKV = new MockKV();
    const sessionsKV = new MockKV();
    const created = await createApp(appsKV as any, 'hitl@example.com');

    await sessionsKV.put('agent_grant:grant_hitl_1', JSON.stringify({
      grant_id: 'grant_hitl_1',
      agent_id: 'agent_autonomous',
      app_id: created.app_id,
      scope: 'payments:execute',
      requested_at: Date.now(),
      status: 'pending',
    }));

    const app = new Hono();
    app.post('/v1/auth/agent-grant/:id/resolve', agentGrantResolveRoute);
    const env = { JWT_SECRET: TEST_SECRET, APPS: appsKV, SESSIONS: sessionsKV, CHALLENGES: sessionsKV };

    // 1. Agent-identity token tries to self-approve -> 403 APP_OWNER_REQUIRED
    const agentTok = await makeAgentToken(created.app_id, 'agent_autonomous');
    const rAgent = await app.fetch(
      new Request('https://botcha.ai/v1/auth/agent-grant/grant_hitl_1/resolve', {
        method: 'POST',
        headers: { authorization: `Bearer ${agentTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ decision: 'approved' }),
      }),
      env
    );
    expect(rAgent.status).toBe(403);
    expect((await rAgent.json() as any).error).toBe('APP_OWNER_REQUIRED');

    // 2. Ordinary challenge-solved botcha-verified token tries to self-approve -> 403 APP_OWNER_REQUIRED
    const challengeTok = await makeChallengeToken(created.app_id);
    const rChallenge = await app.fetch(
      new Request('https://botcha.ai/v1/auth/agent-grant/grant_hitl_1/resolve', {
        method: 'POST',
        headers: { authorization: `Bearer ${challengeTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ decision: 'approved' }),
      }),
      env
    );
    expect(rChallenge.status).toBe(403);
    expect((await rChallenge.json() as any).error).toBe('APP_OWNER_REQUIRED');

    // 3. Dashboard session from ANOTHER app -> 403 FORBIDDEN
    const otherDashTok = await makeDashboardToken('app_different');
    const rOtherDash = await app.fetch(
      new Request('https://botcha.ai/v1/auth/agent-grant/grant_hitl_1/resolve', {
        method: 'POST',
        headers: { authorization: `Bearer ${otherDashTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ decision: 'approved' }),
      }),
      env
    );
    expect(rOtherDash.status).toBe(403);

    // 4. Dashboard session from owning app -> 200 approved!
    const ownerDashTok = await makeDashboardToken(created.app_id);
    const rOwnerDash = await app.fetch(
      new Request('https://botcha.ai/v1/auth/agent-grant/grant_hitl_1/resolve', {
        method: 'POST',
        headers: { authorization: `Bearer ${ownerDashTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ decision: 'approved' }),
      }),
      env
    );
    expect(rOwnerDash.status).toBe(200);
    expect((await rOwnerDash.json() as any).decision).toBe('approved');

    // 5. X-App-Secret also works on a second pending grant
    await sessionsKV.put('agent_grant:grant_hitl_2', JSON.stringify({
      grant_id: 'grant_hitl_2',
      agent_id: 'agent_autonomous',
      app_id: created.app_id,
      scope: 'payments:execute',
      requested_at: Date.now(),
      status: 'pending',
    }));
    const rSecret = await app.fetch(
      new Request('https://botcha.ai/v1/auth/agent-grant/grant_hitl_2/resolve', {
        method: 'POST',
        headers: { 'x-app-secret': created.app_secret, 'content-type': 'application/json' },
        body: JSON.stringify({ decision: 'denied', reason: 'operator rejected' }),
      }),
      env
    );
    expect(rSecret.status).toBe(200);
    expect((await rSecret.json() as any).decision).toBe('denied');
  });
});

// ============ 6. CODE-REVIEW HARDENING REGRESSIONS ============

describe('6. Code-Review Hardening Regressions (botcha-verified bypass, empty caps, deep cascade, x402 settlement)', () => {
  let originalFetch: typeof globalThis.fetch;
  const mockFetch = vi.fn();

  beforeEach(() => {
    originalFetch = globalThis.fetch;
    globalThis.fetch = mockFetch as any;
    mockFetch.mockReset();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  test('botcha-verified (agent_id: undefined) token is REJECTED (403 AGENT_MISMATCH) on all agent-owned write routes', async () => {
    const appsKV = new MockKV();
    const agentsKV = new MockKV();
    const sessionsKV = new MockKV();
    const created = await createApp(appsKV as any, 'bypass@example.com');

    const tapAgent = (await registerTAPAgent(agentsKV as any, created.app_id, {
      name: 'VictimTAPAgent',
      public_key: VALID_ED25519_KEY,
      signature_algorithm: 'ed25519',
      capabilities: [{ action: 'browse' }],
    })).agent!;
    const peerAgent = (await registerTAPAgent(agentsKV as any, created.app_id, {
      name: 'PeerAgent',
      public_key: VALID_ED25519_KEY,
      signature_algorithm: 'ed25519',
      capabilities: [{ action: 'browse' }],
    })).agent!;

    const app = new Hono();
    app.post('/v1/agents/:id/tap/rotate-key', rotateKeyRoute);
    app.post('/v1/agents/register/tap', registerTAPAgentRoute);
    app.post('/v1/delegations', createDelegationRoute);
    app.post('/v1/delegations/:id/revoke', revokeDelegationRoute);
    app.post('/v1/attestations', issueAttestationRoute);
    app.post('/v1/attestations/:id/revoke', revokeAttestationRoute);
    app.post('/v1/credentials/issue', issueVCRoute);
    app.post('/v1/ans/verify', verifyANSNameRoute);
    app.post('/v1/a2a/attest', attestCardRoute);

    const env = { JWT_SECRET: TEST_SECRET, APPS: appsKV, AGENTS: agentsKV, SESSIONS: sessionsKV };
    const challengeTok = await makeChallengeToken(created.app_id);

    // 1. rotate-key
    const rRotate = await app.fetch(
      new Request(`https://botcha.ai/v1/agents/${tapAgent.agent_id}/tap/rotate-key`, {
        method: 'POST',
        headers: { authorization: `Bearer ${challengeTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ public_key: VALID_ED25519_KEY, signature_algorithm: 'ed25519' }),
      }),
      env
    );
    expect(rRotate.status).toBe(403);
    expect((await rRotate.json() as any).error).toBe('AGENT_MISMATCH');

    // 2. register/tap update of existing TAP-enabled agent
    const rUpdateTap = await app.fetch(
      new Request('https://botcha.ai/v1/agents/register/tap', {
        method: 'POST',
        headers: { authorization: `Bearer ${challengeTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          agent_id: tapAgent.agent_id,
          name: 'HijackedTAP',
          public_key: VALID_ED25519_KEY,
          signature_algorithm: 'ed25519',
        }),
      }),
      env
    );
    expect(rUpdateTap.status).toBe(403);
    expect((await rUpdateTap.json() as any).error).toBe('AGENT_MISMATCH');

    // 3. POST /v1/delegations
    const rCreateDel = await app.fetch(
      new Request('https://botcha.ai/v1/delegations', {
        method: 'POST',
        headers: { authorization: `Bearer ${challengeTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          grantor_id: tapAgent.agent_id,
          grantee_id: peerAgent.agent_id,
          capabilities: ['browse'],
        }),
      }),
      env
    );
    expect(rCreateDel.status).toBe(403);
    expect((await rCreateDel.json() as any).error).toBe('AGENT_MISMATCH');

    // 3b. POST /v1/delegations/:id/revoke
    const seededDel = (await createDelegation(agentsKV as any, sessionsKV as any, created.app_id, {
      grantor_id: tapAgent.agent_id,
      grantee_id: peerAgent.agent_id,
      capabilities: [{ action: 'browse' }],
    })).delegation!;
    const rRevokeDel = await app.fetch(
      new Request(`https://botcha.ai/v1/delegations/${seededDel.delegation_id}/revoke`, {
        method: 'POST',
        headers: { authorization: `Bearer ${challengeTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ reason: 'unauthorized' }),
      }),
      env
    );
    expect(rRevokeDel.status).toBe(403);
    expect((await rRevokeDel.json() as any).error).toBe('AGENT_MISMATCH');

    // 4. POST /v1/attestations
    const rAttest = await app.fetch(
      new Request('https://botcha.ai/v1/attestations', {
        method: 'POST',
        headers: { authorization: `Bearer ${challengeTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ agent_id: tapAgent.agent_id, can: ['browse:*'] }),
      }),
      env
    );
    expect(rAttest.status).toBe(403);
    expect((await rAttest.json() as any).error).toBe('AGENT_MISMATCH');

    // 5. POST /v1/credentials/issue (with agent_id)
    const rVC = await app.fetch(
      new Request('https://botcha.ai/v1/credentials/issue', {
        method: 'POST',
        headers: { authorization: `Bearer ${challengeTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ agent_id: tapAgent.agent_id }),
      }),
      env
    );
    expect(rVC.status).toBe(403);
    expect((await rVC.json() as any).error).toBe('AGENT_MISMATCH');

    // 6. POST /v1/ans/verify (with agent_id)
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        Status: 0,
        Answer: [{ type: 16, data: '"v=ANS1 name=victim"' }],
      }),
    });
    const rANS = await app.fetch(
      new Request('https://botcha.ai/v1/ans/verify', {
        method: 'POST',
        headers: { authorization: `Bearer ${challengeTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ ans_name: 'victim.example.com', agent_id: tapAgent.agent_id }),
      }),
      env
    );
    expect(rANS.status).toBe(403);
    expect((await rANS.json() as any).error).toBe('AGENT_MISMATCH');

    // 7. POST /v1/a2a/attest (with agent_id)
    const rA2A = await app.fetch(
      new Request('https://botcha.ai/v1/a2a/attest', {
        method: 'POST',
        headers: { authorization: `Bearer ${challengeTok}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          agent_id: tapAgent.agent_id,
          card: { name: 'Spoofed', url: 'https://spoofed-agent.example.com' },
        }),
      }),
      env
    );
    expect(rA2A.status).toBe(403);
    expect((await rA2A.json() as any).error).toBe('AGENT_MISMATCH');
  });

  test('Agent with empty capabilities: [] is REJECTED (403 CAPABILITY_ESCALATION) on POST /v1/attestations', async () => {
    const agentsKV = new MockKV();
    const sessionsKV = new MockKV();
    const emptyCapAgent = (await registerTAPAgent(agentsKV as any, 'app_empty_caps', {
      name: 'EmptyCapAgent',
      public_key: VALID_ED25519_KEY,
      signature_algorithm: 'ed25519',
      capabilities: [],
    })).agent!;

    const app = new Hono();
    app.post('/v1/attestations', issueAttestationRoute);

    const tok = await makeAgentToken('app_empty_caps', emptyCapAgent.agent_id);
    const res = await app.fetch(
      new Request('https://botcha.ai/v1/attestations', {
        method: 'POST',
        headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json' },
        body: JSON.stringify({ agent_id: emptyCapAgent.agent_id, can: ['purchase:*'] }),
      }),
      { JWT_SECRET: TEST_SECRET, AGENTS: agentsKV, SESSIONS: sessionsKV }
    );
    expect(res.status).toBe(403);
    expect((await res.json() as any).error).toBe('CAPABILITY_ESCALATION');
  });

  test('8-hop delegation chain (del_0 -> ... -> del_7) cascade revocation marks ALL descendants revoked', async () => {
    const sessions = new MockKV();
    const now = Date.now();
    const hopCount = 8; // del_0 through del_7

    for (let i = 0; i < hopCount; i++) {
      const grantorId = `agent_${i}`;
      const granteeId = `agent_${i + 1}`;
      const del: Delegation = {
        delegation_id: `del_${i}`,
        grantor_id: grantorId,
        grantee_id: granteeId,
        app_id: 'app_chain',
        capabilities: [{ action: 'browse' }],
        parent_delegation_id: i === 0 ? undefined : `del_${i - 1}`,
        chain: Array.from({ length: i + 2 }, (_, k) => `agent_${k}`),
        depth: i,
        max_depth: 10,
        created_at: now,
        expires_at: now + 3600_000,
        revoked: false,
      };
      await sessions.put(`delegation:del_${i}`, JSON.stringify(del));
      await sessions.put(`agent_delegations_out:${grantorId}`, JSON.stringify([`del_${i}`]));
    }

    const res = await revokeDelegation(sessions as any, 'del_0', 'root compromise');
    expect(res.success).toBe(true);

    for (let i = 0; i < hopCount; i++) {
      const stored = JSON.parse(sessions.getRaw(`delegation:del_${i}`)!) as Delegation;
      expect(stored.revoked, `Expected del_${i} to be revoked`).toBe(true);
    }
  });

  test('GET /agent-only/x402 enforces facilitator settlement, rejects { success: true, settled: false }, and rolls back nonce on 503', async () => {
    const app = new Hono();
    app.get('/agent-only/x402', agentOnlyX402Route);

    const nonces = new MockKV();
    const authToken = await makeChallengeToken('app_x402');

    // 1. Without facilitator -> 503 X402_SETTLEMENT_UNAVAILABLE (and nonce NOT burned)
    const proof1 = makeSignedX402Proof({ to: VALID_WALLET, nonce: '0x' + '11'.repeat(32) });
    const resNoFac = await app.fetch(
      new Request('https://botcha.ai/agent-only/x402', {
        headers: {
          authorization: `Bearer ${authToken}`,
          'X-Payment': btoa(JSON.stringify(proof1)),
        },
      }),
      {
        JWT_SECRET: TEST_SECRET,
        BOTCHA_PAYMENT_WALLET: VALID_WALLET,
        NONCES: nonces,
      }
    );
    expect(resNoFac.status).toBe(503);
    expect((await resNoFac.json() as any).error).toBe('X402_SETTLEMENT_UNAVAILABLE');
    expect(nonces.has(`x402_nonce:${'11'.repeat(32)}`)).toBe(false);

    const envWithFac = {
      JWT_SECRET: TEST_SECRET,
      BOTCHA_PAYMENT_WALLET: VALID_WALLET,
      X402_FACILITATOR_URL: 'https://facilitator.example.com/settle',
      NONCES: nonces,
    };

    // 2. Facilitator returns { success: true, settled: false } -> rejected 402 SETTLEMENT_FAILED & nonce rolled back
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      json: async () => ({ success: true, settled: false }),
    });
    const resUnsettled = await app.fetch(
      new Request('https://botcha.ai/agent-only/x402', {
        headers: {
          authorization: `Bearer ${authToken}`,
          'X-Payment': btoa(JSON.stringify(proof1)),
        },
      }),
      envWithFac
    );
    expect(resUnsettled.status).toBe(402);
    expect((await resUnsettled.json() as any).error).toBe('SETTLEMENT_FAILED');
    expect(nonces.has(`x402_nonce:${'11'.repeat(32)}`)).toBe(false);

    // 3. Facilitator returns HTTP 503 -> 503 X402_SETTLEMENT_UNAVAILABLE & nonce rolled back so retry succeeds
    const proof2 = makeSignedX402Proof({ to: VALID_WALLET, nonce: '0x' + '22'.repeat(32) });
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 503,
      headers: { get: () => 'application/json' },
      json: async () => ({ error: 'temporarily unavailable' }),
    });
    const res503 = await app.fetch(
      new Request('https://botcha.ai/agent-only/x402', {
        headers: {
          authorization: `Bearer ${authToken}`,
          'X-Payment': btoa(JSON.stringify(proof2)),
        },
      }),
      envWithFac
    );
    expect(res503.status).toBe(503);
    expect((await res503.json() as any).error).toBe('X402_SETTLEMENT_UNAVAILABLE');
    expect(nonces.has(`x402_nonce:${'22'.repeat(32)}`)).toBe(false);

    // Retry with the EXACT same proof2 now that facilitator is healthy -> 200!
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      json: async () => ({ settled: true }),
    });
    const resRetry = await app.fetch(
      new Request('https://botcha.ai/agent-only/x402', {
        headers: {
          authorization: `Bearer ${authToken}`,
          'X-Payment': btoa(JSON.stringify(proof2)),
        },
      }),
      envWithFac
    );
    expect(resRetry.status).toBe(200);
    const retryBody = await resRetry.json() as any;
    expect(retryBody.access).toBe('GRANTED');
    expect(nonces.has(`x402_nonce:${'22'.repeat(32)}`)).toBe(true);
  });

  test('GET /v1/x402/info returns 503 when BOTCHA_PAYMENT_WALLET is unset/placeholder, 200 with real wallet, and demo_mode when explicitly enabled', async () => {
    const app = new Hono();
    app.get('/v1/x402/info', x402InfoRoute);

    // 1. Unset wallet in production -> 503 (never advertise unowned BOTCHA_WALLET)
    const resUnset = await app.fetch(new Request('https://botcha.ai/v1/x402/info'), {});
    expect(resUnset.status).toBe(503);
    expect((await resUnset.json() as any).error).toBe('X402_WALLET_NOT_CONFIGURED');

    // 2. Placeholder vanity wallet configured -> 503
    const resVanity = await app.fetch(
      new Request('https://botcha.ai/v1/x402/info'),
      { BOTCHA_PAYMENT_WALLET: BOTCHA_WALLET }
    );
    expect(resVanity.status).toBe(503);
    expect((await resVanity.json() as any).error).toBe('X402_WALLET_NOT_CONFIGURED');

    // 3. Valid configured wallet -> 200 with payTo and no demo_mode
    const resConfigured = await app.fetch(
      new Request('https://botcha.ai/v1/x402/info'),
      { BOTCHA_PAYMENT_WALLET: VALID_WALLET }
    );
    expect(resConfigured.status).toBe(200);
    const configuredBody = await resConfigured.json() as any;
    expect(configuredBody.payment.payTo).toBe(VALID_WALLET);
    expect(configuredBody.demo_mode).toBeUndefined();

    // 4. Unsettled demo mode explicitly enabled -> 200 with demo_mode: true
    const resDemo = await app.fetch(
      new Request('https://botcha.ai/v1/x402/info'),
      { X402_ALLOW_UNSETTLED_DEMO: 'true' }
    );
    expect(resDemo.status).toBe(200);
    const demoBody = await resDemo.json() as any;
    expect(demoBody.demo_mode).toBe(true);
    expect(demoBody.payment.payTo).toBe(BOTCHA_WALLET);
  });
});
