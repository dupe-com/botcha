import { describe, test, expect, vi } from 'vitest';
import crypto from 'crypto';
import type { Request, Response, NextFunction } from 'express';
import {
  tapEnhancedVerify,
  tapVerifyModes,
} from '../../../src/middleware/tap-enhanced-verify.js';
import { generateSpeedChallenge } from '../../../src/challenges/speed.js';
import type { TAPAgent } from '../../../packages/cloudflare-workers/src/tap-agents.js';

function createMockKV(initial: Record<string, string> = {}) {
  const store = new Map<string, string>(Object.entries(initial));
  return {
    get: vi.fn(async (key: string) => store.get(key) ?? null),
    put: vi.fn(async (key: string, value: string) => {
      store.set(key, value);
    }),
    delete: vi.fn(async (key: string) => {
      store.delete(key);
    }),
  };
}

function createExpressMocks(headers: Record<string, string> = {}, path = '/api/protected', method = 'GET') {
  const req = {
    method,
    path,
    headers: { host: 'api.example.com', ...headers },
    body: undefined,
    ip: '127.0.0.1',
    socket: { remoteAddress: '127.0.0.1' },
  } as unknown as Request;

  const responseHeaders: Record<string, string> = {};
  const res = {
    status: vi.fn().mockReturnThis(),
    json: vi.fn().mockReturnThis(),
    header: vi.fn((k: string, v: string) => {
      responseHeaders[k] = v;
      return res;
    }),
    _headers: responseHeaders,
  } as unknown as Response & { _headers: Record<string, string> };

  const next = vi.fn() as NextFunction;

  return { req, res, next };
}

function createSolvedSpeedChallengeHeaders(): Record<string, string> {
  const challenge = generateSpeedChallenge();
  const answers = challenge.challenges.map((c) =>
    crypto.createHash('sha256').update(c.num.toString()).digest('hex').substring(0, 8)
  );
  return {
    'x-botcha-challenge-id': challenge.id,
    'x-botcha-answers': JSON.stringify(answers),
  };
}

async function createEd25519AgentAndSignedHeaders(options: {
  agentId?: string;
  capabilities?: TAPAgent['capabilities'];
  issuer?: string;
  path?: string;
  method?: string;
  intent?: Record<string, unknown>;
} = {}) {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify']
  );

  const spki = await crypto.subtle.exportKey('spki', keyPair.publicKey);
  const spkiB64 = Buffer.from(spki).toString('base64');
  const publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${spkiB64}\n-----END PUBLIC KEY-----`;

  const agentId = options.agentId ?? 'agent_test_ed25519';
  const path = options.path ?? '/api/protected';
  const method = options.method ?? 'GET';
  const created = Math.floor(Date.now() / 1000);
  const expires = created + 300;
  const nonce = crypto.randomUUID();
  const keyId = 'key-ed25519-1';

  const sigParams = `sig1=("@method" "@path");created=${created};keyid="${keyId}";alg="ed25519";expires=${expires};nonce="${nonce}"`;
  const signatureBase = [
    `"@method": ${method.toUpperCase()}`,
    `"@path": ${path}`,
    `"@signature-params": ${sigParams}`,
  ].join('\n');

  const sigBytes = await crypto.subtle.sign(
    { name: 'Ed25519' },
    keyPair.privateKey,
    new TextEncoder().encode(signatureBase)
  );
  const sigB64 = Buffer.from(sigBytes).toString('base64');

  const agent: TAPAgent = {
    agent_id: agentId,
    app_id: 'app_test',
    name: 'Test Ed25519 Agent',
    created_at: Date.now(),
    public_key: publicKeyPem,
    signature_algorithm: 'ed25519',
    tap_enabled: true,
    capabilities: options.capabilities ?? [{ action: 'browse', scope: ['*'] }],
    issuer: options.issuer,
  };

  const headers: Record<string, string> = {
    'x-tap-agent-id': agentId,
    'x-tap-intent': JSON.stringify(options.intent ?? { action: 'browse', resource: 'products' }),
    'signature-input': sigParams,
    'signature': `sig1=:${sigB64}:`,
  };

  return { agent, headers };
}

describe('tapEnhancedVerify middleware security', () => {
  describe('strict() mode', () => {
    test('rejects challenge-only requests even with a valid solved speed challenge', async () => {
      const agentsKV = createMockKV();
      const middleware = tapVerifyModes.strict({ agentsKV, auditLogging: false });

      const challengeHeaders = createSolvedSpeedChallengeHeaders();
      const { req, res, next } = createExpressMocks(challengeHeaders);

      await middleware(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(403);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({
          success: false,
          details: 'TAP authentication required',
        })
      );
    });

    test('rejects signature-only requests without computational challenge in strict mode', async () => {
      const { agent, headers } = await createEd25519AgentAndSignedHeaders({
        issuer: 'anthropic.com',
      });
      const agentsKV = createMockKV({ [`agent:${agent.agent_id}`]: JSON.stringify(agent) });
      const middleware = tapVerifyModes.strict({ agentsKV, auditLogging: false });

      const { req, res, next } = createExpressMocks(headers);
      await middleware(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(403);
    });

    test('accepts full TAP requests (valid cryptographic signature + valid speed challenge)', async () => {
      const { agent, headers } = await createEd25519AgentAndSignedHeaders({
        issuer: 'anthropic.com',
      });
      const agentsKV = createMockKV({ [`agent:${agent.agent_id}`]: JSON.stringify(agent) });
      const middleware = tapVerifyModes.strict({ agentsKV, auditLogging: false });

      const challengeHeaders = createSolvedSpeedChallengeHeaders();
      const { req, res, next } = createExpressMocks({ ...headers, ...challengeHeaders });

      await middleware(req, res, next);

      expect(next).toHaveBeenCalledOnce();
      expect(res.status).not.toHaveBeenCalled();
    });
  });

  describe('signatureOnly() mode and allowChallenge: false', () => {
    test('signatureOnly() rejects challenge-only requests even with a valid solved speed challenge', async () => {
      const agentsKV = createMockKV();
      const middleware = tapVerifyModes.signatureOnly({ agentsKV });

      const challengeHeaders = createSolvedSpeedChallengeHeaders();
      const { req, res, next } = createExpressMocks(challengeHeaders);

      await middleware(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(403);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({
          success: false,
          details: 'Challenge-only verification is not allowed',
        })
      );
    });

    test('allowChallenge: false rejects challenge-only requests', async () => {
      const agentsKV = createMockKV();
      const middleware = tapEnhancedVerify({ allowChallenge: false, agentsKV });

      const challengeHeaders = createSolvedSpeedChallengeHeaders();
      const { req, res, next } = createExpressMocks(challengeHeaders);

      await middleware(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(403);
    });

    test('signatureOnly() accepts valid cryptographic TAP signature without challenge', async () => {
      const { agent, headers } = await createEd25519AgentAndSignedHeaders({
        issuer: 'openai.com',
      });
      const agentsKV = createMockKV({ [`agent:${agent.agent_id}`]: JSON.stringify(agent) });
      const middleware = tapVerifyModes.signatureOnly({ agentsKV });

      const { req, res, next } = createExpressMocks(headers);
      await middleware(req, res, next);

      expect(next).toHaveBeenCalledOnce();
      expect(res.status).not.toHaveBeenCalled();
    });
  });

  describe('requireTAP: true', () => {
    test('rejects challenge-only requests when requireTAP is true', async () => {
      const agentsKV = createMockKV();
      const middleware = tapEnhancedVerify({ requireTAP: true, allowChallenge: false, agentsKV });

      const challengeHeaders = createSolvedSpeedChallengeHeaders();
      const { req, res, next } = createExpressMocks(challengeHeaders);

      await middleware(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(403);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({
          details: 'TAP authentication required',
        })
      );
    });

    test('accepts signature-only TAP request when requireTAP is true and allowChallenge is false', async () => {
      const { agent, headers } = await createEd25519AgentAndSignedHeaders({
        issuer: 'openclaw.ai',
      });
      const agentsKV = createMockKV({ [`agent:${agent.agent_id}`]: JSON.stringify(agent) });
      const middleware = tapEnhancedVerify({ requireTAP: true, allowChallenge: false, agentsKV });

      const { req, res, next } = createExpressMocks(headers);
      await middleware(req, res, next);

      expect(next).toHaveBeenCalledOnce();
    });
  });

  describe('Enterprise policy enforcement', () => {
    test('enforces requireCapabilities and rejects agents missing required capabilities', async () => {
      const { agent, headers } = await createEd25519AgentAndSignedHeaders({
        capabilities: [{ action: 'browse' }],
        issuer: 'anthropic.com',
      });
      const agentsKV = createMockKV({ [`agent:${agent.agent_id}`]: JSON.stringify(agent) });
      const middleware = tapVerifyModes.signatureOnly({
        agentsKV,
        requireCapabilities: ['browse', 'purchase'],
      });

      const { req, res, next } = createExpressMocks(headers);
      await middleware(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(403);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({
          details: expect.stringContaining('purchase'),
        })
      );
    });

    test('accepts agents holding all required capabilities', async () => {
      const { agent, headers } = await createEd25519AgentAndSignedHeaders({
        capabilities: [{ action: 'browse' }, { action: 'purchase' }],
        issuer: 'anthropic.com',
      });
      const agentsKV = createMockKV({ [`agent:${agent.agent_id}`]: JSON.stringify(agent) });
      const middleware = tapVerifyModes.signatureOnly({
        agentsKV,
        requireCapabilities: ['browse', 'purchase'],
      });

      const { req, res, next } = createExpressMocks(headers);
      await middleware(req, res, next);

      expect(next).toHaveBeenCalledOnce();
    });

    test('enforces signatureAlgorithms allowlist and rejects disallowed algorithms', async () => {
      const { agent, headers } = await createEd25519AgentAndSignedHeaders({
        issuer: 'anthropic.com',
      });
      const agentsKV = createMockKV({ [`agent:${agent.agent_id}`]: JSON.stringify(agent) });
      const middleware = tapVerifyModes.signatureOnly({
        agentsKV,
        signatureAlgorithms: ['ecdsa-p256-sha256'],
      });

      const { req, res, next } = createExpressMocks(headers);
      await middleware(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(403);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({
          details: expect.stringContaining('not allowed'),
        })
      );
    });

    test('enforces trustedIssuers and rejects agents from untrusted or missing issuers', async () => {
      const { agent: untrustedAgent, headers: untrustedHeaders } =
        await createEd25519AgentAndSignedHeaders({
          agentId: 'agent_untrusted',
          issuer: 'evil.com',
        });
      const { agent: missingIssuerAgent, headers: missingIssuerHeaders } =
        await createEd25519AgentAndSignedHeaders({
          agentId: 'agent_no_issuer',
          issuer: undefined,
        });

      const agentsKV = createMockKV({
        [`agent:${untrustedAgent.agent_id}`]: JSON.stringify(untrustedAgent),
        [`agent:${missingIssuerAgent.agent_id}`]: JSON.stringify(missingIssuerAgent),
      });
      const middleware = tapVerifyModes.signatureOnly({
        agentsKV,
        trustedIssuers: ['anthropic.com'],
      });

      const call1 = createExpressMocks(untrustedHeaders);
      await middleware(call1.req, call1.res, call1.next);
      expect(call1.next).not.toHaveBeenCalled();
      expect(call1.res.status).toHaveBeenCalledWith(403);

      const call2 = createExpressMocks(missingIssuerHeaders);
      await middleware(call2.req, call2.res, call2.next);
      expect(call2.next).not.toHaveBeenCalled();
      expect(call2.res.status).toHaveBeenCalledWith(403);
    });

    test('rejects issuerless agent attempting to spoof trustedIssuers via x-tap-intent.issuer', async () => {
      const { agent, headers } = await createEd25519AgentAndSignedHeaders({
        agentId: 'agent_no_issuer_spoof',
        issuer: undefined,
        intent: { action: 'browse', resource: 'products', issuer: 'anthropic.com' },
      });
      const agentsKV = createMockKV({
        [`agent:${agent.agent_id}`]: JSON.stringify(agent),
      });
      const middleware = tapVerifyModes.signatureOnly({
        agentsKV,
        trustedIssuers: ['anthropic.com'],
      });

      const { req, res, next } = createExpressMocks(headers);
      await middleware(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(403);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({
          success: false,
          details: 'Agent issuer is required when trustedIssuers is configured',
        })
      );
    });
  });
});
