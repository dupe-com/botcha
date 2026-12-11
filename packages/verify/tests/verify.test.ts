/**
 * Tests for core BOTCHA token verification
 */

import { describe, it, expect, beforeAll, vi } from 'vitest';
import { SignJWT, generateKeyPair, exportJWK, createLocalJWKSet } from 'jose';
import type { JSONWebKeySet } from 'jose';

let mockJwksSet: JSONWebKeySet | null = null;

vi.mock('jose', async (importOriginal) => {
  const actual = await importOriginal<typeof import('jose')>();
  return {
    ...actual,
    createRemoteJWKSet: vi.fn((url: URL, options?: any) => {
      if (mockJwksSet) {
        return actual.createLocalJWKSet(mockJwksSet);
      }
      return actual.createRemoteJWKSet(url, options);
    }),
  };
});

import { verifyBotchaToken, extractBearerToken } from '../src/index.js';
import type { BotchaVerifyOptions } from '../src/types.js';

const TEST_SECRET = 'test-secret-key-min-32-chars-long-for-hs256';
const TEST_AUDIENCE = 'https://api.example.com';
const TEST_CLIENT_IP = '192.168.1.1';

/**
 * Helper to create test tokens using jose
 */
async function createTestToken(
  payload: Record<string, any>,
  secret: string = TEST_SECRET,
  expiresIn: string = '5m'
): Promise<string> {
  const encoder = new TextEncoder();
  const secretKey = encoder.encode(secret);

  const jwt = new SignJWT(payload)
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime(expiresIn);

  if (payload.sub) {
    jwt.setSubject(payload.sub);
  }

  return await jwt.sign(secretKey);
}

describe('verifyBotchaToken', () => {
  describe('Valid tokens', () => {
    it('should verify a valid token with all required claims', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'token-id-123',
        solveTime: 1500,
      });

      const result = await verifyBotchaToken(token, {
        secret: TEST_SECRET,
      });

      expect(result.valid).toBe(true);
      expect(result.payload).toBeDefined();
      expect(result.payload?.sub).toBe('challenge-123');
      expect(result.payload?.type).toBe('botcha-verified');
      expect(result.payload?.jti).toBe('token-id-123');
      expect(result.payload?.solveTime).toBe(1500);
      expect(result.error).toBeUndefined();
    });

    it('should verify token with audience claim', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'token-id-123',
        solveTime: 1500,
        aud: TEST_AUDIENCE,
      });

      const result = await verifyBotchaToken(token, {
        secret: TEST_SECRET,
        audience: TEST_AUDIENCE,
      });

      expect(result.valid).toBe(true);
      expect(result.payload?.aud).toBe(TEST_AUDIENCE);
    });

    it('should verify token with client IP claim', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'token-id-123',
        solveTime: 1500,
        client_ip: TEST_CLIENT_IP,
      });

      const result = await verifyBotchaToken(
        token,
        {
          secret: TEST_SECRET,
          requireIp: true,
        },
        TEST_CLIENT_IP
      );

      expect(result.valid).toBe(true);
      expect(result.payload?.client_ip).toBe(TEST_CLIENT_IP);
    });

    it('should verify token without optional checks', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'token-id-123',
        solveTime: 1500,
        aud: TEST_AUDIENCE,
        client_ip: TEST_CLIENT_IP,
      });

      // Don't require audience or IP check
      const result = await verifyBotchaToken(token, {
        secret: TEST_SECRET,
      });

      expect(result.valid).toBe(true);
      expect(result.payload?.aud).toBe(TEST_AUDIENCE);
      expect(result.payload?.client_ip).toBe(TEST_CLIENT_IP);
    });
  });

  describe('Invalid tokens', () => {
    it('should reject token with wrong type', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-refresh', // Wrong type
        jti: 'token-id-123',
        solveTime: 1500,
      });

      const result = await verifyBotchaToken(token, {
        secret: TEST_SECRET,
      });

      expect(result.valid).toBe(false);
      expect(result.error).toContain('Invalid token type');
    });

    it('should reject expired token', async () => {
      const token = await createTestToken(
        {
          sub: 'challenge-123',
          type: 'botcha-verified',
          jti: 'token-id-123',
          solveTime: 1500,
        },
        TEST_SECRET,
        '0s' // Expired immediately
      );

      // Wait a bit to ensure it's expired
      await new Promise((resolve) => setTimeout(resolve, 100));

      const result = await verifyBotchaToken(token, {
        secret: TEST_SECRET,
      });

      expect(result.valid).toBe(false);
      expect(result.error).toBeDefined();
    });

    it('should reject token with wrong signature', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'token-id-123',
        solveTime: 1500,
      });

      const result = await verifyBotchaToken(token, {
        secret: 'wrong-secret-key', // Different secret
      });

      expect(result.valid).toBe(false);
      expect(result.error).toBeDefined();
    });

    it('should reject malformed token', async () => {
      const result = await verifyBotchaToken('not-a-jwt-token', {
        secret: TEST_SECRET,
      });

      expect(result.valid).toBe(false);
      expect(result.error).toBeDefined();
    });

    it('should reject token with wrong audience', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'token-id-123',
        solveTime: 1500,
        aud: 'https://different.example.com',
      });

      const result = await verifyBotchaToken(token, {
        secret: TEST_SECRET,
        audience: TEST_AUDIENCE,
      });

      expect(result.valid).toBe(false);
      expect(result.error).toContain('Invalid audience claim');
    });

    it('should reject token missing audience when required', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'token-id-123',
        solveTime: 1500,
        // No aud claim
      });

      const result = await verifyBotchaToken(token, {
        secret: TEST_SECRET,
        audience: TEST_AUDIENCE,
      });

      expect(result.valid).toBe(false);
      expect(result.error).toContain('Invalid audience claim');
    });

    it('should reject token with wrong client IP', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'token-id-123',
        solveTime: 1500,
        client_ip: '10.0.0.1',
      });

      const result = await verifyBotchaToken(
        token,
        {
          secret: TEST_SECRET,
          requireIp: true,
        },
        TEST_CLIENT_IP // Different IP
      );

      expect(result.valid).toBe(false);
      expect(result.error).toContain('Client IP mismatch');
    });

    it('should reject token missing client IP when required', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'token-id-123',
        solveTime: 1500,
        // No client_ip claim
      });

      const result = await verifyBotchaToken(
        token,
        {
          secret: TEST_SECRET,
          requireIp: true,
        },
        TEST_CLIENT_IP
      );

      expect(result.valid).toBe(false);
      expect(result.error).toContain('Client IP mismatch');
    });
  });

  describe('Token revocation', () => {
    it('should reject revoked token', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'revoked-token-id',
        solveTime: 1500,
      });

      const result = await verifyBotchaToken(token, {
        secret: TEST_SECRET,
        checkRevocation: async (jti) => {
          return jti === 'revoked-token-id';
        },
      });

      expect(result.valid).toBe(false);
      expect(result.error).toContain('revoked');
    });

    it('should accept non-revoked token', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'active-token-id',
        solveTime: 1500,
      });

      const result = await verifyBotchaToken(token, {
        secret: TEST_SECRET,
        checkRevocation: async (jti) => {
          return jti === 'revoked-token-id'; // Different JTI
        },
      });

      expect(result.valid).toBe(true);
    });

    it('should fail-open if revocation check throws error', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'token-id-123',
        solveTime: 1500,
      });

      // Mock console.error to suppress error output in tests
      const consoleError = console.error;
      console.error = () => {};

      const result = await verifyBotchaToken(token, {
        secret: TEST_SECRET,
        checkRevocation: async () => {
          throw new Error('Revocation service unavailable');
        },
      });

      console.error = consoleError;

      // Should succeed despite revocation check failure (fail-open)
      expect(result.valid).toBe(true);
    });
  });

  describe('Security regressions (JWKS, dual-mode iss, requireIp, array aud)', () => {
    let es256PrivateKey: Awaited<ReturnType<typeof generateKeyPair>>['privateKey'];
    let jwksPayload: { keys: any[] };

    beforeAll(async () => {
      const pair = await generateKeyPair('ES256');
      es256PrivateKey = pair.privateKey;
      const publicJwk = await exportJWK(pair.publicKey);
      publicJwk.kid = 'botcha-test-key-1';
      publicJwk.alg = 'ES256';
      publicJwk.use = 'sig';
      jwksPayload = { keys: [publicJwk] };
    });

    async function createES256Token(
      payload: Record<string, any>,
      expiresIn: string = '5m'
    ): Promise<string> {
      const jwt = new SignJWT(payload)
        .setProtectedHeader({ alg: 'ES256', kid: 'botcha-test-key-1' })
        .setIssuedAt()
        .setExpirationTime(expiresIn);

      if (payload.sub) {
        jwt.setSubject(payload.sub);
      }

      return await jwt.sign(es256PrivateKey);
    }

    function enableMockJwks() {
      mockJwksSet = jwksPayload;
      return () => {
        mockJwksSet = null;
      };
    }

    it('should verify valid ES256 token via JWKS-only mode with iss=botcha.ai', async () => {
      const restore = enableMockJwks();
      try {
        const token = await createES256Token({
          sub: 'challenge-es256',
          iss: 'botcha.ai',
          type: 'botcha-verified',
          jti: 'jti-es256-1',
          solveTime: 120,
        });

        const result = await verifyBotchaToken(token, {
          jwksUrl: 'https://jwks-only-test.botcha.ai/.well-known/jwks',
        });

        expect(result.valid).toBe(true);
        expect(result.payload?.sub).toBe('challenge-es256');
      } finally {
        restore();
      }
    });

    it('should enforce iss=botcha.ai in dual-mode (jwksUrl + secret)', async () => {
      const restore = enableMockJwks();
      try {
        const wrongIssToken = await createES256Token({
          sub: 'challenge-dual-bad-iss',
          iss: 'evil.example',
          type: 'botcha-verified',
          jti: 'jti-dual-1',
          solveTime: 100,
        });

        const missingIssToken = await createES256Token({
          sub: 'challenge-dual-no-iss',
          type: 'botcha-verified',
          jti: 'jti-dual-2',
          solveTime: 100,
        });

        const res1 = await verifyBotchaToken(wrongIssToken, {
          jwksUrl: 'https://dual-mode-test.botcha.ai/.well-known/jwks',
          secret: TEST_SECRET,
        });
        expect(res1.valid).toBe(false);
        expect(res1.error).toContain('Invalid issuer claim');

        const res2 = await verifyBotchaToken(missingIssToken, {
          jwksUrl: 'https://dual-mode-test.botcha.ai/.well-known/jwks',
          secret: TEST_SECRET,
        });
        expect(res2.valid).toBe(false);
        expect(res2.error).toContain('Invalid issuer claim');

        const validIssToken = await createES256Token({
          sub: 'challenge-dual-good-iss',
          iss: 'botcha.ai',
          type: 'botcha-verified',
          jti: 'jti-dual-3',
          solveTime: 100,
        });
        const res3 = await verifyBotchaToken(validIssToken, {
          jwksUrl: 'https://dual-mode-test.botcha.ai/.well-known/jwks',
          secret: TEST_SECRET,
        });
        expect(res3.valid).toBe(true);
      } finally {
        restore();
      }
    });

    it('should reject HS256 tokens in JWKS-only mode', async () => {
      const restore = enableMockJwks();
      try {
        const hsToken = await createTestToken({
          sub: 'challenge-hs256',
          iss: 'botcha.ai',
          type: 'botcha-verified',
          jti: 'jti-hs-1',
          solveTime: 100,
        });

        const result = await verifyBotchaToken(hsToken, {
          jwksUrl: 'https://hs256-reject-test.botcha.ai/.well-known/jwks',
        });

        expect(result.valid).toBe(false);
      } finally {
        restore();
      }
    });

    it('should reject non-HTTPS jwksUrl for non-localhost hosts', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'jti-http',
        solveTime: 100,
      });

      const result = await verifyBotchaToken(token, {
        jwksUrl: 'http://botcha.ai/.well-known/jwks',
      });

      expect(result.valid).toBe(false);
      expect(result.error).toContain('https://');
    });

    it('should reject loopback, private, link-local, metadata, IPv6-literal, and credentialed jwksUrl values (SSRF protection)', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'jti-ssrf',
        solveTime: 100,
      });

      const unsafeUrls = [
        'http://localhost/.well-known/jwks',
        'https://localhost/.well-known/jwks',
        'https://sub.localhost/.well-known/jwks',
        'https://127.0.0.1/.well-known/jwks',
        'https://127.0.0.2/.well-known/jwks',
        'https://10.0.0.1/.well-known/jwks',
        'https://172.16.0.1/.well-known/jwks',
        'https://192.168.1.1/.well-known/jwks',
        'https://169.254.169.254/latest/meta-data/',
        'https://metadata.google.internal/computeMetadata/v1/',
        'https://intranet/.well-known/jwks',
        'https://[::1]/.well-known/jwks',
        'https://[::ffff:127.0.0.1]/.well-known/jwks',
        'https://[fe80::1]/.well-known/jwks',
        'https://user:pass@botcha.ai/.well-known/jwks',
      ];

      for (const jwksUrl of unsafeUrls) {
        const jwksOnly = await verifyBotchaToken(token, { jwksUrl });
        expect(jwksOnly.valid, `Expected jwksUrl ${jwksUrl} to be rejected`).toBe(false);
        expect(jwksOnly.error).toContain('Invalid jwksUrl:');

        // Dual-mode must also fail fast rather than silently ignoring an unsafe jwksUrl
        const dualMode = await verifyBotchaToken(token, {
          jwksUrl,
          secret: TEST_SECRET,
        });
        expect(dualMode.valid, `Expected dual-mode jwksUrl ${jwksUrl} to be rejected`).toBe(false);
        expect(dualMode.error).toContain('Invalid jwksUrl:');
      }
    });

    it('should fail closed when requireIp is true and client IP is missing or empty', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'jti-ip-1',
        solveTime: 1500,
        client_ip: TEST_CLIENT_IP,
      });

      const missingIp = await verifyBotchaToken(token, {
        secret: TEST_SECRET,
        requireIp: true,
      });
      expect(missingIp.valid).toBe(false);
      expect(missingIp.error).toBe('Client IP required for IP binding verification');

      const emptyIp = await verifyBotchaToken(
        token,
        {
          secret: TEST_SECRET,
          requireIp: true,
        },
        ''
      );
      expect(emptyIp.valid).toBe(false);
      expect(emptyIp.error).toBe('Client IP required for IP binding verification');

      const whitespaceIp = await verifyBotchaToken(
        token,
        {
          secret: TEST_SECRET,
          requireIp: true,
        },
        '   '
      );
      expect(whitespaceIp.valid).toBe(false);
      expect(whitespaceIp.error).toBe('Client IP required for IP binding verification');
    });

    it('should support RFC 7519 array aud claims', async () => {
      const token = await createTestToken({
        sub: 'challenge-123',
        type: 'botcha-verified',
        jti: 'jti-aud-array',
        solveTime: 1500,
        aud: ['https://other.example.com', TEST_AUDIENCE],
      });

      const validResult = await verifyBotchaToken(token, {
        secret: TEST_SECRET,
        audience: TEST_AUDIENCE,
      });
      expect(validResult.valid).toBe(true);

      const mismatchResult = await verifyBotchaToken(token, {
        secret: TEST_SECRET,
        audience: 'https://unlisted.example.com',
      });
      expect(mismatchResult.valid).toBe(false);
      expect(mismatchResult.error).toContain('Invalid audience claim');
    });
  });
});

describe('extractBearerToken', () => {
  it('should extract token from valid Bearer header', () => {
    const token = extractBearerToken('Bearer abc123');
    expect(token).toBe('abc123');
  });

  it('should extract token with case-insensitive Bearer', () => {
    const token = extractBearerToken('bearer abc123');
    expect(token).toBe('abc123');
  });

  it('should extract token with mixed case', () => {
    const token = extractBearerToken('BeArEr abc123');
    expect(token).toBe('abc123');
  });

  it('should handle JWT format tokens', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
    const token = extractBearerToken(`Bearer ${jwt}`);
    expect(token).toBe(jwt);
  });

  it('should return null for missing header', () => {
    const token = extractBearerToken(undefined);
    expect(token).toBeNull();
  });

  it('should return null for empty header', () => {
    const token = extractBearerToken('');
    expect(token).toBeNull();
  });

  it('should return null for non-Bearer header', () => {
    const token = extractBearerToken('Basic abc123');
    expect(token).toBeNull();
  });

  it('should return null for malformed Bearer header', () => {
    const token = extractBearerToken('Bearer');
    expect(token).toBeNull();
  });

  it('should handle whitespace after Bearer', () => {
    const token = extractBearerToken('Bearer   abc123');
    expect(token).toBe('abc123'); // Regex captures token after whitespace
  });
});
