import { describe, test, expect, vi } from 'vitest';
import { isTrustedProvider, TRUSTED_PROVIDERS, verifyWebBotAuth } from '../../../src/utils/signature.js';

describe('Signature Utils', () => {
  describe('isTrustedProvider', () => {
    test('returns true for anthropic.com URLs', () => {
      expect(isTrustedProvider('https://api.anthropic.com/agents/123')).toBe(true);
      expect(isTrustedProvider('https://anthropic.com/directory')).toBe(true);
    });

    test('returns true for openai.com URLs', () => {
      expect(isTrustedProvider('https://api.openai.com/agents/456')).toBe(true);
      expect(isTrustedProvider('https://openai.com/directory')).toBe(true);
    });

    test('returns false for untrusted domain', () => {
      expect(isTrustedProvider('https://evil.com/fake-agent')).toBe(false);
      expect(isTrustedProvider('https://example.com/fake-directory')).toBe(false);
      expect(isTrustedProvider('https://notanthropic.net/phishing')).toBe(false);
    });

    test('rejects domain-suffix bypass attempts like evilopenai.com', () => {
      expect(isTrustedProvider('https://evilopenai.com/directory')).toBe(false);
      expect(isTrustedProvider('https://myanthropic.com/directory')).toBe(false);
      expect(isTrustedProvider('https://fake-openclaw.ai/directory')).toBe(false);
      expect(isTrustedProvider('https://sub.openai.com/directory')).toBe(true);
    });

    test('rejects non-HTTPS URLs even for trusted hostnames', () => {
      expect(isTrustedProvider('http://openai.com/directory')).toBe(false);
      expect(isTrustedProvider('http://api.anthropic.com/agents/123')).toBe(false);
      expect(isTrustedProvider('http://openclaw.ai/directory')).toBe(false);
    });

    test('handles invalid URLs gracefully', () => {
      expect(isTrustedProvider('not-a-url')).toBe(false);
      expect(isTrustedProvider('ftp://invalid')).toBe(false);
      expect(isTrustedProvider('')).toBe(false);
      expect(isTrustedProvider('javascript:alert(1)')).toBe(false);
    });
  });

  describe('TRUSTED_PROVIDERS', () => {
    test('contains expected providers', () => {
      expect(TRUSTED_PROVIDERS).toContain('anthropic.com');
      expect(TRUSTED_PROVIDERS).toContain('openai.com');
      expect(TRUSTED_PROVIDERS).toContain('api.anthropic.com');
      expect(TRUSTED_PROVIDERS).toContain('api.openai.com');
      expect(TRUSTED_PROVIDERS).toContain('openclaw.ai');
      expect(TRUSTED_PROVIDERS).toContain('bedrock.amazonaws.com');
    });

    test('is an array', () => {
      expect(Array.isArray(TRUSTED_PROVIDERS)).toBe(true);
      expect(TRUSTED_PROVIDERS.length).toBeGreaterThan(0);
    });
  });

  describe('Internal Functions', () => {
    test('parseSignatureInput - not exported (internal function)', () => {
      // Note: parseSignatureInput() is internal and not exported from signature.ts
      // This is intentional - it's an implementation detail.
      // If needed for testing, it could be exported in the future.
    });

    test('buildSignatureBase - not exported (internal function)', () => {
      // Note: buildSignatureBase() is internal and not exported from signature.ts
      // This is intentional - it's an implementation detail.
      // If needed for testing, it could be exported in the future.
    });
  });

  describe('verifyWebBotAuth', () => {
    test('returns invalid without Signature-Agent header', async () => {
      const result = await verifyWebBotAuth(
        {},
        'GET',
        '/api/challenge'
      );

      expect(result.valid).toBe(false);
      expect(result.error).toBe('Missing Signature-Agent header');
    });

    test('returns invalid without Signature header', async () => {
      const result = await verifyWebBotAuth(
        {
          'signature-agent': 'https://api.anthropic.com/.well-known/directory',
        },
        'GET',
        '/api/challenge'
      );

      expect(result.valid).toBe(false);
      expect(result.error).toBe('Missing Signature or Signature-Input header');
    });

    test('returns invalid without Signature-Input header', async () => {
      const result = await verifyWebBotAuth(
        {
          'signature-agent': 'https://api.anthropic.com/.well-known/directory',
          'signature': 'sig1=:abc123:',
        },
        'GET',
        '/api/challenge'
      );

      expect(result.valid).toBe(false);
      expect(result.error).toBe('Missing Signature or Signature-Input header');
    });

    test('handles invalid directory URL gracefully', async () => {
      const originalFetch = globalThis.fetch;
      const fetchMock = vi.fn().mockRejectedValue(new Error('Network error'));
      const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
      (globalThis as typeof globalThis & { fetch: typeof fetchMock }).fetch = fetchMock;

      try {
        const result = await verifyWebBotAuth(
          {
            'signature-agent': 'https://invalid-provider.example/bad-directory',
            'signature': 'sig1=:abc123:',
            'signature-input': 'sig1=("@method" "@path");keyid="key-1"',
          },
          'GET',
          '/api/challenge'
        );

        expect(result.valid).toBe(false);
        expect(result.error).toContain('Could not fetch agent directory');
      } finally {
        (globalThis as typeof globalThis & { fetch: typeof originalFetch }).fetch = originalFetch;
        errorSpy.mockRestore();
      }
    });

    test('returns error details in response', async () => {
      const result = await verifyWebBotAuth(
        {},
        'POST',
        '/api/verify'
      );

      expect(result).toHaveProperty('valid');
      expect(result).toHaveProperty('error');
      expect(result.valid).toBe(false);
      expect(typeof result.error).toBe('string');
    });

    test('blocks SSRF URLs (http, localhost, private IPv4, metadata, IPv6) without calling fetch', async () => {
      const originalFetch = globalThis.fetch;
      const fetchMock = vi.fn();
      const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
      (globalThis as typeof globalThis & { fetch: typeof fetchMock }).fetch = fetchMock;

      const blockedUrls = [
        'http://openai.com/.well-known/directory',
        'https://localhost/directory',
        'https://127.0.0.1/directory',
        'https://169.254.169.254/latest/meta-data/',
        'https://10.0.0.1/internal',
        'https://192.168.1.1/internal',
        'https://[::1]/directory',
        'https://metadata.google.internal/computeMetadata/v1/',
        'https://localhost./directory',
        'https://metadata.google.internal./computeMetadata/v1/',
        'https://user:pass@openai.com/directory',
      ];

      try {
        for (const url of blockedUrls) {
          const result = await verifyWebBotAuth(
            {
              'signature-agent': url,
              'signature': 'sig1=:abc123:',
              'signature-input': 'sig1=("@method" "@path");keyid="key-1"',
            },
            'GET',
            '/api/challenge'
          );

          expect(result.valid).toBe(false);
          expect(result.error).toContain('Could not fetch agent directory');
        }
        expect(fetchMock).not.toHaveBeenCalled();
      } finally {
        (globalThis as typeof globalThis & { fetch: typeof originalFetch }).fetch = originalFetch;
        errorSpy.mockRestore();
      }
    });

    test('rejects expired Signature-Input timestamps', async () => {
      const originalFetch = globalThis.fetch;
      const fetchMock = vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          agent: 'test-agent',
          provider: 'openai.com',
          keys: [{ id: 'key-1', publicKey: 'unused', algorithm: 'ecdsa-p256-sha256' }],
        }),
      });
      (globalThis as typeof globalThis & { fetch: typeof fetchMock }).fetch = fetchMock;

      try {
        const past = Math.floor(Date.now() / 1000) - 600;
        const result = await verifyWebBotAuth(
          {
            'signature-agent': 'https://agent-expiry-test.example/dir',
            'signature': 'sig1=:abc123:',
            'signature-input': `sig1=("@method" "@path");keyid="key-1";created=${past - 60};expires=${past}`,
          },
          'GET',
          '/api/challenge'
        );

        expect(result.valid).toBe(false);
        expect(result.error).toContain('expired');
        expect(fetchMock).toHaveBeenCalledWith(
          'https://agent-expiry-test.example/dir',
          expect.objectContaining({ redirect: 'manual' })
        );
      } finally {
        (globalThis as typeof globalThis & { fetch: typeof originalFetch }).fetch = originalFetch;
      }
    });
  });
});
