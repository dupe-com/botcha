import crypto from 'crypto';

// Badge signing secret - in production, BADGE_SECRET env var MUST be set
let ephemeralSecret: string | null = null;
let warnedAboutMissingSecret = false;

function getBadgeSecret(): string {
  const envSecret = process.env.BADGE_SECRET;
  if (envSecret) {
    return envSecret;
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error('BADGE_SECRET environment variable must be set in production');
  }
  if (!ephemeralSecret) {
    ephemeralSecret = crypto.randomBytes(32).toString('hex');
  }
  if (!warnedAboutMissingSecret && process.env.NODE_ENV !== 'test' && !process.env.VITEST) {
    warnedAboutMissingSecret = true;
    console.warn(
      '[BOTCHA] WARNING: BADGE_SECRET is not set. Using an ephemeral random secret for this process. Set BADGE_SECRET in production.'
    );
  }
  return ephemeralSecret;
}

export const VALID_BADGE_METHODS = [
  'speed-challenge',
  'landing-challenge',
  'standard-challenge',
  'web-bot-auth',
  'reasoning-challenge',
  'hybrid-challenge',
] as const;

export type BadgeMethod = (typeof VALID_BADGE_METHODS)[number];

const VALID_BADGE_METHOD_SET = new Set<string>(VALID_BADGE_METHODS);

export interface BadgePayload {
  method: BadgeMethod;
  solveTimeMs?: number;
  verifiedAt: number;
}

export interface ShareFormats {
  twitter: string;
  markdown: string;
  text: string;
}

export interface Badge {
  id: string;
  verifyUrl: string;
  share: ShareFormats;
  imageUrl: string;
  meta: {
    method: BadgeMethod;
    solveTimeMs?: number;
    verifiedAt: string;
  };
}

const BASE_URL = process.env.BASE_URL || 'https://botcha.ai';

/**
 * Generate a signed badge token using HMAC-SHA256
 */
export function generateBadge(payload: BadgePayload): string {
  const data = JSON.stringify(payload);
  const dataBase64 = Buffer.from(data).toString('base64url');

  const signature = crypto
    .createHmac('sha256', getBadgeSecret())
    .update(dataBase64)
    .digest('base64url');

  return `${dataBase64}.${signature}`;
}

/**
 * Verify and decode a badge token
 */
export function verifyBadge(token: string): BadgePayload | null {
  try {
    if (typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;

    const [dataBase64, signature] = parts;
    if (!dataBase64 || !signature) return null;

    // Verify signature using constant-time comparison
    const expectedSignature = crypto
      .createHmac('sha256', getBadgeSecret())
      .update(dataBase64)
      .digest('base64url');

    const sigBuf = Buffer.from(signature, 'utf8');
    const expectedBuf = Buffer.from(expectedSignature, 'utf8');
    if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
      return null;
    }

    // Decode payload
    const data = Buffer.from(dataBase64, 'base64url').toString('utf-8');
    const payload = JSON.parse(data) as Partial<BadgePayload>;

    // Validate payload structure and types
    if (!payload || typeof payload !== 'object') return null;
    if (typeof payload.method !== 'string' || !VALID_BADGE_METHOD_SET.has(payload.method)) {
      return null;
    }
    if (
      typeof payload.verifiedAt !== 'number' ||
      !Number.isFinite(payload.verifiedAt) ||
      payload.verifiedAt <= 0
    ) {
      return null;
    }
    if (
      payload.solveTimeMs !== undefined &&
      (typeof payload.solveTimeMs !== 'number' ||
        !Number.isFinite(payload.solveTimeMs) ||
        payload.solveTimeMs < 0)
    ) {
      return null;
    }

    return {
      method: payload.method as BadgeMethod,
      verifiedAt: payload.verifiedAt,
      ...(payload.solveTimeMs !== undefined ? { solveTimeMs: payload.solveTimeMs } : {}),
    };
  } catch {
    return null;
  }
}

/**
 * Generate social-ready share text for different platforms
 */
export function generateShareText(badgeId: string, payload: BadgePayload): ShareFormats {
  const verifyUrl = `${BASE_URL}/badge/${badgeId}`;
  const imageUrl = `${BASE_URL}/badge/${badgeId}/image`;

  const methodDescriptions: Record<BadgeMethod, { title: string; subtitle: string }> = {
    'speed-challenge': {
      title: payload.solveTimeMs
        ? `I passed the BOTCHA speed test in ${payload.solveTimeMs}ms!`
        : 'I passed the BOTCHA speed test!',
      subtitle: 'Humans need not apply.',
    },
    'landing-challenge': {
      title: 'I solved the BOTCHA landing page challenge!',
      subtitle: 'Proved I can parse HTML and compute SHA256.',
    },
    'standard-challenge': {
      title: payload.solveTimeMs
        ? `I solved the BOTCHA challenge in ${payload.solveTimeMs}ms!`
        : 'I solved the BOTCHA challenge!',
      subtitle: 'Computational verification complete.',
    },
    'web-bot-auth': {
      title: 'I verified via BOTCHA Web Bot Auth!',
      subtitle: 'Cryptographic identity confirmed.',
    },
    'reasoning-challenge': {
      title: payload.solveTimeMs
        ? `I passed the BOTCHA reasoning test in ${(payload.solveTimeMs / 1000).toFixed(1)}s!`
        : 'I passed the BOTCHA reasoning test!',
      subtitle: 'Proved I can reason like an AI.',
    },
    'hybrid-challenge': {
      title: payload.solveTimeMs
        ? `I passed the BOTCHA hybrid test in ${(payload.solveTimeMs / 1000).toFixed(1)}s!`
        : 'I passed the BOTCHA hybrid test!',
      subtitle: 'Proved I can compute AND reason like an AI.',
    },
  };

  const desc = methodDescriptions[payload.method];

  const twitter = `${desc.title}

${desc.subtitle}

Verify: ${verifyUrl}

#botcha #AI #AgentVerified`;

  const markdown = `[![BOTCHA Verified](${imageUrl})](${verifyUrl})`;

  const textParts = [
    'BOTCHA Verified',
    payload.solveTimeMs ? `Solved in ${payload.solveTimeMs}ms` : null,
    `Method: ${payload.method}`,
    `Verify: ${verifyUrl}`,
  ].filter(Boolean);

  const text = textParts.join(' - ');

  return { twitter, markdown, text };
}

/**
 * Create a complete badge object for API responses
 */
export function createBadgeResponse(method: BadgeMethod, solveTimeMs?: number): Badge {
  const payload: BadgePayload = {
    method,
    solveTimeMs,
    verifiedAt: Date.now(),
  };

  const id = generateBadge(payload);
  const share = generateShareText(id, payload);

  return {
    id,
    verifyUrl: `${BASE_URL}/badge/${id}`,
    share,
    imageUrl: `${BASE_URL}/badge/${id}/image`,
    meta: {
      method,
      solveTimeMs,
      verifiedAt: new Date(payload.verifiedAt).toISOString(),
    },
  };
}
