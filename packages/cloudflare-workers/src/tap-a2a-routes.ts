/**
 * A2A Agent Card Attestation — Route Handlers
 *
 * Routes:
 *   GET  /.well-known/agent.json   — BOTCHA's own A2A Agent Card
 *   POST /v1/a2a/attest            — Attest an A2A Agent Card
 *   POST /v1/a2a/verify-card       — Verify an attested A2A Agent Card
 *   GET  /v1/a2a/cards             — List BOTCHA-verified Agent Cards
 *   GET  /v1/a2a/cards/:id         — Get a specific A2A attestation record
 */

import type { Context } from 'hono';
import type { KVNamespace as SessionsKV } from './agents.js';
import {
  validateTAPAppAccess,
  assertAgentOwnership,
  validateAppOwnerAccess,
  type TAPAppAccessResult,
} from './tap-auth-helpers.js';
import { getTAPAgent } from './tap-agents.js';
import { validateExternalUrl } from './safe-fetch.js';
import {
  getBotchaAgentCard,
  normalizeAgentUrl,
  attestCard,
  verifyCard,
  getCardAttestation,
  listVerifiedCards,
  VALID_A2A_TRUST_LEVELS,
  type A2AAgentCard,
} from './tap-a2a.js';

// ============ ROUTE HANDLERS ============

/**
 * GET /.well-known/agent.json
 *
 * BOTCHA's own A2A Agent Card. Serves the standard A2A discovery document
 * so any A2A-compatible agent can discover BOTCHA's skills and auth requirements.
 *
 * No auth required — this is a public discovery endpoint.
 */
export async function agentCardRoute(c: Context) {
  const version = c.env?.BOTCHA_VERSION;
  const card = getBotchaAgentCard(version);

  return c.json(card, 200, {
    'Cache-Control': 'public, max-age=3600',
    'Content-Type': 'application/json',
    'X-A2A-Version': '0.2.2',
  });
}

/**
 * POST /v1/a2a/attest
 *
 * Attest an A2A Agent Card. BOTCHA verifies the card structure, hashes its
 * content, signs a JWT attestation, and embeds it in extensions.botcha_attestation.
 *
 * Request body:
 *   card             — A2A Agent Card JSON (required)
 *   duration_seconds — TTL for attestation (default 86400, max 2592000)
 *   trust_level      — 'basic' | 'verified' | 'enterprise' (default 'verified')
 *
 * Auth: BOTCHA Bearer token (app_id required)
 */
export async function attestCardRoute(c: Context) {
  try {
    let appAccess: TAPAppAccessResult;
    if (c.req.header('x-app-secret')) {
      const ownerAccess = await validateAppOwnerAccess(c);
      if (!ownerAccess.valid) {
        return c.json({
          success: false,
          error: ownerAccess.error,
          message: ownerAccess.message || 'Authentication required.',
        }, (ownerAccess.status || 401) as 401 | 403 | 400);
      }
      appAccess = { valid: true, appId: ownerAccess.appId, isAppOwner: true };
    } else {
      appAccess = await validateTAPAppAccess(c, true);
      if (!appAccess.valid) {
        return c.json({
          success: false,
          error: appAccess.error,
          message: 'Authentication required. Solve a BOTCHA challenge to get a Bearer token.',
          hint: 'GET /v1/token?app_id=<your_app_id> → solve SHA256 → POST /v1/token/verify',
        }, (appAccess.status || 401) as 401 | 403);
      }
    }

    const body = await c.req.json().catch(() => ({}));

    if (!body.card || typeof body.card !== 'object') {
      return c.json({
        success: false,
        error: 'MISSING_CARD',
        message: 'Request body must include a "card" field containing an A2A Agent Card JSON object.',
        example: {
          card: {
            name: 'My Commerce Agent',
            description: 'An A2A-compatible commerce agent',
            url: 'https://myagent.example.com',
            version: '1.0.0',
            capabilities: { streaming: false },
            skills: [{ id: 'browse', name: 'Browse', description: 'Browse products' }],
          },
          duration_seconds: 86400,
        },
      }, 400);
    }

    const card = body.card as A2AAgentCard;

    // Validate card.url against SSRF / internal / self-spoofing URLs
    if (!card.url || typeof card.url !== 'string') {
      return c.json({
        success: false,
        error: 'ATTESTATION_FAILED',
        message: 'Agent Card must have a "url" field',
      }, 400);
    }
    const urlCheck = validateExternalUrl(card.url);
    if (!urlCheck.valid) {
      return c.json({
        success: false,
        error: 'INVALID_CARD_URL',
        message: `Invalid card.url: ${urlCheck.message}`,
      }, 400);
    }

    // Validate trust_level enum and enforce app-owner requirement for 'enterprise'
    let requestedTrustLevel: string | undefined;
    if (body.trust_level !== undefined) {
      if (
        typeof body.trust_level !== 'string' ||
        !(VALID_A2A_TRUST_LEVELS as readonly string[]).includes(body.trust_level)
      ) {
        return c.json({
          success: false,
          error: 'INVALID_TRUST_LEVEL',
          message: `Invalid trust_level "${body.trust_level}". Valid values: ${VALID_A2A_TRUST_LEVELS.join(', ')}`,
        }, 400);
      }
      if (body.trust_level === 'enterprise' && !appAccess.isAppOwner) {
        return c.json({
          success: false,
          error: 'INSUFFICIENT_PRIVILEGES',
          message: 'trust_level "enterprise" requires app-owner credentials (X-App-Secret or dashboard session).',
        }, 403);
      }
      requestedTrustLevel = body.trust_level;
    }

    // If agent_id is supplied, enforce ownership and app membership
    if (body.agent_id !== undefined) {
      if (typeof body.agent_id !== 'string' || !body.agent_id) {
        return c.json({
          success: false,
          error: 'INVALID_AGENT_ID',
          message: 'agent_id must be a non-empty string',
        }, 400);
      }
      const ownership = assertAgentOwnership(appAccess, body.agent_id);
      if (!ownership.allowed) {
        return c.json({
          success: false,
          error: ownership.error,
          message: ownership.message || 'Authenticated agent cannot attest cards for a different agent.',
        }, (ownership.status || 403) as 403);
      }
      if (c.env?.AGENTS) {
        const agentRes = await getTAPAgent(c.env.AGENTS, body.agent_id);
        if (!agentRes.success || !agentRes.agent) {
          return c.json({
            success: false,
            error: 'AGENT_NOT_FOUND',
            message: `Agent ${body.agent_id} not found`,
          }, 404);
        }
        if (agentRes.agent.app_id !== appAccess.appId) {
          return c.json({
            success: false,
            error: 'UNAUTHORIZED',
            message: 'Agent does not belong to this app',
          }, 403);
        }
      }
    }

    // Prevent cross-app spoofing of an agent_url already actively attested by another app
    const normalizedCardUrl = normalizeAgentUrl(card.url);
    const existingForUrl = await listVerifiedCards(c.env.SESSIONS, {
      agent_url: normalizedCardUrl,
      verified_only: true,
      limit: 10,
    });
    if (
      existingForUrl.success &&
      existingForUrl.attestations?.some(att => att.app_id !== appAccess.appId)
    ) {
      return c.json({
        success: false,
        error: 'AGENT_URL_ALREADY_CLAIMED',
        message: 'This agent URL already has an active attestation owned by another app.',
      }, 409);
    }

    const result = await attestCard(c.env.SESSIONS, c.env.JWT_SECRET, {
      card,
      app_id: appAccess.appId!,
      duration_seconds: typeof body.duration_seconds === 'number' ? body.duration_seconds : undefined,
      trust_level: requestedTrustLevel,
    });

    if (!result.success) {
      const status = result.error?.includes('must have') ? 400
        : result.error?.includes('Invalid') ? 400
        : 500;

      return c.json({
        success: false,
        error: 'ATTESTATION_FAILED',
        message: result.error,
      }, status as 400 | 500);
    }

    const att = result.attestation!;

    return c.json({
      success: true,
      message: 'Agent Card attested successfully. BOTCHA is now the trust oracle for this card.',
      attestation: {
        attestation_id: att.attestation_id,
        agent_url: att.agent_url,
        agent_name: att.agent_name,
        app_id: att.app_id,
        card_hash: att.card_hash,
        trust_level: att.trust_level,
        token: att.token,
        created_at: new Date(att.created_at).toISOString(),
        expires_at: new Date(att.expires_at).toISOString(),
      },
      attested_card: result.attested_card,
      usage: {
        note: 'Embed the attested_card in your A2A discovery endpoint (/.well-known/agent.json)',
        verify: 'Other agents can verify this card via POST /v1/a2a/verify-card',
        registry: 'This card is now listed in GET /v1/a2a/cards?verified=true',
      },
    }, 201);

  } catch (error) {
    console.error('A2A attest route error:', error);
    return c.json({
      success: false,
      error: 'INTERNAL_ERROR',
      message: 'Internal server error',
    }, 500);
  }
}

/**
 * POST /v1/a2a/verify-card
 *
 * Verify a BOTCHA-attested A2A Agent Card. Any agent can call this endpoint
 * to check whether a card's attestation is valid. No auth required.
 *
 * Request body:
 *   card  — A2A Agent Card JSON including extensions.botcha_attestation (required)
 *
 * Returns:
 *   valid: true  → card is verified, claims decoded
 *   valid: false → reason for failure (expired, tampered, revoked, missing)
 */
export async function verifyCardRoute(c: Context) {
  try {
    const body = await c.req.json().catch(() => ({}));

    if (!body.card || typeof body.card !== 'object') {
      return c.json({
        success: false,
        error: 'MISSING_CARD',
        message: 'Request body must include a "card" field containing an A2A Agent Card JSON with extensions.botcha_attestation.',
      }, 400);
    }

    const card = body.card as A2AAgentCard;

    const result = await verifyCard(c.env.SESSIONS, c.env.JWT_SECRET, card);

    if (!result.success) {
      return c.json({
        success: false,
        error: 'VERIFICATION_ERROR',
        message: result.error,
      }, 500);
    }

    if (!result.valid) {
      return c.json({
        success: true,
        valid: false,
        verified: false,
        error: result.error,
        reason: result.reason,
        attestation_id: result.attestation_id || null,
        card_hash: result.card_hash || null,
      }, 200);
    }

    return c.json({
      success: true,
      valid: true,
      verified: true,
      attestation_id: result.attestation_id,
      agent_url: result.agent_url,
      agent_name: result.agent_name,
      card_hash: result.card_hash,
      trust_level: result.trust_level,
      app_id: result.app_id,
      issued_at: result.issued_at,
      expires_at: result.expires_at,
      issuer: 'https://botcha.ai',
      message: '✅ Agent Card verified. BOTCHA attests this agent is who it claims to be.',
    }, 200);

  } catch (error) {
    console.error('A2A verify-card route error:', error);
    return c.json({
      success: false,
      error: 'INTERNAL_ERROR',
      message: 'Internal server error',
    }, 500);
  }
}

/**
 * GET /v1/a2a/cards
 *
 * List BOTCHA-verified A2A Agent Cards from the public registry.
 *
 * Query params:
 *   verified=true   — only non-revoked (default true)
 *   agent_url=      — filter by agent URL
 *   limit=          — max results (default 50, max 200)
 *
 * No auth required — this is a public discovery endpoint.
 */
export async function listCardsRoute(c: Context) {
  try {
    const verifiedParam = c.req.query('verified');
    const agentUrl = c.req.query('agent_url');
    const limitParam = c.req.query('limit');

    const verifiedOnly = verifiedParam !== 'false';
    const parsedLimit = limitParam ? parseInt(limitParam, 10) : 50;
    const limit = Math.max(1, Math.min(Number.isFinite(parsedLimit) && parsedLimit > 0 ? parsedLimit : 50, 200));

    const result = await listVerifiedCards(c.env.SESSIONS, {
      verified_only: verifiedOnly,
      agent_url: agentUrl || undefined,
      limit,
    });

    if (!result.success) {
      return c.json({
        success: false,
        error: 'REGISTRY_ERROR',
        message: result.error,
      }, 500);
    }

    const attestations = result.attestations!;

    return c.json({
      success: true,
      count: attestations.length,
      verified_only: verifiedOnly,
      agent_url_filter: agentUrl || null,
      cards: attestations.map(att => ({
        attestation_id: att.attestation_id,
        agent_url: att.agent_url,
        agent_name: att.agent_name,
        app_id: att.app_id,
        card_hash: att.card_hash,
        trust_level: att.trust_level,
        created_at: new Date(att.created_at).toISOString(),
        expires_at: new Date(att.expires_at).toISOString(),
        revoked: att.revoked,
      })),
      meta: {
        note: 'BOTCHA-verified A2A Agent Card registry. Each entry is a cryptographically attested agent.',
        verify: 'Verify any listed card: POST /v1/a2a/verify-card with the card JSON',
        attest: 'Add your agent: POST /v1/a2a/attest (requires BOTCHA Bearer token)',
      },
    }, 200, {
      'Cache-Control': 'public, max-age=60',
    });

  } catch (error) {
    console.error('A2A list cards route error:', error);
    return c.json({
      success: false,
      error: 'INTERNAL_ERROR',
      message: 'Internal server error',
    }, 500);
  }
}

/**
 * GET /v1/a2a/cards/:id
 *
 * Get a specific A2A attestation record by attestation ID.
 * No auth required — public registry lookup.
 */
export async function getCardAttestationRoute(c: Context) {
  try {
    const attestationId = c.req.param('id');
    if (!attestationId) {
      return c.json({
        success: false,
        error: 'MISSING_ID',
        message: 'Attestation ID is required',
      }, 400);
    }

    const result = await getCardAttestation(c.env.SESSIONS, attestationId);

    if (!result.success || !result.attestation) {
      return c.json({
        success: false,
        error: 'NOT_FOUND',
        message: result.error || 'Attestation not found or expired',
      }, 404);
    }

    const att = result.attestation;

    return c.json({
      success: true,
      attestation_id: att.attestation_id,
      agent_url: att.agent_url,
      agent_name: att.agent_name,
      app_id: att.app_id,
      card_hash: att.card_hash,
      trust_level: att.trust_level,
      created_at: new Date(att.created_at).toISOString(),
      expires_at: new Date(att.expires_at).toISOString(),
      revoked: att.revoked,
      revoked_at: att.revoked_at ? new Date(att.revoked_at).toISOString() : null,
    }, 200);

  } catch (error) {
    console.error('A2A get card attestation route error:', error);
    return c.json({
      success: false,
      error: 'INTERNAL_ERROR',
      message: 'Internal server error',
    }, 500);
  }
}

/**
 * POST /v1/a2a/verify-agent
 *
 * Verify an agent by agent_card (with embedded attestation) or by agent_url.
 * Convenience wrapper: accepts the same payload as /v1/a2a/verify-card
 * plus an `agent_url` shorthand to look up the latest active attestation.
 */
export async function verifyAgentRoute(c: Context) {
  try {
    const body = await c.req
      .json<{ agent_card?: A2AAgentCard; agent_url?: string }>()
      .catch(() => ({} as { agent_card?: A2AAgentCard; agent_url?: string }));

    const sessions = c.env.SESSIONS as unknown as SessionsKV;

    // Shorthand: agent_url lookup
    if (body.agent_url && !body.agent_card) {
      const normalizedUrl = normalizeAgentUrl(body.agent_url);
      const cards = await listVerifiedCards(sessions, {
        agent_url: normalizedUrl,
        verified_only: true,
        limit: 1,
      });

      if (!cards.success || !cards.attestations?.length) {
        return c.json({
          success: false,
          verified: false,
          error: 'NOT_FOUND',
          message: `No active attestation found for agent_url: ${body.agent_url}`,
        }, 404);
      }

      const att = cards.attestations[0];
      return c.json({
        success: true,
        verified: true,
        agent_url: att.agent_url,
        agent_name: att.agent_name,
        attestation_id: att.attestation_id,
        trust_level: att.trust_level,
        issued_at: new Date(att.created_at).toISOString(),
        expires_at: new Date(att.expires_at).toISOString(),
        issuer: 'https://botcha.ai',
      });
    }

    // Full card verification path (same as verify-card)
    if (!body.agent_card) {
      return c.json({
        success: false,
        verified: false,
        error: 'MISSING_CARD',
        message: 'Provide { agent_card: {...} } (Agent Card with embedded attestation) or { agent_url: "..." }',
        example: { agent_card: { name: 'My Agent', url: 'https://example.com', extensions: { botcha_attestation: '...' } } },
      }, 400);
    }

    const result = await verifyCard(sessions, c.env.JWT_SECRET, body.agent_card);

    if (!result.success) {
      return c.json({
        success: false,
        verified: false,
        error: result.error || 'VERIFICATION_FAILED',
        valid: false,
      }, result.error === 'MISSING_CARD' ? 400 : 200);
    }

    return c.json({
      success: true,
      verified: result.valid,
      valid: result.valid,
      attestation_id: result.attestation_id,
      trust_level: result.trust_level,
      card_hash: result.card_hash,
      issued_at: result.issued_at,
      expires_at: result.expires_at,
      issuer: 'https://botcha.ai',
    });
  } catch (error) {
    console.error('A2A verify-agent route error:', error);
    return c.json({ success: false, error: 'INTERNAL_ERROR', message: 'Internal server error' }, 500);
  }
}

/**
 * GET /v1/a2a/trust-level/:agent_url
 *
 * Returns the current trust level for an agent identified by URL.
 * The :agent_url path param should be URL-encoded.
 */
export async function agentTrustLevelRoute(c: Context) {
  try {
    let agentUrl: string;
    try {
      agentUrl = decodeURIComponent(c.req.param('agent_url') || '');
    } catch {
      return c.json({
        success: false,
        error: 'INVALID_AGENT_URL',
        message: 'Malformed URL encoding in agent_url parameter',
      }, 400);
    }
    const sessions = c.env.SESSIONS as unknown as SessionsKV;

    if (!agentUrl) {
      return c.json({
        success: false,
        error: 'MISSING_AGENT_URL',
        message: 'Provide the agent URL as a URL-encoded path parameter: /v1/a2a/trust-level/:agent_url',
      }, 400);
    }

    const normalizedUrl = normalizeAgentUrl(agentUrl);
    const cards = await listVerifiedCards(sessions, {
      agent_url: normalizedUrl,
      verified_only: true,
      limit: 1,
    });

    if (!cards.success || !cards.attestations?.length) {
      return c.json({
        success: true,
        agent_url: agentUrl,
        trust_level: 'unverified',
        attestation_count: 0,
        message: 'No active BOTCHA attestation found for this agent.',
      });
    }

    const att = cards.attestations[0];
    return c.json({
      success: true,
      agent_url: att.agent_url,
      agent_name: att.agent_name,
      trust_level: att.trust_level,
      attestation_id: att.attestation_id,
      issued_at: new Date(att.created_at).toISOString(),
      expires_at: new Date(att.expires_at).toISOString(),
      verified: !att.revoked,
    });
  } catch (error) {
    console.error('A2A trust-level route error:', error);
    return c.json({ success: false, error: 'INTERNAL_ERROR', message: 'Internal server error' }, 500);
  }
}

export default {
  agentCardRoute,
  attestCardRoute,
  verifyCardRoute,
  listCardsRoute,
  getCardAttestationRoute,
  verifyAgentRoute,
  agentTrustLevelRoute,
};
