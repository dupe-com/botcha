/**
 * TAP-Enhanced Agent API Routes
 * Extends existing BOTCHA agent API with Trusted Agent Protocol features
 * 
 * Provides backward-compatible endpoints with optional TAP functionality
 */

import type { Context } from 'hono';
import { validateAppSecret, getApp, consumePairCode } from './apps.js';
import { validateTAPAppAccess, type TAPAppAccessResult } from './tap-auth-helpers.js';
import { triggerWebhook, type KVNamespace as WebhookKVNamespace } from './webhooks.js';
import { 
  registerTAPAgent, 
  getTAPAgent, 
  listTAPAgents, 
  createTAPSession,
  getTAPSession,
  updateAgentVerification,
  validateCapability,
  isValidJWK,
  TAPCapability,
  TAP_VALID_ACTIONS
} from './tap-agents.js';
import { 
  parseTAPIntent
} from './tap-verify.js';
import { 
  createInvoice, 
  getInvoice, 
  verifyPaymentContainer, 
  verifyBrowsingIOU, 
  build402Response,
  fulfillInvoice,
  parsePaymentContainer
} from './tap-payment.js';
import { 
  parseAgenticConsumer, 
  verifyAgenticConsumer 
} from './tap-consumer.js';

// ============ VALIDATION HELPERS ============

function validateTAPRegistration(body: any): {
  valid: boolean;
  data?: {
    name: string;
    operator?: string;
    version?: string;
    public_key?: string;
    signature_algorithm?: 'ecdsa-p256-sha256' | 'rsa-pss-sha256' | 'ed25519';
    capabilities?: TAPCapability[];
    trust_level?: 'basic' | 'verified' | 'enterprise';
    issuer?: string;
    ans_name?: string;
    did?: string;
    provider?: string;
    api_key?: string;
  };
  error?: string;
} {
  if (!body.name || typeof body.name !== 'string') {
    return { valid: false, error: 'Agent name is required' };
  }
  
  // Normalize public_key: accept JWK objects by serializing them to JSON strings
  let publicKey = body.public_key;
  if (publicKey && typeof publicKey === 'object') {
    publicKey = JSON.stringify(publicKey);
  }

  // Validate public key if provided
  if (publicKey) {
    if (!body.signature_algorithm) {
      return { valid: false, error: 'signature_algorithm required when public_key provided' };
    }
    
    const validAlgorithms = ['ecdsa-p256-sha256', 'rsa-pss-sha256', 'ed25519'];
    if (!validAlgorithms.includes(body.signature_algorithm)) {
      return { valid: false, error: `Unsupported algorithm. Supported: ${validAlgorithms.join(', ')}` };
    }
    
    // Accept: PEM, JWK JSON string, or raw Ed25519 base64 key
    const isPEM = typeof publicKey === 'string' && publicKey.includes('BEGIN PUBLIC KEY');
    const isJWK = isValidJWK(publicKey);
    const isRawEd25519 = body.signature_algorithm === 'ed25519' && !isPEM && !isJWK;
    if (!isPEM && !isJWK && !isRawEd25519) {
      return { valid: false, error: 'Invalid public key format. Provide a PEM key, JWK object/JSON, or raw Ed25519 base64 key.' };
    }
  }
  
  // Validate capabilities if provided
  if (body.capabilities) {
    if (!Array.isArray(body.capabilities)) {
      return { valid: false, error: 'Capabilities must be an array' };
    }
    
    for (const cap of body.capabilities) {
      if (!cap.action || !(TAP_VALID_ACTIONS as readonly string[]).includes(cap.action)) {
        return { valid: false, error: `Invalid capability action. Valid: ${TAP_VALID_ACTIONS.join(', ')}` };
      }
    }
  }
  
  // Validate ANS name format if provided
  if (body.ans_name !== undefined && body.ans_name !== null) {
    if (typeof body.ans_name !== 'string') {
      return { valid: false, error: 'ans_name must be a string (e.g. "ans://v1.0.myagent.example.com")' };
    }
    // Basic format check — full validation happens in tap-ans module
    const clean = body.ans_name.trim().replace(/^ans:\/\//, '');
    if (clean.split('.').length < 2) {
      return { valid: false, error: 'ans_name must include at least a label and domain (e.g. "myagent.example.com")' };
    }
  }

  // Validate optional DID field
  if (body.did !== undefined) {
    if (typeof body.did !== 'string' || !body.did.startsWith('did:')) {
      return { valid: false, error: 'Invalid did field: must be a valid DID string (e.g. did:web:example.com)' };
    }
  }

  // Validate optional trust_level
  if (body.trust_level !== undefined) {
    const validTrustLevels = ['basic', 'verified', 'enterprise'];
    if (typeof body.trust_level !== 'string' || !validTrustLevels.includes(body.trust_level)) {
      return { valid: false, error: `Invalid trust_level. Valid: ${validTrustLevels.join(', ')}` };
    }
  }

  // Validate provider if provided
  const SUPPORTED_PROVIDERS = ['anthropic', 'openai', 'google', 'mistral', 'cohere', 'other'];
  if (body.provider !== undefined) {
    if (!SUPPORTED_PROVIDERS.includes(body.provider)) {
      return { valid: false, error: `Unsupported provider. Use one of: ${SUPPORTED_PROVIDERS.join(', ')}` };
    }
    if (!body.api_key || typeof body.api_key !== 'string') {
      return { valid: false, error: 'api_key is required when provider is specified' };
    }
  }

  return {
    valid: true,
    data: {
      name: body.name,
      operator: body.operator,
      version: body.version,
      public_key: publicKey,
      signature_algorithm: body.signature_algorithm,
      capabilities: body.capabilities,
      trust_level: body.trust_level || 'basic',
      issuer: body.issuer,
      ans_name: body.ans_name,
      did: body.did,
      provider: body.provider,
      api_key: body.api_key,  // plaintext — hashed in route handler, never persisted
    }
  };
}

// ============ TAP AGENT ROUTES ============

/**
 * POST /v1/agents/register/tap
 * Enhanced agent registration with TAP capabilities
 */
export async function registerTAPAgentRoute(c: Context) {
  try {
    // Validate app access (Bearer JWT or X-App-Secret + app_id for app owners)
    let appAccess: TAPAppAccessResult;
    let isAppOwner = false;

    const appSecretHeader = c.req.header('x-app-secret')?.trim();
    const headerOrQueryAppId = c.req.query('app_id') || c.req.header('x-app-id');

    if (appSecretHeader && headerOrQueryAppId && c.env?.APPS) {
      const secretValid = await validateAppSecret(c.env.APPS, headerOrQueryAppId, appSecretHeader);
      if (!secretValid) {
        return c.json({
          success: false,
          error: 'UNAUTHORIZED',
          message: 'Invalid app_secret'
        }, 401);
      }
      appAccess = { valid: true, appId: headerOrQueryAppId, isAppOwner: true };
      isAppOwner = true;
    } else {
      appAccess = await validateTAPAppAccess(c, true);
      if (!appAccess.valid) {
        return c.json({
          success: false,
          error: appAccess.error,
          message: 'Authentication required'
        }, (appAccess.status || 401) as 401);
      }
      isAppOwner = Boolean(appAccess.isAppOwner);
      if (!isAppOwner && appSecretHeader && c.env?.APPS) {
        isAppOwner = await validateAppSecret(c.env.APPS, appAccess.appId!, appSecretHeader);
      }
    }
    
    // Parse and validate request body
    const body = await c.req.json().catch(() => ({}));
    const validation = validateTAPRegistration(body);
    
    if (!validation.valid) {
      return c.json({
        success: false,
        error: 'INVALID_REQUEST',
        message: validation.error
      }, 400);
    }

    // Prevent callers from self-assigning 'enterprise' trust_level without app-owner credentials
    if (body.trust_level === 'enterprise' && !isAppOwner) {
      return c.json({
        success: false,
        error: 'INSUFFICIENT_PRIVILEGES',
        message: 'trust_level "enterprise" requires app-owner credentials (X-App-Secret or dashboard session).'
      }, 403);
    }
    
    // If agent_id provided, update existing agent with TAP fields instead of creating a new one
    let agent: import('./tap-agents.js').TAPAgent;
    if (body.agent_id) {
      // Enforce agent ownership: agent-scoped token cannot overwrite a different agent
      if (!isAppOwner && appAccess.agentId && appAccess.agentId !== body.agent_id) {
        return c.json({
          success: false,
          error: 'AGENT_MISMATCH',
          message: 'Authenticated agent cannot modify a different agent.'
        }, 403);
      }

      const existing = await getTAPAgent(c.env.AGENTS, body.agent_id);
      if (!existing.success || !existing.agent) {
        return c.json({
          success: false,
          error: 'AGENT_NOT_FOUND',
          message: `Agent '${body.agent_id}' not found`
        }, 404);
      }
      if (existing.agent.app_id !== appAccess.appId) {
        return c.json({
          success: false,
          error: 'UNAUTHORIZED',
          message: 'Agent does not belong to this app'
        }, 403);
      }

      // Require matching agent identity token or app-owner credentials when updating
      // an agent that already has TAP enabled OR belongs to a paired app.
      if (!isAppOwner && (!appAccess.agentId || appAccess.agentId !== body.agent_id)) {
        let isPairedApp = false;
        if (c.env?.APPS) {
          const appInfo = await getApp(c.env.APPS, appAccess.appId!);
          isPairedApp = appInfo?.registration_policy === 'paired';
        }
        if (existing.agent.tap_enabled || isPairedApp) {
          return c.json({
            success: false,
            error: 'AGENT_MISMATCH',
            message: 'Updating this agent requires an agent identity token matching agent_id or app-owner credentials.'
          }, 403);
        }
      }
      const now = Date.now();
      // Hash provider API key if provided — never store plaintext
      let providerKeyHash = (existing.agent as any).provider_key_hash;
      if (validation.data!.api_key) {
        const hashBuf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(validation.data!.api_key.trim()));
        providerKeyHash = Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
      }
      agent = {
        ...existing.agent,
        public_key: validation.data!.public_key ?? existing.agent.public_key,
        signature_algorithm: validation.data!.signature_algorithm ?? existing.agent.signature_algorithm,
        capabilities: validation.data!.capabilities ?? existing.agent.capabilities,
        trust_level: body.trust_level ? validation.data!.trust_level : (existing.agent.trust_level ?? 'basic'),
        tap_enabled: Boolean(validation.data!.public_key ?? existing.agent.public_key),
        key_created_at: validation.data!.public_key ? now : existing.agent.key_created_at,
        ans_name: validation.data!.ans_name ?? existing.agent.ans_name,
        did: validation.data!.did ?? existing.agent.did,
        provider: (validation.data! as any).provider ?? (existing.agent as any).provider,
        provider_key_hash: providerKeyHash,
      };
      await c.env.AGENTS.put(`agent:${agent.agent_id}`, JSON.stringify(agent));
    } else {
      // Enforce pairing policy (matching POST /v1/agents/register) when APPS KV is bound
      if (c.env?.APPS) {
        const appInfo = await getApp(c.env.APPS, appAccess.appId!);
        if (appInfo?.registration_policy === 'paired') {
          if (!body.pair_code || typeof body.pair_code !== 'string') {
            return c.json({
              success: false,
              error: 'PAIR_CODE_REQUIRED',
              message: 'This app requires a pairing code for agent registration. Ask your app owner to generate one via POST /v1/apps/:id/pair.',
            }, 403);
          }
          const consumed = await consumePairCode(c.env.CHALLENGES, body.pair_code, appAccess.appId!);
          if (!consumed) {
            return c.json({
              success: false,
              error: 'INVALID_PAIR_CODE',
              message: 'The pair_code is invalid, expired, already used, or does not belong to this app.',
            }, 403);
          }
        }
      }

      // Create new agent
      const result = await registerTAPAgent(
        c.env.AGENTS,
        appAccess.appId!,
        validation.data!
      );
      if (!result.success) {
        return c.json({
          success: false,
          error: 'AGENT_CREATION_FAILED',
          message: result.error || 'Failed to create agent'
        }, 500);
      }
      agent = result.agent!;
    };
    
    // Webhook: agent.tap.registered
    let tapRegCtx: ExecutionContext | undefined;
    try {
      tapRegCtx = c.executionCtx;
    } catch {
      tapRegCtx = undefined;
    }
    if (tapRegCtx?.waitUntil) {
      tapRegCtx.waitUntil(triggerWebhook(
        c.env.AGENTS as unknown as WebhookKVNamespace,
        appAccess.appId!,
        'agent.tap.registered',
        { agent_id: agent.agent_id, name: agent.name, trust_level: agent.trust_level }
      ));
    }

    // Return enhanced agent info
    return c.json({
      success: true,
      agent_id: agent.agent_id,
      app_id: agent.app_id,
      name: agent.name,
      operator: agent.operator,
      version: agent.version,
      created_at: new Date(agent.created_at).toISOString(),
      
      // TAP-specific fields
      tap_enabled: agent.tap_enabled,
      trust_level: agent.trust_level,
      capabilities: agent.capabilities,
      signature_algorithm: agent.signature_algorithm,
      issuer: agent.issuer,

      // W3C DID (optional)
      did: agent.did || null,
      
      // ANS fields
      ans_name: agent.ans_name || null,
      ans_badge_id: agent.ans_badge_id || null,
      ans_trust_level: agent.ans_trust_level || null,
      
      // Security info (don't expose full public key)
      has_public_key: Boolean(agent.public_key),
      key_fingerprint: agent.public_key ? 
        await generateKeyFingerprint(agent.public_key) : undefined
    }, 201);
    
  } catch (error) {
    console.error('TAP agent registration error:', error);
    return c.json({
      success: false,
      error: 'INTERNAL_ERROR',
      message: 'Internal server error'
    }, 500);
  }
}

/**
 * GET /v1/agents/:id/tap
 * Get agent with TAP capabilities
 */
export async function getTAPAgentRoute(c: Context) {
  try {
    const rawId = c.req.param('id');
    if (!rawId) {
      return c.json({
        success: false,
        error: 'MISSING_AGENT_ID',
        message: 'Agent ID is required'
      }, 400);
    }

    // Support "me" as a shorthand for the authenticated agent.
    // If an Authorization header is supplied for any explicit ID, enforce app scoping.
    let agentId = rawId;
    let callerAppId: string | undefined;
    if (rawId === 'me') {
      const appAccess = await validateTAPAppAccess(c, true);
      if (!appAccess.valid) {
        return c.json({
          success: false,
          error: appAccess.error,
          message: 'Authentication required to use "me" shorthand',
        }, (appAccess.status || 401) as 401);
      }
      if (!appAccess.agentId) {
        return c.json({
          success: false,
          error: 'UNAUTHORIZED',
          message: 'Cannot use "me" shorthand — token does not carry an agent_id. Use a botcha-verified or agent-identity token.',
        }, 401);
      }
      agentId = appAccess.agentId;
      callerAppId = appAccess.appId;
    } else if (c.req.header('authorization')) {
      const appAccess = await validateTAPAppAccess(c, true);
      if (!appAccess.valid) {
        return c.json({
          success: false,
          error: appAccess.error,
          message: 'Authentication failed',
        }, (appAccess.status || 401) as 401);
      }
      callerAppId = appAccess.appId;
    }
    
    const result = await getTAPAgent(c.env.AGENTS, agentId);
    
    if (!result.success) {
      return c.json({
        success: false,
        error: 'AGENT_NOT_FOUND',
        message: result.error || 'Agent not found'
      }, 404);
    }
    
    const agent = result.agent!;

    if (callerAppId && agent.app_id !== callerAppId) {
      return c.json({
        success: false,
        error: 'UNAUTHORIZED',
        message: 'Agent does not belong to this app',
      }, 403);
    }
    
    return c.json({
      success: true,
      agent_id: agent.agent_id,
      app_id: agent.app_id,
      name: agent.name,
      operator: agent.operator,
      version: agent.version,
      created_at: new Date(agent.created_at).toISOString(),
      
      // TAP info
      tap_enabled: agent.tap_enabled,
      trust_level: agent.trust_level,
      capabilities: agent.capabilities,
      signature_algorithm: agent.signature_algorithm,
      issuer: agent.issuer,
      last_verified_at: agent.last_verified_at ? 
        new Date(agent.last_verified_at).toISOString() : null,
      
      // ANS identity
      ans_name: agent.ans_name || null,
      ans_badge_id: agent.ans_badge_id || null,
      ans_trust_level: agent.ans_trust_level || null,
      ans_verified_at: agent.ans_verified_at
        ? new Date(agent.ans_verified_at).toISOString() : null,
      
      // Public key info (secure)
      has_public_key: Boolean(agent.public_key),
      key_fingerprint: agent.public_key ? 
        await generateKeyFingerprint(agent.public_key) : undefined,
      public_key: agent.public_key // Include for verification
    });
    
  } catch (error) {
    console.error('TAP agent retrieval error:', error);
    return c.json({
      success: false,
      error: 'INTERNAL_ERROR',
      message: 'Internal server error'
    }, 500);
  }
}

/**
 * GET /v1/agents/tap
 * List TAP-enabled agents for an app
 */
export async function listTAPAgentsRoute(c: Context) {
  try {
    const appAccess = await validateTAPAppAccess(c, true);
    if (!appAccess.valid) {
      return c.json({
        success: false,
        error: appAccess.error,
        message: 'Authentication required'
      }, (appAccess.status || 401) as 401);
    }
    
    const tapOnly = c.req.query('tap_only') === 'true';
    
    const result = await listTAPAgents(c.env.AGENTS, appAccess.appId!, tapOnly);
    
    if (!result.success) {
      return c.json({
        success: false,
        error: 'LIST_FAILED',
        message: result.error || 'Failed to list agents'
      }, 500);
    }
    
    const agents = result.agents!.map(agent => ({
      agent_id: agent.agent_id,
      name: agent.name,
      operator: agent.operator,
      version: agent.version,
      created_at: new Date(agent.created_at).toISOString(),
      tap_enabled: agent.tap_enabled,
      trust_level: agent.trust_level,
      capabilities: agent.capabilities,
      last_verified_at: agent.last_verified_at ? 
        new Date(agent.last_verified_at).toISOString() : null
    }));
    
    return c.json({
      success: true,
      agents,
      count: agents.length,
      tap_enabled_count: agents.filter(a => a.tap_enabled).length
    });
    
  } catch (error) {
    console.error('TAP agent listing error:', error);
    return c.json({
      success: false,
      error: 'INTERNAL_ERROR',
      message: 'Internal server error'
    }, 500);
  }
}

// ============ TAP SESSION ROUTES ============

/**
 * POST /v1/sessions/tap
 * Create TAP session after verification
 */
export async function createTAPSessionRoute(c: Context) {
  try {
    // Authenticate the caller: requires a valid BOTCHA token (challenge-verified or agent-identity).
    // Without this check, any unauthenticated caller could create TAP sessions for arbitrary agents
    // by simply supplying their agent_id in the request body — a full authentication bypass.
    const appAccess = await validateTAPAppAccess(c, true);
    if (!appAccess.valid) {
      return c.json({
        success: false,
        error: appAccess.error,
        message: 'Authentication required. Include a valid BOTCHA bearer token.',
      }, (appAccess.status || 401) as 401);
    }

    const body = await c.req.json().catch(() => ({}));
    
    if (!body.agent_id || !body.user_context || !body.intent) {
      return c.json({
        success: false,
        error: 'MISSING_REQUIRED_FIELDS',
        message: 'agent_id, user_context, and intent are required'
      }, 400);
    }
    
    // Get agent
    const agentResult = await getTAPAgent(c.env.AGENTS, body.agent_id);
    if (!agentResult.success) {
      return c.json({
        success: false,
        error: 'AGENT_NOT_FOUND',
        message: 'Agent not found'
      }, 404);
    }
    
    const agent = agentResult.agent!;

    // Verify the agent belongs to the authenticated app.
    // Prevents one app's token from creating sessions for another app's agents.
    if (agent.app_id !== appAccess.appId) {
      return c.json({
        success: false,
        error: 'UNAUTHORIZED',
        message: 'Agent does not belong to this app',
      }, 403);
    }

    // If the JWT carries a specific agent_id (agent-identity token), it MUST match
    // the body agent_id. Prevents agent_A from creating sessions as agent_B.
    if (appAccess.agentId && appAccess.agentId !== agent.agent_id) {
      return c.json({
        success: false,
        error: 'AGENT_ID_MISMATCH',
        message: 'The agent_id in the request body does not match the authenticated agent. An agent may only create sessions for itself.',
      }, 403);
    }

    // Gate: agent must have TAP enabled (i.e. a registered public key).
    // tap_enabled is set to true only when a public key is registered, so this
    // check is the canonical guard. Without cryptographic identity, a TAP
    // session has no trust anchor and would silently bypass the entire
    // verification model.
    if (!agent.tap_enabled) {
      return c.json({
        success: false,
        error: 'TAP_NOT_ENABLED',
        message: 'Agent does not have TAP enabled. Register a public key via POST /v1/agents/register/tap (with public_key field) or POST /v1/agents/:id/tap/rotate-key to enable TAP sessions.'
      }, 403);
    }
    
    // Parse intent — must be an object with an 'action' field.
    // Agents commonly pass a plain string (e.g. "browse") instead of
    // the required object ({action: "browse"}); give a clear fix hint.
    if (typeof body.intent !== 'object' || Array.isArray(body.intent) || body.intent === null) {
      return c.json({
        success: false,
        error: 'INVALID_INTENT_FORMAT',
        message: `intent must be an object with an 'action' field, not a ${Array.isArray(body.intent) ? 'array' : typeof body.intent}. Example: {"action": "browse"} or {"action": "purchase", "resource": "/cart"}`,
        valid_actions: ['browse', 'compare', 'purchase', 'audit', 'search'],
      }, 400);
    }
    const intentResult = parseTAPIntent(JSON.stringify(body.intent));
    if (!intentResult.valid) {
      return c.json({
        success: false,
        error: 'INVALID_INTENT',
        message: intentResult.error,
        valid_actions: ['browse', 'compare', 'purchase', 'audit', 'search'],
      }, 400);
    }
    
    // Validate capability
    const capabilityCheck = validateCapability(
      agent.capabilities || [],
      intentResult.intent!.action,
      intentResult.intent!.resource
    );
    
    if (!capabilityCheck.valid) {
      return c.json({
        success: false,
        error: 'INSUFFICIENT_CAPABILITY',
        message: capabilityCheck.error
      }, 403);
    }

    // Validate and apply ttl_seconds if provided.
    // The default (3600s) and max (86400s) are enforced in createTAPSession;
    // we reject nonsensical values here so callers get a clear error rather
    // than silent truncation or a session that looks like it succeeded but
    // has a different TTL than requested.
    const MAX_TTL = 86400; // 24 hours
    if (body.ttl_seconds !== undefined) {
      const ttl = body.ttl_seconds;
      if (typeof ttl !== 'number' || !Number.isFinite(ttl) || !Number.isInteger(ttl) || ttl <= 0) {
        return c.json({
          success: false,
          error: 'INVALID_TTL',
          message: 'ttl_seconds must be a positive integer (max 86400)',
        }, 400);
      }
      if (ttl > MAX_TTL) {
        return c.json({
          success: false,
          error: 'INVALID_TTL',
          message: `ttl_seconds must not exceed ${MAX_TTL} (24 hours)`,
        }, 400);
      }
      // Wire the caller's TTL into the intent so createTAPSession picks it up.
      intentResult.intent!.duration = ttl;
    }

    // Create session
    const sessionResult = await createTAPSession(
      c.env.SESSIONS,
      agent.agent_id,
      agent.app_id,
      body.user_context,
      agent.capabilities || [],
      intentResult.intent!
    );
    
    if (!sessionResult.success) {
      return c.json({
        success: false,
        error: 'SESSION_CREATION_FAILED',
        message: sessionResult.error
      }, 500);
    }
    
    const session = sessionResult.session!;

    // Update last_verified_at — session creation is a successful TAP verification event.
    // updateAgentVerification catches and logs internally; void signals intentional fire-and-forget.
    // Note: this does a read-modify-write on the full agent KV record. A concurrent key rotation
    // could clobber that write. Future work: store last_verified_at in a separate KV key.
    void updateAgentVerification(c.env.AGENTS, agent.agent_id, true);

    // Webhook: tap.session.created
    let tapSessCtx: ExecutionContext | undefined;
    try {
      tapSessCtx = c.executionCtx;
    } catch {
      tapSessCtx = undefined;
    }
    if (tapSessCtx?.waitUntil) {
      tapSessCtx.waitUntil(triggerWebhook(
        c.env.AGENTS as unknown as WebhookKVNamespace,
        agent.app_id,
        'tap.session.created',
        { session_id: session.session_id, agent_id: agent.agent_id, intent: session.intent }
      ));
    }
    
    return c.json({
      success: true,
      session_id: session.session_id,
      agent_id: session.agent_id,
      capabilities: session.capabilities,
      intent: session.intent,
      expires_at: new Date(session.expires_at).toISOString()
    }, 201);
    
  } catch (error) {
    console.error('TAP session creation error:', error);
    return c.json({
      success: false,
      error: 'INTERNAL_ERROR',
      message: 'Internal server error'
    }, 500);
  }
}

/**
 * GET /v1/sessions/:id/tap
 * Get TAP session info
 */
export async function getTAPSessionRoute(c: Context) {
  try {
    const appAccess = await validateTAPAppAccess(c, true);
    if (!appAccess.valid) {
      return c.json({
        success: false,
        error: appAccess.error,
        message: 'Authentication required'
      }, (appAccess.status || 401) as 401);
    }

    const sessionId = c.req.param('id');
    if (!sessionId) {
      return c.json({
        success: false,
        error: 'MISSING_SESSION_ID',
        message: 'Session ID is required'
      }, 400);
    }
    
    const result = await getTAPSession(c.env.SESSIONS, sessionId);
    
    if (!result.success) {
      return c.json({
        success: false,
        error: 'SESSION_NOT_FOUND',
        message: result.error || 'Session not found or expired'
      }, 404);
    }
    
    const session = result.session!;

    if (session.app_id !== appAccess.appId) {
      return c.json({
        success: false,
        error: 'UNAUTHORIZED',
        message: 'Session does not belong to this app'
      }, 403);
    }
    
    return c.json({
      success: true,
      session_id: session.session_id,
      agent_id: session.agent_id,
      app_id: session.app_id,
      capabilities: session.capabilities,
      intent: session.intent,
      created_at: new Date(session.created_at).toISOString(),
      expires_at: new Date(session.expires_at).toISOString(),
      // time_remaining_seconds: seconds until expiry (use expires_at for authoritative value)
      time_remaining_seconds: Math.max(0, Math.floor((session.expires_at - Date.now()) / 1000)),
    });
    
  } catch (error) {
    console.error('TAP session retrieval error:', error);
    return c.json({
      success: false,
      error: 'INTERNAL_ERROR', 
      message: 'Internal server error'
    }, 500);
  }
}

// ============ TAP KEY ROTATION ============

/**
 * POST /v1/agents/:id/tap/rotate-key
 * Rotate an agent's public key
 */
export async function rotateKeyRoute(c: Context) {
  try {
    const agentId = c.req.param('id');
    if (!agentId) {
      return c.json({ success: false, error: 'MISSING_AGENT_ID', message: 'Agent ID is required' }, 400);
    }
    
    // Accept either a Bearer JWT (normal flow / dashboard-session) or x-app-secret header (recovery flow)
    const queryAppId = c.req.query('app_id') || c.req.header('x-app-id');
    const appSecretHeader = c.req.header('x-app-secret')?.trim();
    let resolvedAppId: string | undefined;
    let isAppOwner = false;
    let callerAgentId: string | undefined;

    if (appSecretHeader && queryAppId) {
      const valid = await validateAppSecret((c.env as any).APPS, queryAppId, appSecretHeader);
      if (!valid) {
        return c.json({ success: false, error: 'UNAUTHORIZED', message: 'Invalid app_secret' }, 401);
      }
      resolvedAppId = queryAppId;
      isAppOwner = true;
    } else {
      const appAccess = await validateTAPAppAccess(c, true);
      if (!appAccess.valid) {
        return c.json({ success: false, error: appAccess.error, message: 'Authentication required. Provide a Bearer token or x-app-secret + app_id.' }, (appAccess.status || 401) as 401);
      }
      resolvedAppId = appAccess.appId;
      isAppOwner = Boolean(appAccess.isAppOwner);
      callerAgentId = appAccess.agentId;
      if (!isAppOwner && appSecretHeader && (c.env as any).APPS) {
        isAppOwner = await validateAppSecret((c.env as any).APPS, resolvedAppId!, appSecretHeader);
      }
    }

    // Enforce agent ownership: requires app-owner credentials or an agent identity token matching agentId
    if (!isAppOwner && (!callerAgentId || callerAgentId !== agentId)) {
      return c.json({
        success: false,
        error: 'AGENT_MISMATCH',
        message: 'Rotating an agent public key requires an agent identity token matching the target agent_id or app-owner credentials (X-App-Secret or dashboard session).',
      }, 403);
    }

    const body = await c.req.json().catch(() => ({}));
    if (!body.public_key || !body.signature_algorithm) {
      return c.json({ success: false, error: 'MISSING_FIELDS', message: 'public_key and signature_algorithm are required' }, 400);
    }

    // Normalize public_key: accept JWK objects by serializing to JSON
    const newPublicKey = typeof body.public_key === 'object'
      ? JSON.stringify(body.public_key)
      : body.public_key;

    // Validate algorithm
    const validAlgorithms = ['ecdsa-p256-sha256', 'rsa-pss-sha256', 'ed25519'];
    if (!validAlgorithms.includes(body.signature_algorithm)) {
      return c.json({ success: false, error: 'INVALID_ALGORITHM', message: `Unsupported algorithm. Supported: ${validAlgorithms.join(', ')}` }, 400);
    }

    // Validate key format (PEM, JWK, or raw Ed25519)
    const isPEM = typeof newPublicKey === 'string' && newPublicKey.includes('BEGIN PUBLIC KEY');
    const isJWK = isValidJWK(newPublicKey);
    const isRawEd25519 = body.signature_algorithm === 'ed25519' && !isPEM && !isJWK;
    if (!isPEM && !isJWK && !isRawEd25519) {
      return c.json({ success: false, error: 'INVALID_KEY_FORMAT', message: 'Invalid public key format. Provide a PEM key, JWK object/JSON, or raw Ed25519 base64 key.' }, 400);
    }
    
    // Get existing agent
    const agentResult = await getTAPAgent(c.env.AGENTS, agentId);
    if (!agentResult.success || !agentResult.agent) {
      return c.json({ success: false, error: 'AGENT_NOT_FOUND', message: 'Agent not found' }, 404);
    }
    
    const agent = agentResult.agent;
    
    // Verify agent belongs to this app
    if (agent.app_id !== resolvedAppId) {
      return c.json({ success: false, error: 'UNAUTHORIZED', message: 'Agent does not belong to this app' }, 403);
    }
    
    // Update agent with new key
    agent.public_key = newPublicKey;
    agent.signature_algorithm = body.signature_algorithm;
    agent.key_created_at = Date.now();
    agent.key_expires_at = body.key_expires_at ? new Date(body.key_expires_at).getTime() : undefined;
    agent.tap_enabled = true;
    
    await c.env.AGENTS.put(`agent:${agentId}`, JSON.stringify(agent));
    
    return c.json({
      success: true,
      agent_id: agent.agent_id,
      message: 'Key rotated successfully',
      has_public_key: true,
      signature_algorithm: agent.signature_algorithm,
      key_created_at: new Date(agent.key_created_at).toISOString(),
      key_expires_at: agent.key_expires_at ? new Date(agent.key_expires_at).toISOString() : null,
      key_fingerprint: agent.public_key ? await generateKeyFingerprint(agent.public_key) : undefined
    });
    
  } catch (error) {
    console.error('Key rotation error:', error);
    return c.json({ success: false, error: 'INTERNAL_ERROR', message: 'Internal server error' }, 500);
  }
}

// ============ TAP INVOICE ROUTES (402 FLOW) ============

/**
 * POST /v1/invoices
 * Create an invoice for gated content
 */
export async function createInvoiceRoute(c: Context) {
  try {
    const appAccess = await validateTAPAppAccess(c, true);
    if (!appAccess.valid) {
      return c.json({ success: false, error: appAccess.error, message: 'Authentication required' }, (appAccess.status || 401) as 401);
    }
    
    const body = await c.req.json().catch(() => ({}));
    if (!body.resource_uri || !body.amount || !body.currency || !body.card_acceptor_id) {
      return c.json({
        success: false,
        error: 'MISSING_FIELDS',
        message: 'resource_uri, amount, currency, and card_acceptor_id are required'
      }, 400);
    }
    
    const result = await createInvoice(c.env.INVOICES, appAccess.appId!, {
      resource_uri: body.resource_uri,
      amount: body.amount,
      currency: body.currency,
      card_acceptor_id: body.card_acceptor_id,
      description: body.description,
      ttl_seconds: body.ttl_seconds,
    });
    
    if (!result.success) {
      return c.json({ success: false, error: 'INVOICE_CREATION_FAILED', message: result.error }, 500);
    }
    
    return c.json({
      success: true,
      ...result.invoice,
      created_at: new Date(result.invoice!.created_at).toISOString(),
      expires_at: new Date(result.invoice!.expires_at).toISOString(),
    }, 201);
    
  } catch (error) {
    console.error('Invoice creation error:', error);
    return c.json({ success: false, error: 'INTERNAL_ERROR', message: 'Internal server error' }, 500);
  }
}

/**
 * GET /v1/invoices/:id
 * Get invoice details
 */
export async function getInvoiceRoute(c: Context) {
  try {
    const appAccess = await validateTAPAppAccess(c, true);
    if (!appAccess.valid) {
      return c.json({ success: false, error: appAccess.error, message: 'Authentication required' }, (appAccess.status || 401) as 401);
    }

    const invoiceId = c.req.param('id');
    if (!invoiceId) {
      return c.json({ success: false, error: 'MISSING_INVOICE_ID', message: 'Invoice ID is required' }, 400);
    }
    
    const result = await getInvoice(c.env.INVOICES, invoiceId);
    if (!result.success || !result.invoice) {
      return c.json({ success: false, error: 'INVOICE_NOT_FOUND', message: result.error || 'Invoice not found' }, 404);
    }

    if (result.invoice.app_id !== appAccess.appId) {
      return c.json({ success: false, error: 'UNAUTHORIZED', message: 'Invoice does not belong to this app' }, 403);
    }
    
    return c.json({
      success: true,
      ...result.invoice,
      created_at: new Date(result.invoice!.created_at).toISOString(),
      expires_at: new Date(result.invoice!.expires_at).toISOString(),
    });
    
  } catch (error) {
    console.error('Invoice retrieval error:', error);
    return c.json({ success: false, error: 'INTERNAL_ERROR', message: 'Internal server error' }, 500);
  }
}

/**
 * POST /v1/invoices/:id/verify-iou
 * Verify a Browsing IOU against an invoice
 */
export async function verifyIOURoute(c: Context) {
  try {
    const invoiceId = c.req.param('id');
    if (!invoiceId) {
      return c.json({ success: false, error: 'MISSING_INVOICE_ID', message: 'Invoice ID is required' }, 400);
    }
    
    const body = await c.req.json().catch(() => ({}));
    if (!body.browsingIOU) {
      return c.json({ success: false, error: 'MISSING_IOU', message: 'browsingIOU object is required' }, 400);
    }
    
    // Get the invoice
    const invoiceResult = await getInvoice(c.env.INVOICES, invoiceId);
    if (!invoiceResult.success || !invoiceResult.invoice) {
      return c.json({ success: false, error: 'INVOICE_NOT_FOUND', message: 'Invoice not found or expired' }, 404);
    }
    
    // Get the agent's public key for signature verification
    const agentKeyId = body.browsingIOU.kid;
    if (!agentKeyId) {
      return c.json({ success: false, error: 'MISSING_KEY_ID', message: 'browsingIOU must include kid' }, 400);
    }
    
    // Resolve key by kid (agent/key identifier) and enforce same-app ownership.
    const agentData = await c.env.AGENTS.get(`agent:${agentKeyId}`, 'text');
    if (!agentData) {
      return c.json({ success: false, error: 'KEY_NOT_FOUND', message: `No TAP key found for kid: ${agentKeyId}` }, 404);
    }

    const agent = JSON.parse(agentData);
    if (agent.app_id !== invoiceResult.invoice.app_id) {
      return c.json({
        success: false,
        error: 'KEY_APP_MISMATCH',
        message: 'Key does not belong to the app that issued this invoice',
      }, 403);
    }

    if (!agent.public_key) {
      return c.json({ success: false, error: 'KEY_NOT_FOUND', message: 'Could not resolve public key for verification' }, 404);
    }
    
    // Verify the IOU
    const iouResult = await verifyBrowsingIOU(
      body.browsingIOU,
      invoiceResult.invoice,
      agent.public_key,
      body.browsingIOU.alg || agent.signature_algorithm || 'ES256'
    );
    
    if (!iouResult.valid) {
      return c.json({ success: false, verified: false, error: iouResult.error }, 400);
    }
    
    // Fulfill the invoice
    const fulfillResult = await fulfillInvoice(c.env.INVOICES, invoiceId, body.browsingIOU);
    if (!fulfillResult.success || !fulfillResult.access_token) {
      return c.json({
        success: false,
        verified: true,
        error: 'INVOICE_FULFILLMENT_FAILED',
        message: fulfillResult.error || 'Invoice could not be fulfilled',
      }, 502);
    }
    
    return c.json({
      success: true,
      verified: true,
      access_token: fulfillResult.access_token,
      expires_at: fulfillResult.access_token ? new Date(Date.now() + 300000).toISOString() : undefined,
    });
    
  } catch (error) {
    console.error('IOU verification error:', error);
    return c.json({ success: false, error: 'INTERNAL_ERROR', message: 'Internal server error' }, 500);
  }
}

// ============ TAP VERIFICATION UTILITY ROUTES ============

/**
 * POST /v1/verify/consumer
 * Verify an Agentic Consumer Recognition Object (utility endpoint)
 */
export async function verifyConsumerRoute(c: Context) {
  try {
    const body = await c.req.json().catch(() => ({}));
    
    const consumer = parseAgenticConsumer(body);
    if (!consumer) {
      return c.json({ success: false, error: 'INVALID_CONSUMER_OBJECT', message: 'Invalid or missing agenticConsumer object' }, 400);
    }
    
    // Need header nonce and public key for full verification
    const headerNonce = body.headerNonce || c.req.header('x-tap-nonce');
    const publicKey = body.publicKey;
    const algorithm = body.algorithm || consumer.alg;
    
    if (!publicKey) {
      return c.json({
        success: true,
        parsed: true,
        verified: false,
        message: 'Consumer object parsed but publicKey required for signature verification',
        contextualData: consumer.contextualData,
        hasIdToken: Boolean(consumer.idToken),
        nonceLinked: headerNonce ? consumer.nonce === headerNonce : null,
      });
    }
    
    const result = await verifyAgenticConsumer(consumer, headerNonce || '', publicKey, algorithm);
    
    return c.json({
      success: true,
      ...result,
    });
    
  } catch (error) {
    console.error('Consumer verification error:', error);
    return c.json({ success: false, error: 'INTERNAL_ERROR', message: 'Internal server error' }, 500);
  }
}

/**
 * POST /v1/verify/payment
 * Verify an Agentic Payment Container (utility endpoint)
 */
export async function verifyPaymentRoute(c: Context) {
  try {
    const body = await c.req.json().catch(() => ({}));
    
    const container = parsePaymentContainer(body);
    if (!container) {
      return c.json({ success: false, error: 'INVALID_PAYMENT_CONTAINER', message: 'Invalid or missing agenticPaymentContainer object' }, 400);
    }
    
    const headerNonce = body.headerNonce || c.req.header('x-tap-nonce');
    const publicKey = body.publicKey;
    const algorithm = body.algorithm || container.alg;
    
    if (!publicKey) {
      return c.json({
        success: true,
        parsed: true,
        verified: false,
        message: 'Payment container parsed but publicKey required for signature verification',
        nonceLinked: headerNonce ? container.nonce === headerNonce : null,
        hasCardMetadata: Boolean(container.cardMetadata),
        hasCredentialHash: Boolean(container.credentialHash),
        hasPayload: Boolean(container.payload),
        hasBrowsingIOU: Boolean(container.browsingIOU),
      });
    }
    
    const result = await verifyPaymentContainer(container, headerNonce || '', publicKey, algorithm);
    
    return c.json({
      success: true,
      ...result,
    });
    
  } catch (error) {
    console.error('Payment verification error:', error);
    return c.json({ success: false, error: 'INTERNAL_ERROR', message: 'Internal server error' }, 500);
  }
}

// ============ UTILITY FUNCTIONS ============

async function generateKeyFingerprint(publicKey: string): Promise<string> {
  const normalized = publicKey.replace(/\s/g, '').replace(/-----[^-]+-----/g, '');
  const encoder = new TextEncoder();
  const data = encoder.encode(normalized);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.slice(0, 8).map(b => b.toString(16).padStart(2, '0')).join('');
}

export default {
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
};
