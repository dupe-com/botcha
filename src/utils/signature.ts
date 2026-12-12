import crypto from 'crypto';

interface AgentDirectory {
  keys: {
    id: string;
    publicKey: string;
    algorithm: string;
  }[];
  agent: string;
  provider: string;
}

// Cache for fetched public keys
const keyCache = new Map<string, { keys: AgentDirectory; fetchedAt: number }>();
const CACHE_TTL = 3600000; // 1 hour
const MAX_KEY_CACHE_SIZE = 500;
const DIRECTORY_FETCH_TIMEOUT_MS = 5000;

/**
 * Validate that a directory URL is safe against SSRF:
 * - Must use https://
 * - Must not contain embedded credentials
 * - Must not target localhost, private/loopback/link-local/metadata IPs, or IPv6 literals
 */
function isSafeDirectoryUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:') {
      return false;
    }
    if (parsed.username || parsed.password) {
      return false;
    }

    const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
    if (!hostname) {
      return false;
    }

    // Block localhost, internal, and cloud metadata hostnames
    if (
      hostname === 'localhost' ||
      hostname.endsWith('.localhost') ||
      hostname.endsWith('.local') ||
      hostname.endsWith('.internal') ||
      hostname === 'metadata.google.internal' ||
      hostname === 'metadata.goog'
    ) {
      return false;
    }

    // Block all IPv6 literals (loopback ::1, link-local fe80::, unique-local fc00::, IPv4-mapped ::ffff:, etc.)
    if (hostname.includes(':')) {
      return false;
    }

    // Block private/loopback/link-local/metadata/reserved IPv4 literals
    const ipv4Match = hostname.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4Match) {
      const [a, b, c, d] = ipv4Match.slice(1).map(Number);
      if (a > 255 || b > 255 || c > 255 || d > 255) {
        return false;
      }
      if (
        a === 0 || // 0.0.0.0/8
        a === 10 || // 10.0.0.0/8 (RFC 1918)
        (a === 100 && b >= 64 && b <= 127) || // 100.64.0.0/10 (CGNAT)
        a === 127 || // 127.0.0.0/8 (loopback)
        (a === 169 && b === 254) || // 169.254.0.0/16 (link-local / cloud metadata)
        (a === 172 && b >= 16 && b <= 31) || // 172.16.0.0/12 (RFC 1918)
        (a === 192 && b === 168) || // 192.168.0.0/16 (RFC 1918)
        (a === 198 && (b === 18 || b === 19)) || // 198.18.0.0/15 (benchmarking)
        a >= 224 // multicast & reserved
      ) {
        return false;
      }
    }

    return true;
  } catch {
    return false;
  }
}

/**
 * Verify a Web Bot Auth signature
 * 
 * Expected headers:
 * - Signature-Agent: https://provider.com/.well-known/http-message-signatures-directory
 * - Signature: <signature-params>
 * - Signature-Input: <signature-input>
 */
export async function verifyWebBotAuth(
  headers: Record<string, string | string[] | undefined>,
  method: string,
  path: string,
  body?: string
): Promise<{ valid: boolean; agent?: string; provider?: string; error?: string }> {
  
  const signatureAgent = headers['signature-agent'] as string;
  const signature = headers['signature'] as string;
  const signatureInput = headers['signature-input'] as string;
  
  if (!signatureAgent) {
    return { valid: false, error: 'Missing Signature-Agent header' };
  }
  
  if (!signature || !signatureInput) {
    return { valid: false, error: 'Missing Signature or Signature-Input header' };
  }
  
  try {
    // Fetch the agent's public key directory
    const directory = await fetchAgentDirectory(signatureAgent);
    if (!directory) {
      return { valid: false, error: 'Could not fetch agent directory' };
    }
    
    // Parse signature input to get key ID, covered components, and timestamps
    const parsed = parseSignatureInput(signatureInput);
    if (!parsed) {
      return { valid: false, error: 'Invalid Signature-Input format' };
    }

    // Validate signature timestamps / expiry when present
    const nowSeconds = Math.floor(Date.now() / 1000);
    const clockSkew = 30;
    if (parsed.created !== undefined && parsed.created > nowSeconds + clockSkew) {
      return { valid: false, error: 'Signature timestamp is in the future' };
    }
    if (parsed.expires !== undefined) {
      if (parsed.expires < nowSeconds) {
        return { valid: false, error: 'Signature has expired' };
      }
    } else if (parsed.created !== undefined && nowSeconds - parsed.created > 300) {
      return { valid: false, error: 'Signature has expired' };
    }
    
    // Find the matching key
    const key = directory.keys.find(k => k.id === parsed.keyId);
    if (!key) {
      return { valid: false, error: `Key ${parsed.keyId} not found in directory` };
    }
    
    // Reconstruct the signature base
    const signatureBase = buildSignatureBase(
      headers,
      method,
      path,
      parsed.coveredComponents,
      signatureInput
    );
    
    // Verify the signature
    const isValid = verifySignature(signatureBase, signature, key.publicKey, key.algorithm);
    
    if (isValid) {
      return { 
        valid: true, 
        agent: directory.agent,
        provider: directory.provider,
      };
    } else {
      return { valid: false, error: 'Signature verification failed' };
    }
    
  } catch (err) {
    return { valid: false, error: `Verification error: ${err}` };
  }
}

async function fetchAgentDirectory(url: string): Promise<AgentDirectory | null> {
  if (!isSafeDirectoryUrl(url)) {
    console.error('Rejected unsafe agent directory URL');
    return null;
  }

  // Check cache first
  const now = Date.now();
  const cached = keyCache.get(url);
  if (cached && now - cached.fetchedAt < CACHE_TTL) {
    return cached.keys;
  }
  
  try {
    const response = await fetch(url, {
      headers: { 'Accept': 'application/json' },
      redirect: 'manual',
      signal: AbortSignal.timeout(DIRECTORY_FETCH_TIMEOUT_MS),
    });
    
    if (!response.ok) {
      console.error(`Failed to fetch agent directory: ${response.status}`);
      return null;
    }
    
    const directory = await response.json() as AgentDirectory;
    if (!directory || !Array.isArray(directory.keys)) {
      console.error('Invalid agent directory payload');
      return null;
    }

    // Bound keyCache size (evict expired first, then oldest)
    if (keyCache.size >= MAX_KEY_CACHE_SIZE) {
      for (const [k, v] of keyCache) {
        if (now - v.fetchedAt >= CACHE_TTL) {
          keyCache.delete(k);
        }
      }
      if (keyCache.size >= MAX_KEY_CACHE_SIZE) {
        const oldestKey = keyCache.keys().next().value;
        if (oldestKey !== undefined) {
          keyCache.delete(oldestKey);
        }
      }
    }

    keyCache.set(url, { keys: directory, fetchedAt: now });
    
    return directory;
  } catch (err) {
    console.error(`Error fetching agent directory:`, err);
    return null;
  }
}

function parseSignatureInput(input: string): {
  keyId: string;
  coveredComponents: string[];
  created?: number;
  expires?: number;
} | null {
  // Simplified parser for: sig1=("@method" "@path" "content-type");keyid="key-1";alg="ecdsa-p256-sha256"
  try {
    const match = input.match(/sig\d+=\(([^)]+)\).*keyid="([^"]+)"/);
    if (!match) return null;
    
    const components = match[1].split(' ').map(c => c.replace(/"/g, ''));
    const keyId = match[2];
    const createdMatch = input.match(/created=(\d+)/);
    const expiresMatch = input.match(/expires=(\d+)/);
    
    return {
      keyId,
      coveredComponents: components,
      created: createdMatch ? parseInt(createdMatch[1], 10) : undefined,
      expires: expiresMatch ? parseInt(expiresMatch[1], 10) : undefined,
    };
  } catch {
    return null;
  }
}

function buildSignatureBase(
  headers: Record<string, string | string[] | undefined>,
  method: string,
  path: string,
  components: string[],
  signatureInput: string
): string {
  const lines: string[] = [];
  
  for (const component of components) {
    if (component === '@method') {
      lines.push(`"@method": ${method.toUpperCase()}`);
    } else if (component === '@path') {
      lines.push(`"@path": ${path}`);
    } else if (component === '@authority') {
      lines.push(`"@authority": ${headers['host'] || ''}`);
    } else {
      // Regular header
      const value = headers[component.toLowerCase()];
      if (value) {
        lines.push(`"${component.toLowerCase()}": ${value}`);
      }
    }
  }
  
  lines.push(`"@signature-params": ${signatureInput}`);
  
  return lines.join('\n');
}

function verifySignature(
  signatureBase: string,
  signature: string,
  publicKey: string,
  algorithm: string
): boolean {
  try {
    // Decode base64 signature
    const sigBuffer = Buffer.from(signature.replace(/^sig\d+=:/, '').replace(/:$/, ''), 'base64');
    
    // Create verifier based on algorithm
    let verifyAlg: string;
    if (algorithm.includes('ecdsa')) {
      verifyAlg = 'sha256';
    } else if (algorithm.includes('rsa')) {
      verifyAlg = 'RSA-SHA256';
    } else {
      verifyAlg = 'sha256';
    }
    
    const verify = crypto.createVerify(verifyAlg);
    verify.update(signatureBase);
    
    return verify.verify(publicKey, sigBuffer);
  } catch (err) {
    console.error('Signature verification error:', err);
    return false;
  }
}

// Known trusted providers (allowlist)
export const TRUSTED_PROVIDERS = [
  'anthropic.com',
  'openai.com',
  'api.anthropic.com',
  'api.openai.com',
  'bedrock.amazonaws.com',
  'openclaw.ai',
];

export function isTrustedProvider(url: string): boolean {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:') {
      return false;
    }
    const hostname = parsed.hostname.toLowerCase();
    return TRUSTED_PROVIDERS.some(p => {
      const provider = p.toLowerCase();
      return hostname === provider || hostname.endsWith(`.${provider}`);
    });
  } catch {
    return false;
  }
}

export default { verifyWebBotAuth, isTrustedProvider, TRUSTED_PROVIDERS };
