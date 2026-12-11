/**
 * Shared SSRF-safe URL validation and outbound fetch guard for Cloudflare Workers.
 *
 * Defends against:
 * - IPv4 private, loopback, link-local (cloud metadata 169.254.169.254), CGNAT, multicast, reserved ranges
 * - IPv6 loopback (::1), unspecified (::), link-local (fe80::/10), unique-local (fc00::/7),
 *   multicast (ff00::/8), NAT64, and IPv4-mapped IPv6 (::ffff:127.0.0.1 / ::ffff:7f00:1)
 *   — including WHATWG URL bracketed hostnames like `[::1]`
 * - Non-HTTPS schemes and embedded credentials (user:pass@host)
 * - HTTP redirect bypasses (redirect: 'manual' + explicit rejection of 3xx)
 * - Unbounded hangs (AbortSignal.timeout)
 */

export interface ExternalUrlValidationOptions {
  /** Allow http:// in addition to https:// (default: false) */
  allowHttp?: boolean;
  /** Allow targeting botcha.ai itself (default: false) */
  allowSelf?: boolean;
}

export type ExternalUrlValidationResult =
  | { valid: true; url: URL; normalizedUrl: string }
  | { valid: false; error: 'INVALID_URL' | 'UNSAFE_URL'; message: string };

export function stripIPv6Brackets(hostname: string): string {
  const h = hostname.trim().toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) {
    return h.slice(1, -1);
  }
  return h;
}

export function isPrivateIPv4(hostname: string): boolean {
  const parts = hostname.split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => {
    if (!/^\d{1,3}$/.test(p)) return NaN;
    return Number(p);
  });
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;

  const [a, b] = nums;
  if (a === 0) return true; // 0.0.0.0/8 ("this network")
  if (a === 10) return true; // 10.0.0.0/8 (RFC 1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC 1918)
  if (a === 192 && b === 0 && nums[2] === 0) return true; // 192.0.0.0/24 (IETF protocol)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC 1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255
  return false;
}

/**
 * Extract an embedded IPv4 address from IPv4-mapped IPv6 forms:
 * - `::ffff:127.0.0.1`
 * - `::ffff:7f00:1` (WHATWG URL canonical form!)
 * - `0:0:0:0:0:ffff:7f00:1`
 */
function extractMappedIPv4(ipv6: string): string | null {
  const lower = ipv6.toLowerCase();
  const mappedMatch = lower.match(/^(?:::|(?:0+:){5})ffff:(.+)$/);
  if (!mappedMatch) return null;
  const tail = mappedMatch[1];

  // Dotted-quad form: ::ffff:127.0.0.1
  if (tail.includes('.')) {
    return tail;
  }

  // Canonical hex form: ::ffff:7f00:1 or ::ffff:7f00:0001
  const hexParts = tail.split(':');
  if (hexParts.length === 2 && /^[0-9a-f]{1,4}$/.test(hexParts[0]) && /^[0-9a-f]{1,4}$/.test(hexParts[1])) {
    const hi = parseInt(hexParts[0], 16);
    const lo = parseInt(hexParts[1], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }

  return null;
}

export function isPrivateIPv6(hostname: string): boolean {
  const h = stripIPv6Brackets(hostname);
  if (!h.includes(':')) return false;

  // Strip optional zone ID (e.g., fe80::1%eth0)
  const clean = h.split('%')[0];

  if (clean === '::' || clean === '::1') return true;
  if (/^(?:0+:){7}0*1$/.test(clean) || /^(?:0+:){7}0+$/.test(clean)) return true;

  // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
  const mapped = extractMappedIPv4(clean);
  if (mapped !== null) {
    // Reject private/reserved IPv4 or unparseable mapped tails conservatively
    return !/^\d+\.\d+\.\d+\.\d+$/.test(mapped) || isPrivateIPv4(mapped);
  }

  // First hextet prefix checks
  const firstGroup = clean.split(':')[0];
  if (firstGroup) {
    const val = parseInt(firstGroup, 16);
    if (!Number.isNaN(val)) {
      // fe80::/10 (link-local: fe80..febf)
      if ((val & 0xffc0) === 0xfe80) return true;
      // fc00::/7 (unique local: fc00..fdff)
      if ((val & 0xfe00) === 0xfc00) return true;
      // ff00::/8 (multicast)
      if ((val & 0xff00) === 0xff00) return true;
      // fec0::/10 (deprecated site-local)
      if ((val & 0xffc0) === 0xfec0) return true;
    }
  }

  // Discard prefix (100::/64) & NAT64 well-known prefix (64:ff9b::/96)
  if (clean.startsWith('100::') || clean.startsWith('64:ff9b::')) return true;

  return false;
}

export function isPrivateOrReservedHost(
  hostname: string,
  options: { allowSelf?: boolean } = {},
): boolean {
  const stripped = stripIPv6Brackets(hostname).replace(/\.+$/, '');
  if (!stripped) return true;

  // Local / internal DNS names
  if (
    stripped === 'localhost' ||
    stripped.endsWith('.localhost') ||
    stripped.endsWith('.local') ||
    stripped.endsWith('.internal') ||
    stripped === '0.0.0.0' ||
    stripped === 'metadata.google.internal' ||
    stripped === 'metadata'
  ) {
    return true;
  }

  // Prevent self-targeting SSRF against botcha.ai unless explicitly allowed
  if (!options.allowSelf && (stripped === 'botcha.ai' || stripped.endsWith('.botcha.ai'))) {
    return true;
  }

  // Reject single-label hostnames (e.g. `http://intranet/` or numeric IP literals like `2130706433`)
  if (!stripped.includes('.') && !stripped.includes(':')) {
    return true;
  }

  if (isPrivateIPv4(stripped) || isPrivateIPv6(stripped)) {
    return true;
  }

  return false;
}

export function validateExternalUrl(
  urlValue: string,
  options: ExternalUrlValidationOptions = {},
): ExternalUrlValidationResult {
  if (typeof urlValue !== 'string' || !urlValue.trim()) {
    return { valid: false, error: 'INVALID_URL', message: 'URL must be a non-empty string' };
  }

  let parsed: URL;
  try {
    parsed = new URL(urlValue);
  } catch {
    return { valid: false, error: 'INVALID_URL', message: 'url must be a valid HTTPS URL' };
  }

  const allowedProtocols = options.allowHttp ? ['https:', 'http:'] : ['https:'];
  if (!allowedProtocols.includes(parsed.protocol)) {
    return { valid: false, error: 'INVALID_URL', message: 'url must use https:// scheme' };
  }

  if (parsed.username || parsed.password) {
    return { valid: false, error: 'UNSAFE_URL', message: 'URLs with embedded credentials are not allowed' };
  }

  if (isPrivateOrReservedHost(parsed.hostname, { allowSelf: options.allowSelf })) {
    return { valid: false, error: 'UNSAFE_URL', message: 'localhost, internal, and private-network URLs are not allowed' };
  }

  return { valid: true, url: parsed, normalizedUrl: parsed.toString() };
}

export interface SafeFetchOptions extends RequestInit {
  timeoutMs?: number;
  allowHttp?: boolean;
  allowSelf?: boolean;
}

/**
 * Perform an SSRF-hardened outbound HTTP fetch:
 * - Validates destination URL (HTTPS only, no private/loopback/IPv6/metadata hosts)
 * - Disables automatic redirects (`redirect: 'manual'`) and rejects 3xx responses
 * - Applies a timeout (default 5000ms) when no AbortSignal is supplied
 */
export async function safeFetch(
  urlValue: string,
  options: SafeFetchOptions = {},
): Promise<Response> {
  const { timeoutMs = 5000, allowHttp = false, allowSelf = false, ...fetchInit } = options;

  const check = validateExternalUrl(urlValue, { allowHttp, allowSelf });
  if (!check.valid) {
    throw new Error(`SSRF_BLOCKED: ${check.message}`);
  }

  let signal = fetchInit.signal;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let controller: AbortController | undefined;

  if (!signal && timeoutMs > 0) {
    controller = new AbortController();
    signal = controller.signal;
    timer = setTimeout(() => controller!.abort(), timeoutMs);
  }

  try {
    const response = await fetch(check.normalizedUrl, {
      ...fetchInit,
      redirect: 'manual',
      signal,
    });

    if (response.status >= 300 && response.status < 400) {
      try {
        await response.body?.cancel();
      } catch {
        // ignore cancel errors
      }
      throw new Error(`SSRF_BLOCKED: Redirect responses (${response.status}) are not allowed`);
    }

    return response;
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}
