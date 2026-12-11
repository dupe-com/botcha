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
 * Parse an IPv6 address (without brackets or zone ID) into 8 16-bit integer hextets.
 * Supports `::` compression and dotted-quad IPv4 tails (e.g., `::ffff:127.0.0.1`, `::127.0.0.1`).
 * Returns `null` if the string is not a syntactically valid IPv6 literal.
 */
function parseIPv6Hextets(ipv6: string): number[] | null {
  let normalized = ipv6.toLowerCase();
  if (!normalized) return null;

  // Handle dotted-quad IPv4 tail (e.g. ::ffff:127.0.0.1, ::127.0.0.1, 64:ff9b:1::127.0.0.1)
  if (normalized.includes('.')) {
    const lastColon = normalized.lastIndexOf(':');
    if (lastColon === -1) return null;
    const prefix = normalized.slice(0, lastColon);
    const ipv4Part = normalized.slice(lastColon + 1);
    const octets = ipv4Part.split('.');
    if (octets.length !== 4) return null;
    const nums = octets.map((o) => (/^\d{1,3}$/.test(o) ? Number(o) : NaN));
    if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;

    const hi = ((nums[0] << 8) | nums[1]).toString(16);
    const lo = ((nums[2] << 8) | nums[3]).toString(16);
    normalized = `${prefix}:${hi}:${lo}`;
  }

  const dcParts = normalized.split('::');
  if (dcParts.length > 2) return null;

  const parseGroups = (part: string): number[] | null => {
    if (part === '') return [];
    const groups = part.split(':');
    const out: number[] = [];
    for (const group of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
      out.push(parseInt(group, 16));
    }
    return out;
  };

  if (dcParts.length === 2) {
    const left = parseGroups(dcParts[0]);
    const right = parseGroups(dcParts[1]);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    return [...left, ...new Array<number>(missing).fill(0), ...right];
  }

  const groups = parseGroups(dcParts[0]);
  if (!groups || groups.length !== 8) return null;
  return groups;
}

export function isPrivateIPv6(hostname: string): boolean {
  const h = stripIPv6Brackets(hostname);
  if (!h.includes(':')) return false;

  // Strip optional zone ID (e.g., fe80::1%eth0)
  const clean = h.split('%')[0];
  const hextets = parseIPv6Hextets(clean);
  // Fail closed on unparseable IPv6-like strings
  if (!hextets) return true;

  const [h0, h1, h2, h3, h4, h5, h6, h7] = hextets;

  // 0000::/16 — covers ::, ::1, IPv4-compatible (::0.0.0.0/96), IPv4-mapped (::ffff:0:0/96),
  // and IPv4-translated SIIT (::ffff:0:0:0/96)
  if (h0 === 0) {
    // IPv4-mapped IPv6 (::ffff:0:0/96): validate the embedded IPv4 address
    if (h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff) {
      const embeddedIPv4 = `${(h6 >> 8) & 0xff}.${h6 & 0xff}.${(h7 >> 8) & 0xff}.${h7 & 0xff}`;
      return isPrivateIPv4(embeddedIPv4);
    }
    // Block all other 0000::/16 addresses (::, ::1, ::127.0.0.1, ::169.254.169.254, ::ffff:0:0:0/96, etc.)
    return true;
  }

  // NAT64 well-known prefix (64:ff9b::/96)
  if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) return true;
  // NAT64 local-use prefix (64:ff9b:1::/48)
  if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0x0001) return true;

  // Discard-only prefix (100::/64)
  if (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) return true;

  // 6to4 prefix (2002::/16) — embeds arbitrary IPv4 in h1:h2
  if (h0 === 0x2002) return true;

  // Teredo (2001::/32) and Documentation (2001:db8::/32)
  if (h0 === 0x2001 && (h1 === 0x0000 || h1 === 0x0db8)) return true;

  // fe80::/10 (link-local: fe80..febf)
  if ((h0 & 0xffc0) === 0xfe80) return true;
  // fec0::/10 (deprecated site-local)
  if ((h0 & 0xffc0) === 0xfec0) return true;
  // fc00::/7 (unique local: fc00..fdff)
  if ((h0 & 0xfe00) === 0xfc00) return true;
  // ff00::/8 (multicast)
  if ((h0 & 0xff00) === 0xff00) return true;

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
  let fallbackTimer: ReturnType<typeof setTimeout> | undefined;

  if (!signal && timeoutMs > 0) {
    if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
      // AbortSignal.timeout stays active across response body streaming (response.json()/text())
      signal = AbortSignal.timeout(timeoutMs);
    } else {
      const controller = new AbortController();
      signal = controller.signal;
      fallbackTimer = setTimeout(() => controller.abort(), timeoutMs);
      (fallbackTimer as { unref?: () => void }).unref?.();
    }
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
  } catch (err) {
    if (fallbackTimer !== undefined) {
      clearTimeout(fallbackTimer);
    }
    throw err;
  }
}
