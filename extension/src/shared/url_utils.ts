/**
 * URL, origin, and registrable-domain (eTLD+1) utilities.
 * Designed to handle edge cases gracefully: malformed URLs, opaque origins
 * (about:blank, data:, blob:), IP literals, localhost, and same-site subdomains.
 */

const MULTIPART_PUBLIC_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'co.in',
  'net.in',
  'org.in',
  'com.au',
  'net.au',
  'org.au',
  'edu.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.br',
  'com.mx',
  'co.nz',
  'co.za',
]);

const OPAQUE_PREFIXES = ['about:', 'data:', 'blob:', 'javascript:', 'chrome-extension:', 'moz-extension:'];

/**
 * Returns true if the URL represents an opaque, inline, or non-network scheme
 * that should not be falsely classified as a third-party network origin.
 */
export function isOpaqueUrl(rawUrl: string | undefined | null): boolean {
  if (!rawUrl) {
    return true;
  }
  const trimmed = rawUrl.trim().toLowerCase();
  if (!trimmed || trimmed === '#') {
    return true;
  }
  return OPAQUE_PREFIXES.some((prefix) => trimmed.startsWith(prefix));
}

/**
 * Safely parses a potentially malformed or relative URL against a base origin.
 * Never throws; returns null on unparseable inputs.
 */
export function safeParseUrl(rawUrl: string | undefined | null, baseHref?: string): URL | null {
  if (!rawUrl || isOpaqueUrl(rawUrl)) {
    return null;
  }
  try {
    const trimmed = rawUrl.trim();
    if (baseHref && !isOpaqueUrl(baseHref)) {
      return new URL(trimmed, baseHref);
    }
    return new URL(trimmed);
  } catch {
    return null;
  }
}

/**
 * Checks whether a hostname is an IPv4 or IPv6 literal.
 */
function isIpAddress(hostname: string): boolean {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    return true;
  }
  return hostname.includes(':') || (hostname.startsWith('[') && hostname.endsWith(']'));
}

/**
 * Computes an approximate registrable domain (eTLD+1) for same-site comparison.
 * Why: Comparing exact hostnames treats `cdn.example.com` and `www.example.com`
 * as third-party, causing false positives (site breakage). Using eTLD+1 preserves
 * same-site subdomain relationships.
 */
export function getRegistrableDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  if (!clean || clean === 'localhost' || isIpAddress(clean)) {
    return clean;
  }
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) {
    return parts.join('.');
  }
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTIPART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

/**
 * Extracts a displayable domain for audit logging, falling back cleanly for
 * opaque or malformed URLs.
 */
export function extractTargetDomain(rawUrl: string | undefined | null, baseHref?: string): string {
  if (!rawUrl) {
    return '(inline)';
  }
  if (isOpaqueUrl(rawUrl)) {
    const colonIdx = rawUrl.indexOf(':');
    return colonIdx > 0 ? rawUrl.slice(0, colonIdx + 1).toLowerCase() : '(opaque)';
  }
  const parsed = safeParseUrl(rawUrl, baseHref);
  return parsed ? parsed.hostname.toLowerCase() : '(malformed)';
}

/**
 * Determines if targetUrl points to a third-party registrable domain relative
 * to pageOriginOrUrl. Opaque URLs (about:blank, data:, blob:) and malformed URLs
 * return false so they do not trigger spurious origin-mismatch penalties.
 */
export function isThirdPartyOrigin(
  targetUrl: string | undefined | null,
  pageOriginOrUrl: string | undefined | null
): boolean {
  if (!targetUrl || !pageOriginOrUrl || isOpaqueUrl(targetUrl)) {
    return false;
  }
  const pageUrl = safeParseUrl(pageOriginOrUrl);
  const resolvedTarget = safeParseUrl(targetUrl, pageUrl?.href ?? pageOriginOrUrl);
  if (!pageUrl || !resolvedTarget) {
    return false;
  }
  if (resolvedTarget.protocol !== 'http:' && resolvedTarget.protocol !== 'https:') {
    return false;
  }
  const pageReg = getRegistrableDomain(pageUrl.hostname);
  const targetReg = getRegistrableDomain(resolvedTarget.hostname);
  return Boolean(pageReg && targetReg && pageReg !== targetReg);
}

/**
 * Truncates long payloads/evidence strings for compact JSON audit logs.
 */
export function truncateEvidence(value: string, maxLen = 160): string {
  if (value.length <= maxLen) {
    return value;
  }
  return `${value.slice(0, maxLen - 3)}...`;
}
