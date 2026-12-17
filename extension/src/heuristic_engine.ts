/**
 * Heuristic Scoring Engine (Module A - Core Classifier)
 *
 * Computes a deterministic, weighted real-time risk score in [0, 100] across
 * three behavioral dimensions:
 *   1. DOM & Attribute signals (origin mismatch, 1x1 pixels, dynamic tag injection, hidden frames)
 *   2. Payload, URL & Fingerprinting signals (UUIDs, hashed emails, attribution params, Canvas/WebGL/Audio APIs)
 *   3. Storage & Cookie signals (persistent tracking cookies, unprompted Web Storage IDs, storage-to-network correlation)
 *
 * Design Note (Zero External Dependencies):
 * Implemented in pure TypeScript so it runs synchronously inside both the MAIN-world
 * API proxy and the ISOLATED-world DOM MutationObserver with sub-millisecond overhead.
 */

import {
  HeuristicConfig,
  HeuristicInput,
  HeuristicResult,
  HeuristicSignalId,
  HeuristicSignalMatch,
  ScriptCategory,
} from './types';
import {
  extractTargetDomain,
  isOpaqueUrl,
  isThirdPartyOrigin,
  safeParseUrl,
  truncateEvidence,
} from './shared/url_utils';

export const DEFAULT_HEURISTIC_CONFIG: HeuristicConfig = {
  weights: {
    DOM_THIRD_PARTY_ORIGIN: 20,
    DOM_TRACKING_PIXEL: 30,
    DOM_DYNAMIC_TAG_INJECTION: 20,
    DOM_HIDDEN_IFRAME: 25,
    DOM_PREFETCH_PING: 15,
    URL_UUID_IDENTIFIER: 20,
    URL_HASHED_EMAIL: 25,
    URL_CROSS_SITE_TRACKING_PARAMS: 15,
    API_FINGERPRINTING_CALL: 30,
    API_BEACON_OR_EXFIL_PAYLOAD: 15,
    STORAGE_THIRD_PARTY_COOKIE_WRITE: 25,
    STORAGE_UNPROMPTED_WEB_STORAGE: 20,
    STORAGE_PERSISTENT_ID_READ_EXFIL: 15,
  },
  analyticsThreshold: 30,
  trackerThreshold: 60,
};

// RFC 4122 UUIDs and common high-entropy tracking identifier query keys
const UUID_REGEX =
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/i;
const TRACKING_ID_PARAM_REGEX =
  /(?:^|[?&,\s"{])(client_id|cid|uid|user_id|visitor_id|device_id|anon_id|fbp|fbc|_ga|_gid|distinct_id|ajs_anonymous_id)=([a-zA-Z0-9._-]{8,})/i;

// Cryptographic email hashes (MD5 = 32 hex, SHA-1 = 40 hex, SHA-256 = 64 hex)
const HASH_KEY_VALUE_REGEX =
  /(?:email|em|e_hash|hashed_email|hem|sha256|sha1|md5|user_hash|subscriber_id)[=:"'\s]+([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\b/i;
const STANDALONE_EMAIL_HASH_REGEX = /\b([a-f0-9]{32}|[a-f0-9]{64})\b/i;

// Cross-site click attribution & telemetry leakage parameters
const CROSS_SITE_PARAM_REGEX =
  /(?:^|[?&])(gclid|fbclid|msclkid|ttclid|dclid|yclid|mc_eid|utm_source|utm_medium|utm_campaign|dl|dt|sr|vp)=/i;

// Dynamic tag-manager / pixel loader patterns
const TAG_MANAGER_URL_REGEX =
  /(?:gtm\.js|gtag\/js|fbevents\.js|analytics\.js|bat\.js|uwt\.js|clarity\.ms|doubleclick\.net|googlesyndication|adservice|connect\.facebook\.net|snap\.licdn\.com|tiktok\.com\/i18n\/pixel)/i;
const TELEMETRY_PATH_REGEX =
  /\/(?:tr|collect|pixel|beacon|telemetry|track|sync|match|imp|log_event|analytics)(?:[/?#.]|$)/i;
const DYNAMIC_INLINE_LOADER_REGEX =
  /(?:createElement\s*\(\s*['"](?:script|img|iframe)['"]\s*\)|sendBeacon\s*\(|gtm\.start|fbq\s*\(|gtag\s*\()/i;

// Outbound exfiltration payload keys (fingerprint / device telemetry)
const EXFIL_TELEMETRY_KEYS_REGEX =
  /(?:userAgent|screenResolution|screen_res|timezone|canvasHash|webgl|audioFp|hardwareConcurrency|deviceMemory|plugins|fonts|viewport|referrer)/i;

// Tracking cookie names & attributes
const TRACKING_COOKIE_NAME_REGEX =
  /^(_ga|_gid|_gat|_fbp|_fbc|__utm[a-z]|_hjid|_clck|_clsk|ajs_anonymous_id|ajs_user_id|mp_[a-z0-9]+|uid|cid|visitor_id|anon_id|tr_id|sync_id)/i;
const PERSISTENT_COOKIE_ATTR_REGEX = /(?:;\s*(?:max-age\s*=\s*[1-9]\d*|expires\s*=))/i;
const CROSS_SITE_COOKIE_ATTR_REGEX = /(?:;\s*samesite\s*=\s*none)/i;

// Web Storage tracking keys
const STORAGE_TRACKING_KEY_REGEX =
  /(?:uuid|visitor|client_?id|user_?id|anon_?id|session_?id|fbp|fbc|_ga|track|analytics|fingerprint|fp_hash|ajs_|distinct_id)/i;

/**
 * Classifies a bounded [0, 100] risk score into ESSENTIAL, ANALYTICS, or TRACKER.
 */
export function classifyScore(
  score: number,
  config: HeuristicConfig = DEFAULT_HEURISTIC_CONFIG
): ScriptCategory {
  if (score >= config.trackerThreshold) {
    return 'TRACKER';
  }
  if (score >= config.analyticsThreshold) {
    return 'ANALYTICS';
  }
  return 'ESSENTIAL';
}

/**
 * Merges partial user config cleanly with DEFAULT_HEURISTIC_CONFIG.
 */
export function resolveHeuristicConfig(partial?: Partial<HeuristicConfig>): HeuristicConfig {
  if (!partial) {
    return DEFAULT_HEURISTIC_CONFIG;
  }
  return {
    weights: {
      ...DEFAULT_HEURISTIC_CONFIG.weights,
      ...(partial.weights ?? {}),
    },
    analyticsThreshold: partial.analyticsThreshold ?? DEFAULT_HEURISTIC_CONFIG.analyticsThreshold,
    trackerThreshold: partial.trackerThreshold ?? DEFAULT_HEURISTIC_CONFIG.trackerThreshold,
  };
}

/**
 * Extracts query string + hash fragment from a URL for payload inspection,
 * intentionally excluding the pathname so static asset hashes (e.g. app.a1b2c3.js)
 * do not trigger false-positive hashed-email alerts.
 */
function extractQueryAndPayload(input: HeuristicInput): string {
  const parts: string[] = [];
  if (input.targetUrl && !isOpaqueUrl(input.targetUrl)) {
    const parsed = safeParseUrl(input.targetUrl, input.pageOrigin);
    if (parsed) {
      if (parsed.search) parts.push(parsed.search);
      if (parsed.hash) parts.push(parsed.hash);
    } else {
      const qIdx = input.targetUrl.indexOf('?');
      if (qIdx !== -1) parts.push(input.targetUrl.slice(qIdx));
    }
  }
  if (input.payloadText) {
    parts.push(input.payloadText);
  }
  return parts.join('\n');
}

/**
 * Evaluates all heuristic signals for an intercepted DOM element or runtime API call.
 */
export function evaluateHeuristics(
  input: HeuristicInput,
  partialConfig?: Partial<HeuristicConfig>
): HeuristicResult {
  const config = resolveHeuristicConfig(partialConfig);
  const w = config.weights;
  const signals: HeuristicSignalMatch[] = [];
  const seenSignals = new Set<HeuristicSignalId>();

  const addSignal = (
    id: HeuristicSignalId,
    category: 'DOM' | 'PAYLOAD' | 'STORAGE',
    evidence: string
  ): void => {
    if (seenSignals.has(id)) return;
    seenSignals.add(id);
    signals.push({
      id,
      category,
      weight: w[id],
      evidence: truncateEvidence(evidence),
    });
  };

  const targetDomain = extractTargetDomain(input.targetUrl, input.pageOrigin);
  const isThirdParty = isThirdPartyOrigin(input.targetUrl, input.pageOrigin);
  const targetUrl = input.targetUrl ?? '';
  const queryAndPayload = extractQueryAndPayload(input);

  // =========================================================================
  // 1. DOM & ATTRIBUTE SIGNALS
  // =========================================================================

  // Why: Requests leaving the first-party registrable domain indicate external
  // data processors under GDPR Art. 4(10) / CCPA third-party sharing.
  if (isThirdParty) {
    addSignal('DOM_THIRD_PARTY_ORIGIN', 'DOM', `3P domain ${targetDomain}`);
  }

  // Why: 1x1 or hidden <img> beacons bypass script blockers to transmit GET-based
  // tracking payloads. We require third-party origin or a telemetry path to
  // avoid false positives on benign first-party data-URI spacer icons.
  if (input.surface === 'DOM_IMG') {
    const tinyDims =
      (input.width !== null && input.width !== undefined && input.width <= 2) ||
      (input.height !== null && input.height !== undefined && input.height <= 2);
    const hasTelemetryPath = TELEMETRY_PATH_REGEX.test(targetUrl);
    if ((tinyDims && (isThirdParty || hasTelemetryPath)) || (input.isHiddenStyle && isThirdParty)) {
      addSignal(
        'DOM_TRACKING_PIXEL',
        'DOM',
        `img ${input.width ?? '?'}x${input.height ?? '?'} hidden=${Boolean(input.isHiddenStyle)} url=${targetUrl}`
      );
    }
  }

  // Why: Tag managers and piggybacked scripts dynamically inject secondary
  // <script> / <iframe> nodes after initial HTML parsing. Restricting dynamic
  // penalties to third-party origins or known loader signatures prevents false
  // positives on legitimate first-party SPA code-splitting chunks.
  if (input.surface === 'DOM_SCRIPT' || input.surface === 'DOM_IFRAME') {
    if (TAG_MANAGER_URL_REGEX.test(targetUrl)) {
      addSignal('DOM_DYNAMIC_TAG_INJECTION', 'DOM', `Tag/tracker loader URL: ${targetUrl}`);
    } else if (input.isDynamicInjection && isThirdParty) {
      addSignal('DOM_DYNAMIC_TAG_INJECTION', 'DOM', `Dynamic 3P ${input.surface} injection`);
    } else if (input.inlineContent && DYNAMIC_INLINE_LOADER_REGEX.test(input.inlineContent)) {
      addSignal('DOM_DYNAMIC_TAG_INJECTION', 'DOM', `Dynamic inline loader pattern`);
    }
  }

  // Why: Hidden third-party iframes perform silent cookie syncing and bounce tracking.
  if (input.surface === 'DOM_IFRAME' && isThirdParty) {
    const tinyDims =
      (input.width !== null && input.width !== undefined && input.width <= 2) ||
      (input.height !== null && input.height !== undefined && input.height <= 2);
    if (tinyDims || input.isHiddenStyle) {
      addSignal(
        'DOM_HIDDEN_IFRAME',
        'DOM',
        `Hidden 3P iframe ${input.width ?? '?'}x${input.height ?? '?'}`
      );
    }
  }

  // Why: <link rel="preconnect|dns-prefetch|prefetch"> and telemetry paths disclose
  // user navigation intent to third-party ad-tech hosts prior to consent.
  if (input.surface === 'DOM_LINK' && isThirdParty) {
    const rel = (input.rel ?? '').toLowerCase();
    if (/\b(preconnect|dns-prefetch|prefetch|ping)\b/.test(rel)) {
      addSignal('DOM_PREFETCH_PING', 'DOM', `<link rel="${rel}"> to ${targetDomain}`);
    }
  } else if (TELEMETRY_PATH_REGEX.test(targetUrl) && (isThirdParty || queryAndPayload.length > 0)) {
    addSignal('DOM_PREFETCH_PING', 'DOM', `Telemetry endpoint path: ${targetUrl}`);
  }

  // =========================================================================
  // 2. PAYLOAD, URL & FINGERPRINTING SIGNALS
  // =========================================================================

  // Why: UUIDs and persistent ID parameters uniquely single out a user across
  // sessions, qualifying as personal data under GDPR Art. 4(1).
  if (queryAndPayload) {
    const uuidMatch = queryAndPayload.match(UUID_REGEX);
    const paramIdMatch = queryAndPayload.match(TRACKING_ID_PARAM_REGEX);
    if (uuidMatch) {
      addSignal('URL_UUID_IDENTIFIER', 'PAYLOAD', `UUID detected: ${uuidMatch[0]}`);
    } else if (paramIdMatch) {
      addSignal('URL_UUID_IDENTIFIER', 'PAYLOAD', `ID param ${paramIdMatch[1]}=...`);
    }

    // Why: Deterministic email hashes (MD5/SHA-1/SHA-256) allow identity resolution
    // across unrelated domains ("clean room" / Unified ID tracking).
    const keyedHash = queryAndPayload.match(HASH_KEY_VALUE_REGEX);
    if (keyedHash) {
      addSignal('URL_HASHED_EMAIL', 'PAYLOAD', `Keyed identity hash (${keyedHash[1].length} hex chars)`);
    } else if (isThirdParty && STANDALONE_EMAIL_HASH_REGEX.test(queryAndPayload)) {
      const m = queryAndPayload.match(STANDALONE_EMAIL_HASH_REGEX);
      addSignal('URL_HASHED_EMAIL', 'PAYLOAD', `Hex digest in 3P payload (${m?.[1].length ?? 0} chars)`);
    }

    // Why: Click IDs and screen/document params leak cross-site browsing context.
    const crossSiteMatch = queryAndPayload.match(CROSS_SITE_PARAM_REGEX);
    if (crossSiteMatch && (isThirdParty || input.surface === 'API_BEACON')) {
      addSignal('URL_CROSS_SITE_TRACKING_PARAMS', 'PAYLOAD', `Param ${crossSiteMatch[1]}`);
    }
  }

  // Why: Stateless browser fingerprinting (Canvas, WebGL, AudioContext) builds a
  // hardware/software signature without touching cookies or storage.
  if (input.surface === 'API_FINGERPRINT' || input.fingerprintApi) {
    addSignal(
      'API_FINGERPRINTING_CALL',
      'PAYLOAD',
      `Fingerprinting API invoked: ${input.fingerprintApi ?? 'unknown'}`
    );
  }

  // Why: navigator.sendBeacon and telemetry POST requests frequently transmit
  // batched behavioral events upon page unload or after fingerprinting.
  if (input.surface === 'API_BEACON' && isThirdParty) {
    addSignal('API_BEACON_OR_EXFIL_PAYLOAD', 'PAYLOAD', `3P sendBeacon to ${targetDomain}`);
  } else if (
    (input.surface === 'API_FETCH' || input.surface === 'API_XHR') &&
    isThirdParty &&
    ((input.payloadText && EXFIL_TELEMETRY_KEYS_REGEX.test(input.payloadText)) ||
      input.fingerprintingObservedOnPage)
  ) {
    addSignal(
      'API_BEACON_OR_EXFIL_PAYLOAD',
      'PAYLOAD',
      `3P ${input.method ?? 'POST'} telemetry exfiltration to ${targetDomain}`
    );
  }

  // =========================================================================
  // 3. STORAGE & COOKIE SIGNALS
  // =========================================================================

  // Why: JavaScript setting persistent tracking cookies via document.cookie
  // implements CNAME/first-party cookie cloaking to evade browser 3P cookie blocks.
  if (input.surface === 'API_COOKIE' && input.cookieString) {
    const rawCookie = input.cookieString.trim();
    const eqIdx = rawCookie.indexOf('=');
    const cookieName = eqIdx > 0 ? rawCookie.slice(0, eqIdx).trim() : rawCookie;
    const cookieVal = eqIdx > 0 ? rawCookie.slice(eqIdx + 1).split(';')[0].trim() : '';

    const isKnownTrackerCookie = TRACKING_COOKIE_NAME_REGEX.test(cookieName);
    const isPersistent = PERSISTENT_COOKIE_ATTR_REGEX.test(rawCookie);
    const isSameSiteNone = CROSS_SITE_COOKIE_ATTR_REGEX.test(rawCookie);
    const hasUuidOrHashVal =
      UUID_REGEX.test(cookieVal) || STANDALONE_EMAIL_HASH_REGEX.test(cookieVal);

    if (isKnownTrackerCookie || (isPersistent && (isSameSiteNone || hasUuidOrHashVal))) {
      addSignal(
        'STORAGE_THIRD_PARTY_COOKIE_WRITE',
        'STORAGE',
        `Cookie write "${cookieName}" (persistent=${isPersistent}, sameSiteNone=${isSameSiteNone})`
      );
    }
    if (hasUuidOrHashVal) {
      addSignal('URL_UUID_IDENTIFIER', 'PAYLOAD', `Identifier stored in cookie "${cookieName}"`);
    }
  }

  // Why: Trackers frequently mirror UIDs in localStorage/sessionStorage to
  // respawn deleted cookies ("evercookies" / storage-backed IDs).
  if (input.surface === 'API_STORAGE' && input.storageKey) {
    const key = input.storageKey;
    const val = input.storageValue ?? '';
    const trackingKey = STORAGE_TRACKING_KEY_REGEX.test(key);
    const hasUuidOrHashVal = UUID_REGEX.test(val) || STANDALONE_EMAIL_HASH_REGEX.test(val);

    if (trackingKey || hasUuidOrHashVal) {
      addSignal(
        'STORAGE_UNPROMPTED_WEB_STORAGE',
        'STORAGE',
        `Storage key "${key}" (idValue=${hasUuidOrHashVal})`
      );
    }
    if (UUID_REGEX.test(val)) {
      addSignal('URL_UUID_IDENTIFIER', 'PAYLOAD', `UUID stored in Web Storage key "${key}"`);
    }
  }

  // Why: If an outbound third-party request echoes an identifier previously
  // stored in document.cookie or localStorage, it confirms storage-to-network exfiltration.
  if (
    isThirdParty &&
    queryAndPayload &&
    input.knownIdentifiers &&
    input.knownIdentifiers.length > 0
  ) {
    const matchedId = input.knownIdentifiers.find(
      (id) => id.length >= 8 && queryAndPayload.includes(id)
    );
    if (matchedId) {
      addSignal(
        'STORAGE_PERSISTENT_ID_READ_EXFIL',
        'STORAGE',
        `Stored ID "${truncateEvidence(matchedId, 24)}" echoed to ${targetDomain}`
      );
    }
  }

  const rawScore = signals.reduce((acc, s) => acc + s.weight, 0);
  const score = Math.min(100, rawScore);
  const category = classifyScore(score, config);

  return {
    score,
    rawScore,
    category,
    isThirdParty,
    targetDomain,
    signals,
  };
}
