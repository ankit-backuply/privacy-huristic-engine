// tests/heuristic_and_policy.test.ts
import assert from "node:assert/strict";
import test from "node:test";

// extension/src/shared/url_utils.ts
var MULTIPART_PUBLIC_SUFFIXES = /* @__PURE__ */ new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "co.in",
  "net.in",
  "org.in",
  "com.au",
  "net.au",
  "org.au",
  "edu.au",
  "co.jp",
  "ne.jp",
  "or.jp",
  "com.br",
  "com.mx",
  "co.nz",
  "co.za"
]);
var OPAQUE_PREFIXES = ["about:", "data:", "blob:", "javascript:", "chrome-extension:", "moz-extension:"];
function isOpaqueUrl(rawUrl) {
  if (!rawUrl) {
    return true;
  }
  const trimmed = rawUrl.trim().toLowerCase();
  if (!trimmed || trimmed === "#") {
    return true;
  }
  return OPAQUE_PREFIXES.some((prefix) => trimmed.startsWith(prefix));
}
function safeParseUrl(rawUrl, baseHref) {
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
function isIpAddress(hostname) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    return true;
  }
  return hostname.includes(":") || hostname.startsWith("[") && hostname.endsWith("]");
}
function getRegistrableDomain(hostname) {
  const clean = hostname.toLowerCase().replace(/\.+$/, "");
  if (!clean || clean === "localhost" || isIpAddress(clean)) {
    return clean;
  }
  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 2) {
    return parts.join(".");
  }
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTIPART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}
function extractTargetDomain(rawUrl, baseHref) {
  if (!rawUrl) {
    return "(inline)";
  }
  if (isOpaqueUrl(rawUrl)) {
    const colonIdx = rawUrl.indexOf(":");
    return colonIdx > 0 ? rawUrl.slice(0, colonIdx + 1).toLowerCase() : "(opaque)";
  }
  const parsed = safeParseUrl(rawUrl, baseHref);
  return parsed ? parsed.hostname.toLowerCase() : "(malformed)";
}
function isThirdPartyOrigin(targetUrl, pageOriginOrUrl) {
  if (!targetUrl || !pageOriginOrUrl || isOpaqueUrl(targetUrl)) {
    return false;
  }
  const pageUrl = safeParseUrl(pageOriginOrUrl);
  const resolvedTarget = safeParseUrl(targetUrl, pageUrl?.href ?? pageOriginOrUrl);
  if (!pageUrl || !resolvedTarget) {
    return false;
  }
  if (resolvedTarget.protocol !== "http:" && resolvedTarget.protocol !== "https:") {
    return false;
  }
  const pageReg = getRegistrableDomain(pageUrl.hostname);
  const targetReg = getRegistrableDomain(resolvedTarget.hostname);
  return Boolean(pageReg && targetReg && pageReg !== targetReg);
}
function truncateEvidence(value, maxLen = 160) {
  if (value.length <= maxLen) {
    return value;
  }
  return `${value.slice(0, maxLen - 3)}...`;
}

// extension/src/heuristic_engine.ts
var DEFAULT_HEURISTIC_CONFIG = {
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
    STORAGE_PERSISTENT_ID_READ_EXFIL: 15
  },
  analyticsThreshold: 30,
  trackerThreshold: 60
};
var UUID_REGEX = /\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/i;
var TRACKING_ID_PARAM_REGEX = /(?:^|[?&,\s"{])(client_id|cid|uid|user_id|visitor_id|device_id|anon_id|fbp|fbc|_ga|_gid|distinct_id|ajs_anonymous_id)=([a-zA-Z0-9._-]{8,})/i;
var HASH_KEY_VALUE_REGEX = /(?:email|em|e_hash|hashed_email|hem|sha256|sha1|md5|user_hash|subscriber_id)[=:"'\s]+([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\b/i;
var STANDALONE_EMAIL_HASH_REGEX = /\b([a-f0-9]{32}|[a-f0-9]{64})\b/i;
var CROSS_SITE_PARAM_REGEX = /(?:^|[?&])(gclid|fbclid|msclkid|ttclid|dclid|yclid|mc_eid|utm_source|utm_medium|utm_campaign|dl|dt|sr|vp)=/i;
var TAG_MANAGER_URL_REGEX = /(?:gtm\.js|gtag\/js|fbevents\.js|analytics\.js|bat\.js|uwt\.js|clarity\.ms|doubleclick\.net|googlesyndication|adservice|connect\.facebook\.net|snap\.licdn\.com|tiktok\.com\/i18n\/pixel)/i;
var TELEMETRY_PATH_REGEX = /\/(?:tr|collect|pixel|beacon|telemetry|track|sync|match|imp|log_event|analytics)(?:[/?#.]|$)/i;
var DYNAMIC_INLINE_LOADER_REGEX = /(?:createElement\s*\(\s*['"](?:script|img|iframe)['"]\s*\)|sendBeacon\s*\(|gtm\.start|fbq\s*\(|gtag\s*\()/i;
var EXFIL_TELEMETRY_KEYS_REGEX = /(?:userAgent|screenResolution|screen_res|timezone|canvasHash|webgl|audioFp|hardwareConcurrency|deviceMemory|plugins|fonts|viewport|referrer)/i;
var TRACKING_COOKIE_NAME_REGEX = /^(_ga|_gid|_gat|_fbp|_fbc|__utm[a-z]|_hjid|_clck|_clsk|ajs_anonymous_id|ajs_user_id|mp_[a-z0-9]+|uid|cid|visitor_id|anon_id|tr_id|sync_id)/i;
var PERSISTENT_COOKIE_ATTR_REGEX = /(?:;\s*(?:max-age\s*=\s*[1-9]\d*|expires\s*=))/i;
var CROSS_SITE_COOKIE_ATTR_REGEX = /(?:;\s*samesite\s*=\s*none)/i;
var STORAGE_TRACKING_KEY_REGEX = /(?:uuid|visitor|client_?id|user_?id|anon_?id|session_?id|fbp|fbc|_ga|track|analytics|fingerprint|fp_hash|ajs_|distinct_id)/i;
function classifyScore(score, config = DEFAULT_HEURISTIC_CONFIG) {
  if (score >= config.trackerThreshold) {
    return "TRACKER";
  }
  if (score >= config.analyticsThreshold) {
    return "ANALYTICS";
  }
  return "ESSENTIAL";
}
function resolveHeuristicConfig(partial) {
  if (!partial) {
    return DEFAULT_HEURISTIC_CONFIG;
  }
  return {
    weights: {
      ...DEFAULT_HEURISTIC_CONFIG.weights,
      ...partial.weights ?? {}
    },
    analyticsThreshold: partial.analyticsThreshold ?? DEFAULT_HEURISTIC_CONFIG.analyticsThreshold,
    trackerThreshold: partial.trackerThreshold ?? DEFAULT_HEURISTIC_CONFIG.trackerThreshold
  };
}
function extractQueryAndPayload(input) {
  const parts = [];
  if (input.targetUrl && !isOpaqueUrl(input.targetUrl)) {
    const parsed = safeParseUrl(input.targetUrl, input.pageOrigin);
    if (parsed) {
      if (parsed.search) parts.push(parsed.search);
      if (parsed.hash) parts.push(parsed.hash);
    } else {
      const qIdx = input.targetUrl.indexOf("?");
      if (qIdx !== -1) parts.push(input.targetUrl.slice(qIdx));
    }
  }
  if (input.payloadText) {
    parts.push(input.payloadText);
  }
  return parts.join("\n");
}
function evaluateHeuristics(input, partialConfig) {
  const config = resolveHeuristicConfig(partialConfig);
  const w = config.weights;
  const signals = [];
  const seenSignals = /* @__PURE__ */ new Set();
  const addSignal = (id, category2, evidence) => {
    if (seenSignals.has(id)) return;
    seenSignals.add(id);
    signals.push({
      id,
      category: category2,
      weight: w[id],
      evidence: truncateEvidence(evidence)
    });
  };
  const targetDomain = extractTargetDomain(input.targetUrl, input.pageOrigin);
  const isThirdParty = isThirdPartyOrigin(input.targetUrl, input.pageOrigin);
  const targetUrl = input.targetUrl ?? "";
  const queryAndPayload = extractQueryAndPayload(input);
  if (isThirdParty) {
    addSignal("DOM_THIRD_PARTY_ORIGIN", "DOM", `3P domain ${targetDomain}`);
  }
  if (input.surface === "DOM_IMG") {
    const tinyDims = input.width !== null && input.width !== void 0 && input.width <= 2 || input.height !== null && input.height !== void 0 && input.height <= 2;
    const hasTelemetryPath = TELEMETRY_PATH_REGEX.test(targetUrl);
    if (tinyDims && (isThirdParty || hasTelemetryPath) || input.isHiddenStyle && isThirdParty) {
      addSignal(
        "DOM_TRACKING_PIXEL",
        "DOM",
        `img ${input.width ?? "?"}x${input.height ?? "?"} hidden=${Boolean(input.isHiddenStyle)} url=${targetUrl}`
      );
    }
  }
  if (input.surface === "DOM_SCRIPT" || input.surface === "DOM_IFRAME") {
    if (TAG_MANAGER_URL_REGEX.test(targetUrl)) {
      addSignal("DOM_DYNAMIC_TAG_INJECTION", "DOM", `Tag/tracker loader URL: ${targetUrl}`);
    } else if (input.isDynamicInjection && isThirdParty) {
      addSignal("DOM_DYNAMIC_TAG_INJECTION", "DOM", `Dynamic 3P ${input.surface} injection`);
    } else if (input.inlineContent && DYNAMIC_INLINE_LOADER_REGEX.test(input.inlineContent)) {
      addSignal("DOM_DYNAMIC_TAG_INJECTION", "DOM", `Dynamic inline loader pattern`);
    }
  }
  if (input.surface === "DOM_IFRAME" && isThirdParty) {
    const tinyDims = input.width !== null && input.width !== void 0 && input.width <= 2 || input.height !== null && input.height !== void 0 && input.height <= 2;
    if (tinyDims || input.isHiddenStyle) {
      addSignal(
        "DOM_HIDDEN_IFRAME",
        "DOM",
        `Hidden 3P iframe ${input.width ?? "?"}x${input.height ?? "?"}`
      );
    }
  }
  if (input.surface === "DOM_LINK" && isThirdParty) {
    const rel = (input.rel ?? "").toLowerCase();
    if (/\b(preconnect|dns-prefetch|prefetch|ping)\b/.test(rel)) {
      addSignal("DOM_PREFETCH_PING", "DOM", `<link rel="${rel}"> to ${targetDomain}`);
    }
  } else if (TELEMETRY_PATH_REGEX.test(targetUrl) && (isThirdParty || queryAndPayload.length > 0)) {
    addSignal("DOM_PREFETCH_PING", "DOM", `Telemetry endpoint path: ${targetUrl}`);
  }
  if (queryAndPayload) {
    const uuidMatch = queryAndPayload.match(UUID_REGEX);
    const paramIdMatch = queryAndPayload.match(TRACKING_ID_PARAM_REGEX);
    if (uuidMatch) {
      addSignal("URL_UUID_IDENTIFIER", "PAYLOAD", `UUID detected: ${uuidMatch[0]}`);
    } else if (paramIdMatch) {
      addSignal("URL_UUID_IDENTIFIER", "PAYLOAD", `ID param ${paramIdMatch[1]}=...`);
    }
    const keyedHash = queryAndPayload.match(HASH_KEY_VALUE_REGEX);
    if (keyedHash) {
      addSignal("URL_HASHED_EMAIL", "PAYLOAD", `Keyed identity hash (${keyedHash[1].length} hex chars)`);
    } else if (isThirdParty && STANDALONE_EMAIL_HASH_REGEX.test(queryAndPayload)) {
      const m = queryAndPayload.match(STANDALONE_EMAIL_HASH_REGEX);
      addSignal("URL_HASHED_EMAIL", "PAYLOAD", `Hex digest in 3P payload (${m?.[1].length ?? 0} chars)`);
    }
    const crossSiteMatch = queryAndPayload.match(CROSS_SITE_PARAM_REGEX);
    if (crossSiteMatch && (isThirdParty || input.surface === "API_BEACON")) {
      addSignal("URL_CROSS_SITE_TRACKING_PARAMS", "PAYLOAD", `Param ${crossSiteMatch[1]}`);
    }
  }
  if (input.surface === "API_FINGERPRINT" || input.fingerprintApi) {
    addSignal(
      "API_FINGERPRINTING_CALL",
      "PAYLOAD",
      `Fingerprinting API invoked: ${input.fingerprintApi ?? "unknown"}`
    );
  }
  if (input.surface === "API_BEACON" && isThirdParty) {
    addSignal("API_BEACON_OR_EXFIL_PAYLOAD", "PAYLOAD", `3P sendBeacon to ${targetDomain}`);
  } else if ((input.surface === "API_FETCH" || input.surface === "API_XHR") && isThirdParty && (input.payloadText && EXFIL_TELEMETRY_KEYS_REGEX.test(input.payloadText) || input.fingerprintingObservedOnPage)) {
    addSignal(
      "API_BEACON_OR_EXFIL_PAYLOAD",
      "PAYLOAD",
      `3P ${input.method ?? "POST"} telemetry exfiltration to ${targetDomain}`
    );
  }
  if (input.surface === "API_COOKIE" && input.cookieString) {
    const rawCookie = input.cookieString.trim();
    const eqIdx = rawCookie.indexOf("=");
    const cookieName = eqIdx > 0 ? rawCookie.slice(0, eqIdx).trim() : rawCookie;
    const cookieVal = eqIdx > 0 ? rawCookie.slice(eqIdx + 1).split(";")[0].trim() : "";
    const isKnownTrackerCookie = TRACKING_COOKIE_NAME_REGEX.test(cookieName);
    const isPersistent = PERSISTENT_COOKIE_ATTR_REGEX.test(rawCookie);
    const isSameSiteNone = CROSS_SITE_COOKIE_ATTR_REGEX.test(rawCookie);
    const hasUuidOrHashVal = UUID_REGEX.test(cookieVal) || STANDALONE_EMAIL_HASH_REGEX.test(cookieVal);
    if (isKnownTrackerCookie || isPersistent && (isSameSiteNone || hasUuidOrHashVal)) {
      addSignal(
        "STORAGE_THIRD_PARTY_COOKIE_WRITE",
        "STORAGE",
        `Cookie write "${cookieName}" (persistent=${isPersistent}, sameSiteNone=${isSameSiteNone})`
      );
    }
    if (hasUuidOrHashVal) {
      addSignal("URL_UUID_IDENTIFIER", "PAYLOAD", `Identifier stored in cookie "${cookieName}"`);
    }
  }
  if (input.surface === "API_STORAGE" && input.storageKey) {
    const key = input.storageKey;
    const val = input.storageValue ?? "";
    const trackingKey = STORAGE_TRACKING_KEY_REGEX.test(key);
    const hasUuidOrHashVal = UUID_REGEX.test(val) || STANDALONE_EMAIL_HASH_REGEX.test(val);
    if (trackingKey || hasUuidOrHashVal) {
      addSignal(
        "STORAGE_UNPROMPTED_WEB_STORAGE",
        "STORAGE",
        `Storage key "${key}" (idValue=${hasUuidOrHashVal})`
      );
    }
    if (UUID_REGEX.test(val)) {
      addSignal("URL_UUID_IDENTIFIER", "PAYLOAD", `UUID stored in Web Storage key "${key}"`);
    }
  }
  if (isThirdParty && queryAndPayload && input.knownIdentifiers && input.knownIdentifiers.length > 0) {
    const matchedId = input.knownIdentifiers.find(
      (id) => id.length >= 8 && queryAndPayload.includes(id)
    );
    if (matchedId) {
      addSignal(
        "STORAGE_PERSISTENT_ID_READ_EXFIL",
        "STORAGE",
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
    signals
  };
}

// extension/src/policy_engine.ts
var DEFAULT_POLICY_CONFIG = {
  mode: "GDPR",
  consentState: "BASELINE",
  gdprBlockThreshold: 30,
  ccpaBlockThreshold: 45,
  respectGpc: true
};
function evaluatePolicy(heuristic, context) {
  const { config, gpcSignalActive, surface } = context;
  const isDomSurface = surface === "DOM_SCRIPT" || surface === "DOM_IFRAME" || surface === "DOM_IMG" || surface === "DOM_LINK";
  const blockAction = isDomSurface ? "NEUTRALIZED" : "BLOCKED";
  if (config.mode === "GDPR") {
    if (config.consentState === "ACCEPT_ALL") {
      return {
        allowed: true,
        action: "ALLOWED",
        reason: "GDPR: Explicit user consent (ACCEPT_ALL) active",
        effectiveOptOut: false
      };
    }
    if (heuristic.score >= config.gdprBlockThreshold) {
      return {
        allowed: false,
        action: blockAction,
        reason: `GDPR (${config.consentState}): Score ${heuristic.score} >= threshold ${config.gdprBlockThreshold} without consent`,
        effectiveOptOut: true
      };
    }
    return {
      allowed: true,
      action: "ALLOWED",
      reason: `GDPR (${config.consentState}): Essential resource (score ${heuristic.score} < ${config.gdprBlockThreshold})`,
      effectiveOptOut: false
    };
  }
  const gpcTriggered = config.respectGpc && gpcSignalActive;
  const effectiveOptOut = config.consentState === "REJECT_ALL" || gpcTriggered;
  if (!effectiveOptOut) {
    return {
      allowed: true,
      action: "ALLOWED",
      reason: `CCPA (${config.consentState}): No opt-out or GPC signal active; baseline execution permitted`,
      effectiveOptOut: false
    };
  }
  const isOutboundSharingOrTracking = heuristic.isThirdParty || surface === "API_COOKIE" || surface === "API_STORAGE" || surface === "API_FINGERPRINT";
  if (isOutboundSharingOrTracking && heuristic.score >= config.ccpaBlockThreshold) {
    const triggerLabel = gpcTriggered ? "GPC signal" : "REJECT_ALL opt-out";
    return {
      allowed: false,
      action: blockAction,
      reason: `CCPA (${triggerLabel}): Blocked outbound sharing/tracking (score ${heuristic.score} >= ${config.ccpaBlockThreshold})`,
      effectiveOptOut: true
    };
  }
  return {
    allowed: true,
    action: "ALLOWED",
    reason: `CCPA (Opt-Out active): Below third-party sharing threshold (score ${heuristic.score})`,
    effectiveOptOut: true
  };
}

// tests/heuristic_and_policy.test.ts
test("url_utils handles opaque origins, malformed URLs, and same-site subdomains", () => {
  assert.equal(isOpaqueUrl("about:blank"), true);
  assert.equal(isOpaqueUrl("data:image/gif;base64,R0lGODlhAQAB"), true);
  assert.equal(isOpaqueUrl("blob:https://example.com/123"), true);
  assert.equal(safeParseUrl("http://[::1:bad"), null);
  assert.equal(getRegistrableDomain("cdn.shop.co.uk"), "shop.co.uk");
  assert.equal(isThirdPartyOrigin("https://cdn.example.com/app.js", "https://app.example.com/"), false);
  assert.equal(isThirdPartyOrigin("https://tracker.adtech.net/gtm.js", "https://app.example.com/"), true);
  assert.equal(isThirdPartyOrigin("about:blank", "https://app.example.com/"), false);
});
test("essential first-party assets and content-hashed bundles stay ESSENTIAL (< 30)", () => {
  const staticScript = evaluateHeuristics({
    surface: "DOM_SCRIPT",
    pageOrigin: "https://app.example.com",
    targetUrl: "https://cdn.example.com/assets/app.5d41402abc4b2a76b9719d911017c592.js",
    isDynamicInjection: true
  });
  assert.equal(staticScript.category, "ESSENTIAL");
  assert.equal(staticScript.score, 0);
  const uiCookie = evaluateHeuristics({
    surface: "API_COOKIE",
    pageOrigin: "https://app.example.com",
    targetUrl: "https://app.example.com",
    cookieString: "theme=dark; path=/; SameSite=Lax"
  });
  assert.equal(uiCookie.category, "ESSENTIAL");
  assert.equal(uiCookie.score, 0);
});
test("1x1 third-party tracking pixel with UUID scores as TRACKER (>= 60)", () => {
  const pixel = evaluateHeuristics({
    surface: "DOM_IMG",
    pageOrigin: "https://shop.example.com",
    targetUrl: "https://pixel.adnet.io/pixel?uid=550e8400-e29b-41d4-a716-446655440000",
    width: 1,
    height: 1
  });
  assert.equal(pixel.category, "TRACKER");
  assert.ok(pixel.score >= 60, `Expected >= 60, got ${pixel.score}`);
});
test("hashed email + storage correlation exfiltration via fetch is caught", () => {
  const uid = "550e8400-e29b-41d4-a716-446655440000";
  const result = evaluateHeuristics({
    surface: "API_FETCH",
    pageOrigin: "https://news.example.com",
    targetUrl: `https://collect.tracker.io/collect?em=5d41402abc4b2a76b9719d911017c592&cid=${uid}`,
    method: "POST",
    payloadText: `{"uid":"${uid}","userAgent":"Mozilla/5.0"}`,
    knownIdentifiers: [uid]
  });
  assert.equal(result.category, "TRACKER");
  assert.ok(result.signals.some((s) => s.id === "URL_HASHED_EMAIL"));
  assert.ok(result.signals.some((s) => s.id === "STORAGE_PERSISTENT_ID_READ_EXFIL"));
});
test("policy engine enforces GDPR opt-in vs CCPA opt-out + GPC", () => {
  const analyticsTracker = evaluateHeuristics({
    surface: "API_BEACON",
    pageOrigin: "https://site.example.com",
    targetUrl: "https://metrics.thirdparty.io/beacon?utm_source=test",
    method: "POST"
  });
  assert.ok(analyticsTracker.score >= 45);
  const gdprBaseline = evaluatePolicy(analyticsTracker, {
    config: { ...DEFAULT_POLICY_CONFIG, mode: "GDPR", consentState: "BASELINE" },
    gpcSignalActive: false,
    surface: "API_BEACON"
  });
  assert.equal(gdprBaseline.allowed, false);
  assert.equal(gdprBaseline.action, "BLOCKED");
  const gdprAccept = evaluatePolicy(analyticsTracker, {
    config: { ...DEFAULT_POLICY_CONFIG, mode: "GDPR", consentState: "ACCEPT_ALL" },
    gpcSignalActive: false,
    surface: "API_BEACON"
  });
  assert.equal(gdprAccept.allowed, true);
  const ccpaBaseline = evaluatePolicy(analyticsTracker, {
    config: { ...DEFAULT_POLICY_CONFIG, mode: "CCPA", consentState: "BASELINE" },
    gpcSignalActive: false,
    surface: "API_BEACON"
  });
  assert.equal(ccpaBaseline.allowed, true);
  const ccpaGpc = evaluatePolicy(analyticsTracker, {
    config: { ...DEFAULT_POLICY_CONFIG, mode: "CCPA", consentState: "BASELINE" },
    gpcSignalActive: true,
    surface: "API_BEACON"
  });
  assert.equal(ccpaGpc.allowed, false);
  assert.equal(ccpaGpc.action, "BLOCKED");
});
//# sourceMappingURL=heuristic_and_policy.test.js.map
