"use strict";
(() => {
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

  // extension/src/logger.ts
  function generateLogId() {
    return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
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

  // extension/src/content_script.ts
  (function initPrivacyContentScript() {
    if (typeof document === "undefined") {
      return;
    }
    let settings = {
      enabled: true,
      policy: { ...DEFAULT_POLICY_CONFIG }
    };
    let settingsLoaded = false;
    const deferredBeforeSettings = [];
    const processedElements = /* @__PURE__ */ new WeakMap();
    function getPageOrigin() {
      try {
        if (window.location?.origin && window.location.origin !== "null") {
          return window.location.origin;
        }
        return window.location?.href || "about:blank";
      } catch {
        return "about:blank";
      }
    }
    function getPageUrl() {
      try {
        return window.location?.href || "about:blank";
      } catch {
        return "about:blank";
      }
    }
    function isGpcActive() {
      try {
        return Boolean(navigator.globalPrivacyControl);
      } catch {
        return false;
      }
    }
    function broadcastSettingsToMainWorld() {
      try {
        document.documentElement?.setAttribute("data-phe-settings", JSON.stringify(settings));
      } catch {
      }
      window.dispatchEvent(new CustomEvent("phe:policy-update", { detail: settings }));
    }
    function forwardAuditLog(entry) {
      try {
        if (typeof chrome !== "undefined" && chrome.runtime?.sendMessage) {
          chrome.runtime.sendMessage({ type: "LOG_ENTRY", entry }).catch(() => {
          });
        }
      } catch {
      }
    }
    window.addEventListener("phe:audit-event", (event) => {
      const custom = event;
      if (custom.detail) {
        forwardAuditLog(custom.detail);
      }
    });
    window.dispatchEvent(new CustomEvent("phe:bridge-ready"));
    function restoreElement(el) {
      el.removeAttribute("data-phe-blocked");
      el.removeAttribute("data-phe-score");
      el.removeAttribute("data-phe-reason");
      const tag = el.tagName.toUpperCase();
      if (tag === "SCRIPT") {
        const origSrc = el.getAttribute("data-phe-orig-src");
        const origType = el.getAttribute("data-phe-orig-type");
        if (origSrc) {
          const clone = document.createElement("script");
          clone.src = origSrc;
          if (origType && origType !== "javascript/blocked") {
            clone.type = origType;
          }
          processedElements.set(clone, `DOM_SCRIPT|${origSrc}|0||`);
          el.replaceWith(clone);
        }
      } else if (tag === "IMG" || tag === "IFRAME") {
        const origSrc = el.getAttribute("data-phe-orig-src");
        if (origSrc) {
          el.setAttribute("src", origSrc);
          el.removeAttribute("data-phe-orig-src");
        }
      } else if (tag === "LINK") {
        const origHref = el.getAttribute("data-phe-orig-href");
        if (origHref) {
          el.setAttribute("href", origHref);
          el.removeAttribute("data-phe-orig-href");
        }
      }
    }
    function finalizeDomDecision(el, heuristic, surface, targetUrl, wasPreNeutralized) {
      const pageUrl = getPageUrl();
      const pageOrigin = getPageOrigin();
      const gpcActive = isGpcActive();
      if (!settings.enabled) {
        if (wasPreNeutralized) restoreElement(el);
        forwardAuditLog({
          id: generateLogId(),
          timestamp: (/* @__PURE__ */ new Date()).toISOString(),
          pageUrl,
          pageOrigin,
          surface,
          targetUrl,
          targetDomain: heuristic.targetDomain,
          isThirdParty: heuristic.isThirdParty,
          riskScore: heuristic.score,
          category: heuristic.category,
          signals: heuristic.signals,
          actionTaken: "ALLOWED",
          reason: "Engine disabled by user toggle",
          regulatoryMode: settings.policy.mode,
          consentState: settings.policy.consentState,
          gpcActive
        });
        return;
      }
      const decision = evaluatePolicy(heuristic, {
        config: settings.policy,
        gpcSignalActive: gpcActive,
        surface
      });
      if (!decision.allowed && !wasPreNeutralized) {
        neutralizeElement(el, heuristic.score, decision.reason);
      } else if (decision.allowed && wasPreNeutralized) {
        restoreElement(el);
      }
      forwardAuditLog({
        id: generateLogId(),
        timestamp: (/* @__PURE__ */ new Date()).toISOString(),
        pageUrl,
        pageOrigin,
        surface,
        targetUrl,
        targetDomain: heuristic.targetDomain,
        isThirdParty: heuristic.isThirdParty,
        riskScore: heuristic.score,
        category: heuristic.category,
        signals: heuristic.signals,
        actionTaken: decision.action,
        reason: decision.reason,
        regulatoryMode: settings.policy.mode,
        consentState: settings.policy.consentState,
        gpcActive
      });
    }
    if (typeof chrome !== "undefined" && chrome.storage?.local) {
      chrome.storage.local.get(["phe_settings"], (res) => {
        if (res.phe_settings) {
          settings = {
            enabled: res.phe_settings.enabled ?? true,
            policy: { ...DEFAULT_POLICY_CONFIG, ...res.phe_settings.policy ?? {} }
          };
        }
        settingsLoaded = true;
        broadcastSettingsToMainWorld();
        while (deferredBeforeSettings.length > 0) {
          const item = deferredBeforeSettings.shift();
          if (item) {
            finalizeDomDecision(
              item.el,
              item.heuristic,
              item.surface,
              item.targetUrl,
              item.el.getAttribute("data-phe-blocked") === "true"
            );
          }
        }
      });
      chrome.storage.onChanged.addListener((changes, areaName) => {
        if (areaName === "local" && changes.phe_settings?.newValue) {
          const next = changes.phe_settings.newValue;
          settings = {
            enabled: next.enabled ?? true,
            policy: { ...DEFAULT_POLICY_CONFIG, ...next.policy ?? {} }
          };
          broadcastSettingsToMainWorld();
        }
      });
    } else {
      settingsLoaded = true;
    }
    function parseDimension(el, attrName) {
      const attrVal = el.getAttribute(attrName);
      if (attrVal !== null && attrVal.trim() !== "") {
        const parsed = Number.parseFloat(attrVal);
        if (!Number.isNaN(parsed)) return parsed;
      }
      const styleVal = el.style?.[attrName];
      if (styleVal && styleVal.endsWith("px")) {
        const parsed = Number.parseFloat(styleVal);
        if (!Number.isNaN(parsed)) return parsed;
      }
      return null;
    }
    function hasHiddenStyle(el) {
      const styleAttr = (el.getAttribute("style") ?? "").toLowerCase();
      if (styleAttr.includes("display:none") || styleAttr.includes("display: none") || styleAttr.includes("visibility:hidden") || styleAttr.includes("visibility: hidden") || styleAttr.includes("opacity:0") || styleAttr.includes("opacity: 0")) {
        return true;
      }
      const htmlEl = el;
      return htmlEl.style?.display === "none" || htmlEl.style?.visibility === "hidden" || htmlEl.style?.opacity === "0";
    }
    function neutralizeElement(el, score, reason) {
      el.setAttribute("data-phe-blocked", "true");
      el.setAttribute("data-phe-score", String(score));
      el.setAttribute("data-phe-reason", reason);
      const tag = el.tagName.toUpperCase();
      if (tag === "SCRIPT") {
        const scriptEl = el;
        if (scriptEl.type !== "javascript/blocked") {
          scriptEl.setAttribute("data-phe-orig-type", scriptEl.type || "text/javascript");
          scriptEl.type = "javascript/blocked";
        }
        const src = scriptEl.getAttribute("src");
        if (src) {
          scriptEl.setAttribute("data-phe-orig-src", src);
          scriptEl.removeAttribute("src");
        }
        if (scriptEl.textContent && scriptEl.textContent.trim().length > 0) {
          scriptEl.setAttribute("data-phe-orig-inline-len", String(scriptEl.textContent.length));
          scriptEl.textContent = `/* Neutralized by Privacy Heuristic Engine (score=${score}) */`;
        }
      } else if (tag === "IMG" || tag === "IFRAME") {
        const src = el.getAttribute("src");
        if (src) {
          el.setAttribute("data-phe-orig-src", src);
          el.removeAttribute("src");
        }
        if (tag === "IMG") {
          el.srcset = "";
        }
      } else if (tag === "LINK") {
        const href = el.getAttribute("href");
        if (href) {
          el.setAttribute("data-phe-orig-href", href);
          el.removeAttribute("href");
        }
      }
    }
    function inspectElement(el) {
      const tag = el.tagName?.toUpperCase();
      let surface = null;
      let rawTarget = "";
      if (tag === "SCRIPT") {
        if (el.getAttribute("type") === "javascript/blocked" || el.getAttribute("data-phe-blocked") === "true") {
          return;
        }
        surface = "DOM_SCRIPT";
        rawTarget = el.getAttribute("src") ?? "";
      } else if (tag === "IFRAME") {
        if (el.getAttribute("data-phe-blocked") === "true") return;
        surface = "DOM_IFRAME";
        rawTarget = el.getAttribute("src") ?? "";
      } else if (tag === "IMG") {
        if (el.getAttribute("data-phe-blocked") === "true") return;
        surface = "DOM_IMG";
        rawTarget = el.getAttribute("src") ?? "";
      } else if (tag === "LINK") {
        if (el.getAttribute("data-phe-blocked") === "true") return;
        const rel = (el.getAttribute("rel") ?? "").toLowerCase();
        if (!/\b(preconnect|dns-prefetch|prefetch|ping)\b/.test(rel)) {
          return;
        }
        surface = "DOM_LINK";
        rawTarget = el.getAttribute("href") ?? "";
      } else {
        return;
      }
      const inlineText = tag === "SCRIPT" && !rawTarget ? el.textContent ?? "" : "";
      const pageUrl = getPageUrl();
      const resolvedTarget = rawTarget ? safeParseUrl(rawTarget, pageUrl)?.href ?? rawTarget : "";
      const fingerprintKey = `${surface}|${resolvedTarget}|${inlineText.length}|${el.getAttribute("width") ?? ""}|${el.getAttribute("height") ?? ""}`;
      if (processedElements.get(el) === fingerprintKey) {
        return;
      }
      processedElements.set(el, fingerprintKey);
      const pageOrigin = getPageOrigin();
      const heuristic = evaluateHeuristics({
        surface,
        pageOrigin,
        targetUrl: resolvedTarget,
        tagName: tag,
        rel: el.getAttribute("rel") ?? void 0,
        width: parseDimension(el, "width"),
        height: parseDimension(el, "height"),
        isHiddenStyle: hasHiddenStyle(el),
        isDynamicInjection: document.readyState !== "loading",
        inlineContent: inlineText
      });
      if (!settingsLoaded) {
        const provisional = evaluatePolicy(heuristic, {
          config: settings.policy,
          gpcSignalActive: isGpcActive(),
          surface
        });
        if (!provisional.allowed) {
          neutralizeElement(el, heuristic.score, provisional.reason);
        }
        deferredBeforeSettings.push({
          el,
          heuristic,
          surface,
          targetUrl: resolvedTarget
        });
        return;
      }
      finalizeDomDecision(el, heuristic, surface, resolvedTarget, false);
    }
    function inspectSubtree(node) {
      if (node.nodeType !== Node.ELEMENT_NODE) return;
      const el = node;
      inspectElement(el);
      const descendants = el.querySelectorAll?.("script, iframe, img, link");
      if (descendants) {
        for (let i = 0; i < descendants.length; i += 1) {
          inspectElement(descendants[i]);
        }
      }
    }
    const observer = new MutationObserver((mutations) => {
      for (const mutation of mutations) {
        if (mutation.type === "childList") {
          for (let i = 0; i < mutation.addedNodes.length; i += 1) {
            inspectSubtree(mutation.addedNodes[i]);
          }
        } else if (mutation.type === "attributes" && mutation.target instanceof Element) {
          inspectElement(mutation.target);
        }
      }
    });
    observer.observe(document, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["src", "href", "style", "width", "height", "type", "rel"]
    });
  })();
})();
//# sourceMappingURL=content_script.js.map
