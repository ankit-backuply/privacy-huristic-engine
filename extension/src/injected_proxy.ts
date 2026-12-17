/**
 * MAIN-World Non-Destructive API Proxy (`injected_proxy.ts`)
 *
 * Executed at `document_start` in Chrome MV3's MAIN execution world so that
 * monkey-patching occurs BEFORE any page or third-party script runs, and without
 * needing inline <script> injection (which strict Content-Security-Policy headers block).
 *
 * Proxied Surfaces:
 *   - document.cookie (getter/setter interception)
 *   - window.fetch (non-destructive URL & body inspection)
 *   - XMLHttpRequest.prototype.open / send (WeakMap-backed request metadata)
 *   - navigator.sendBeacon (unload telemetry interception)
 *   - Storage.prototype.setItem (localStorage & sessionStorage)
 *   - Fingerprinting APIs (Canvas toDataURL/getImageData, WebGL debug renderer, AudioContext)
 */

import { evaluateHeuristics } from './heuristic_engine';
import { generateLogId } from './logger';
import { DEFAULT_POLICY_CONFIG, evaluatePolicy } from './policy_engine';
import { extractTargetDomain, safeParseUrl } from './shared/url_utils';
import {
  AuditLogEntry,
  ExtensionSettings,
  HeuristicInput,
  InterceptionSurface,
} from './types';

declare global {
  interface Window {
    __PHE_PROXY_INSTALLED__?: boolean;
  }
  interface Navigator {
    globalPrivacyControl?: boolean;
  }
}

(function installPrivacyHeuristicProxy(): void {
  if (typeof window === 'undefined' || window.__PHE_PROXY_INSTALLED__) {
    return;
  }
  window.__PHE_PROXY_INSTALLED__ = true;

  let settings: ExtensionSettings = {
    enabled: true,
    policy: { ...DEFAULT_POLICY_CONFIG },
  };

  // Read early policy snapshot if content_script already stamped the root element
  try {
    const attr = document.documentElement?.getAttribute('data-phe-settings');
    if (attr) {
      const parsed = JSON.parse(attr) as Partial<ExtensionSettings>;
      settings = {
        enabled: parsed.enabled ?? true,
        policy: { ...DEFAULT_POLICY_CONFIG, ...(parsed.policy ?? {}) },
      };
    }
  } catch {
    // Ignore malformed attribute
  }

  const pendingAuditQueue: AuditLogEntry[] = [];
  let bridgeReady = false;
  let fingerprintingObservedOnPage = false;
  const knownIdentifiers = new Set<string>();
  const xhrMeta = new WeakMap<XMLHttpRequest, { method: string; url: string }>();

  // Harvest pre-existing high-entropy IDs from cookies/storage at document_start
  function harvestIdentifier(rawValue: string): void {
    if (!rawValue) return;
    const uuidMatch = rawValue.match(
      /[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/i
    );
    if (uuidMatch) {
      knownIdentifiers.add(uuidMatch[0]);
      return;
    }
    const clean = rawValue.trim();
    if (/^[a-zA-Z0-9._-]{12,64}$/.test(clean) && !/^(true|false|undefined|null)$/i.test(clean)) {
      knownIdentifiers.add(clean);
    }
  }

  try {
    if (document.cookie) {
      for (const pair of document.cookie.split(';')) {
        const eq = pair.indexOf('=');
        if (eq > 0) harvestIdentifier(pair.slice(eq + 1));
      }
    }
  } catch {
    // Opaque origins (about:blank / sandboxed iframes) throw SecurityError on cookie access
  }

  function emitAuditEntry(entry: AuditLogEntry): void {
    if (!bridgeReady) {
      if (pendingAuditQueue.length < 500) {
        pendingAuditQueue.push(entry);
      }
      return;
    }
    window.dispatchEvent(new CustomEvent('phe:audit-event', { detail: entry }));
  }

  // Listen for live policy updates from the ISOLATED content_script
  window.addEventListener('phe:policy-update', (event: Event) => {
    const custom = event as CustomEvent<ExtensionSettings>;
    if (custom.detail) {
      settings = {
        enabled: custom.detail.enabled ?? true,
        policy: { ...DEFAULT_POLICY_CONFIG, ...(custom.detail.policy ?? {}) },
      };
    }
  });

  // Flush queued telemetry events once content_script confirms listener registration
  window.addEventListener('phe:bridge-ready', () => {
    bridgeReady = true;
    while (pendingAuditQueue.length > 0) {
      const next = pendingAuditQueue.shift();
      if (next) {
        window.dispatchEvent(new CustomEvent('phe:audit-event', { detail: next }));
      }
    }
  });

  function isGpcActive(): boolean {
    try {
      return Boolean(navigator.globalPrivacyControl);
    } catch {
      return false;
    }
  }

  function getPageOrigin(): string {
    try {
      if (window.location && window.location.origin && window.location.origin !== 'null') {
        return window.location.origin;
      }
      return window.location?.href || 'about:blank';
    } catch {
      return 'about:blank';
    }
  }

  function getPageUrl(): string {
    try {
      return window.location?.href || 'about:blank';
    } catch {
      return 'about:blank';
    }
  }

  /**
   * Core interception pipeline: scores input, checks regulatory policy, and logs result.
   */
  function inspectAndDecide(
    surface: InterceptionSurface,
    partialInput: Omit<HeuristicInput, 'surface' | 'pageOrigin' | 'fingerprintingObservedOnPage' | 'knownIdentifiers'>
  ): { allowed: boolean } {
    const pageOrigin = getPageOrigin();
    const gpcActive = isGpcActive();

    const heuristic = evaluateHeuristics({
      ...partialInput,
      surface,
      pageOrigin,
      fingerprintingObservedOnPage,
      knownIdentifiers: Array.from(knownIdentifiers),
    });

    if (!settings.enabled) {
      emitAuditEntry({
        id: generateLogId(),
        timestamp: new Date().toISOString(),
        pageUrl: getPageUrl(),
        pageOrigin,
        surface,
        targetUrl: partialInput.targetUrl ?? '',
        targetDomain: heuristic.targetDomain,
        isThirdParty: heuristic.isThirdParty,
        riskScore: heuristic.score,
        category: heuristic.category,
        signals: heuristic.signals,
        actionTaken: 'ALLOWED',
        reason: 'Engine disabled by user toggle',
        regulatoryMode: settings.policy.mode,
        consentState: settings.policy.consentState,
        gpcActive,
      });
      return { allowed: true };
    }

    const decision = evaluatePolicy(heuristic, {
      config: settings.policy,
      gpcSignalActive: gpcActive,
      surface,
    });

    emitAuditEntry({
      id: generateLogId(),
      timestamp: new Date().toISOString(),
      pageUrl: getPageUrl(),
      pageOrigin,
      surface,
      targetUrl: partialInput.targetUrl ?? '',
      targetDomain: heuristic.targetDomain,
      isThirdParty: heuristic.isThirdParty,
      riskScore: heuristic.score,
      category: heuristic.category,
      signals: heuristic.signals,
      actionTaken: decision.action,
      reason: decision.reason,
      regulatoryMode: settings.policy.mode,
      consentState: settings.policy.consentState,
      gpcActive,
    });

    return { allowed: decision.allowed };
  }

  function serializeBodySafely(body: unknown): string {
    if (!body) return '';
    if (typeof body === 'string') return body.slice(0, 4096);
    if (body instanceof URLSearchParams) return body.toString().slice(0, 4096);
    if (typeof FormData !== 'undefined' && body instanceof FormData) {
      const pairs: string[] = [];
      body.forEach((v, k) => {
        if (typeof v === 'string') pairs.push(`${k}=${v}`);
      });
      return pairs.join('&').slice(0, 4096);
    }
    if (typeof Blob !== 'undefined' && body instanceof Blob) {
      return `[Blob size=${body.size} type=${body.type}]`;
    }
    return '';
  }

  // =========================================================================
  // 1. Proxy document.cookie
  // =========================================================================
  try {
    const cookieDesc =
      Object.getOwnPropertyDescriptor(Document.prototype, 'cookie') ??
      Object.getOwnPropertyDescriptor(HTMLDocument.prototype, 'cookie');
    if (cookieDesc && cookieDesc.configurable && cookieDesc.get && cookieDesc.set) {
      const nativeGet = cookieDesc.get;
      const nativeSet = cookieDesc.set;
      Object.defineProperty(Document.prototype, 'cookie', {
        configurable: true,
        enumerable: cookieDesc.enumerable ?? true,
        get(): string {
          return nativeGet.call(this);
        },
        set(value: string): void {
          const strVal = String(value);
          const { allowed } = inspectAndDecide('API_COOKIE', {
            targetUrl: getPageUrl(),
            cookieString: strVal,
            payloadText: strVal,
          });
          if (!allowed) {
            return;
          }
          const eq = strVal.indexOf('=');
          if (eq > 0) {
            harvestIdentifier(strVal.slice(eq + 1).split(';')[0]);
          }
          nativeSet.call(this, strVal);
        },
      });
    }
  } catch {
    // Graceful fallback on restricted documents
  }

  // =========================================================================
  // 2. Proxy window.fetch
  // =========================================================================
  if (typeof window.fetch === 'function') {
    const nativeFetch = window.fetch;
    window.fetch = new Proxy(nativeFetch, {
      apply(target, thisArg, argArray: Parameters<typeof fetch>) {
        const [input, init] = argArray;
        let rawUrl = '';
        let method = init?.method ?? 'GET';
        let bodyText = serializeBodySafely(init?.body);

        if (typeof input === 'string') {
          rawUrl = input;
        } else if (input instanceof URL) {
          rawUrl = input.href;
        } else if (typeof Request !== 'undefined' && input instanceof Request) {
          rawUrl = input.url;
          method = init?.method ?? input.method ?? 'GET';
        }

        const resolved = safeParseUrl(rawUrl, getPageUrl())?.href ?? rawUrl;
        const { allowed } = inspectAndDecide('API_FETCH', {
          targetUrl: resolved,
          method: method.toUpperCase(),
          payloadText: bodyText,
        });

        if (!allowed) {
          // Status 204 is a null-body status per Fetch spec; body must be null
          return Promise.resolve(
            new Response(null, {
              status: 204,
              statusText: 'Blocked by Privacy Heuristic Engine',
              headers: { 'X-PHE-Blocked': 'true' },
            })
          );
        }
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  // =========================================================================
  // 3. Proxy XMLHttpRequest.prototype.open & send
  // =========================================================================
  if (typeof XMLHttpRequest !== 'undefined') {
    const nativeOpen = XMLHttpRequest.prototype.open;
    const nativeSend = XMLHttpRequest.prototype.send;

    XMLHttpRequest.prototype.open = new Proxy(nativeOpen, {
      apply(target, thisArg: XMLHttpRequest, argArray: unknown[]) {
        const method = String(argArray[0] ?? 'GET').toUpperCase();
        const url = String(argArray[1] ?? '');
        const resolved = safeParseUrl(url, getPageUrl())?.href ?? url;
        xhrMeta.set(thisArg, { method, url: resolved });
        return Reflect.apply(target, thisArg, argArray);
      },
    });

    XMLHttpRequest.prototype.send = new Proxy(nativeSend, {
      apply(target, thisArg: XMLHttpRequest, argArray: unknown[]) {
        const meta = xhrMeta.get(thisArg) ?? { method: 'GET', url: '' };
        const bodyText = serializeBodySafely(argArray[0]);

        const { allowed } = inspectAndDecide('API_XHR', {
          targetUrl: meta.url,
          method: meta.method,
          payloadText: bodyText,
        });

        if (!allowed) {
          // Neutralize cleanly without dispatching network bytes
          try {
            Object.defineProperty(thisArg, 'readyState', { value: 4, configurable: true });
            Object.defineProperty(thisArg, 'status', { value: 0, configurable: true });
            Object.defineProperty(thisArg, 'responseText', { value: '', configurable: true });
            queueMicrotask(() => {
              thisArg.dispatchEvent(new Event('abort'));
              thisArg.dispatchEvent(new Event('loadend'));
            });
          } catch {
            // Ignore if properties are locked
          }
          return undefined;
        }
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  // =========================================================================
  // 4. Proxy navigator.sendBeacon
  // =========================================================================
  if (typeof navigator !== 'undefined' && typeof navigator.sendBeacon === 'function') {
    const nativeBeacon = navigator.sendBeacon;
    navigator.sendBeacon = new Proxy(nativeBeacon, {
      apply(target, thisArg, argArray: [string | URL, BodyInit | null | undefined]) {
        const rawUrl = argArray[0] instanceof URL ? argArray[0].href : String(argArray[0] ?? '');
        const resolved = safeParseUrl(rawUrl, getPageUrl())?.href ?? rawUrl;
        const bodyText = serializeBodySafely(argArray[1]);

        const { allowed } = inspectAndDecide('API_BEACON', {
          targetUrl: resolved,
          method: 'POST',
          payloadText: bodyText,
        });

        if (!allowed) {
          return false;
        }
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  // =========================================================================
  // 5. Proxy Storage.prototype.setItem (localStorage / sessionStorage)
  // =========================================================================
  if (typeof Storage !== 'undefined' && typeof Storage.prototype.setItem === 'function') {
    const nativeSetItem = Storage.prototype.setItem;
    Storage.prototype.setItem = new Proxy(nativeSetItem, {
      apply(target, thisArg, argArray: [string, string]) {
        const key = String(argArray[0] ?? '');
        const value = String(argArray[1] ?? '');

        const { allowed } = inspectAndDecide('API_STORAGE', {
          targetUrl: getPageUrl(),
          storageKey: key,
          storageValue: value,
          payloadText: `${key}=${value}`,
        });

        if (!allowed) {
          return undefined;
        }
        harvestIdentifier(value);
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  // =========================================================================
  // 6. Proxy Fingerprinting APIs (Canvas, WebGL, AudioContext)
  // =========================================================================
  if (typeof HTMLCanvasElement !== 'undefined') {
    const nativeToDataUrl = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = new Proxy(nativeToDataUrl, {
      apply(target, thisArg: HTMLCanvasElement, argArray: unknown[]) {
        // Offscreen or hidden canvases with non-trivial area are strong fingerprinting signals
        const isOffscreenOrHidden =
          !thisArg.isConnected ||
          thisArg.style?.display === 'none' ||
          thisArg.style?.visibility === 'hidden';
        if (isOffscreenOrHidden && thisArg.width * thisArg.height >= 16) {
          fingerprintingObservedOnPage = true;
          const { allowed } = inspectAndDecide('API_FINGERPRINT', {
            targetUrl: getPageUrl(),
            fingerprintApi: 'HTMLCanvasElement.toDataURL',
          });
          if (!allowed) {
            return 'data:image/png;base64,';
          }
        }
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  if (typeof WebGLRenderingContext !== 'undefined') {
    const nativeGetParam = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = new Proxy(nativeGetParam, {
      apply(target, thisArg, argArray: [number]) {
        const pname = argArray[0];
        // 37445 = UNMASKED_VENDOR_WEBGL, 37446 = UNMASKED_RENDERER_WEBGL
        if (pname === 37445 || pname === 37446) {
          fingerprintingObservedOnPage = true;
          const { allowed } = inspectAndDecide('API_FINGERPRINT', {
            targetUrl: getPageUrl(),
            fingerprintApi: `WebGLRenderingContext.getParameter(${pname})`,
          });
          if (!allowed) {
            return 'Privacy-Protected WebGL Renderer';
          }
        }
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  const AudioCtx =
    typeof AudioContext !== 'undefined'
      ? AudioContext
      : typeof OfflineAudioContext !== 'undefined'
      ? OfflineAudioContext
      : null;

  if (AudioCtx && typeof AudioCtx.prototype.createOscillator === 'function') {
    const nativeOsc = AudioCtx.prototype.createOscillator;
    AudioCtx.prototype.createOscillator = new Proxy(nativeOsc, {
      apply(target, thisArg, argArray: unknown[]) {
        // OfflineAudioContext oscillators are commonly used in audio-stack fingerprinting
        if (typeof OfflineAudioContext !== 'undefined' && thisArg instanceof OfflineAudioContext) {
          fingerprintingObservedOnPage = true;
          inspectAndDecide('API_FINGERPRINT', {
            targetUrl: getPageUrl(),
            fingerprintApi: 'OfflineAudioContext.createOscillator',
          });
        }
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  // =========================================================================
  // 7. Synchronous Dynamic DOM Insertion Guard (appendChild / insertBefore)
  // =========================================================================
  // Why: MutationObserver runs at microtask timing, which allows Chromium to
  // initiate network fetches for dynamically appended <script>/<img>/<iframe>
  // tags before the observer strips `src`. Intercepting appendChild/insertBefore
  // synchronously prevents pre-fetch leakage.
  function preGuardDynamicNode(node: unknown): void {
    if (!(node instanceof Element)) return;
    const tag = node.tagName.toUpperCase();
    let surface: InterceptionSurface | null = null;
    let rawTarget = '';

    if (tag === 'SCRIPT') {
      if (node.getAttribute('data-phe-blocked') === 'true') return;
      surface = 'DOM_SCRIPT';
      rawTarget = node.getAttribute('src') ?? '';
    } else if (tag === 'IFRAME') {
      if (node.getAttribute('data-phe-blocked') === 'true') return;
      surface = 'DOM_IFRAME';
      rawTarget = node.getAttribute('src') ?? '';
    } else if (tag === 'IMG') {
      if (node.getAttribute('data-phe-blocked') === 'true') return;
      surface = 'DOM_IMG';
      rawTarget = node.getAttribute('src') ?? '';
    } else if (tag === 'LINK') {
      if (node.getAttribute('data-phe-blocked') === 'true') return;
      const rel = (node.getAttribute('rel') ?? '').toLowerCase();
      if (!/\b(preconnect|dns-prefetch|prefetch|ping)\b/.test(rel)) return;
      surface = 'DOM_LINK';
      rawTarget = node.getAttribute('href') ?? '';
    } else {
      return;
    }

    if (!settings.enabled) return;

    const pageUrl = getPageUrl();
    const pageOrigin = getPageOrigin();
    const resolvedTarget = rawTarget ? safeParseUrl(rawTarget, pageUrl)?.href ?? rawTarget : '';
    const inlineContent = tag === 'SCRIPT' && !rawTarget ? node.textContent ?? '' : '';
    const styleAttr = (node.getAttribute('style') ?? '').toLowerCase();
    const isHidden =
      styleAttr.includes('display:none') ||
      styleAttr.includes('display: none') ||
      styleAttr.includes('visibility:hidden') ||
      styleAttr.includes('opacity:0');

    const wAttr = node.getAttribute('width');
    const hAttr = node.getAttribute('height');
    const heuristic = evaluateHeuristics({
      surface,
      pageOrigin,
      targetUrl: resolvedTarget,
      tagName: tag,
      rel: node.getAttribute('rel') ?? undefined,
      width: wAttr ? Number.parseFloat(wAttr) : null,
      height: hAttr ? Number.parseFloat(hAttr) : null,
      isHiddenStyle: isHidden,
      isDynamicInjection: true,
      inlineContent,
      fingerprintingObservedOnPage,
      knownIdentifiers: Array.from(knownIdentifiers),
    });

    const gpcActive = isGpcActive();
    const decision = evaluatePolicy(heuristic, {
      config: settings.policy,
      gpcSignalActive: gpcActive,
      surface,
    });

    if (!decision.allowed) {
      node.setAttribute('data-phe-blocked', 'true');
      node.setAttribute('data-phe-score', String(heuristic.score));
      node.setAttribute('data-phe-reason', decision.reason);
      if (tag === 'SCRIPT') {
        (node as HTMLScriptElement).type = 'javascript/blocked';
        if (rawTarget) {
          node.setAttribute('data-phe-orig-src', rawTarget);
          node.removeAttribute('src');
        }
        if (inlineContent.trim().length > 0) {
          node.textContent = `/* Neutralized by Privacy Heuristic Engine (score=${heuristic.score}) */`;
        }
      } else if (tag === 'IMG' || tag === 'IFRAME') {
        if (rawTarget) {
          node.setAttribute('data-phe-orig-src', rawTarget);
          node.removeAttribute('src');
        }
      } else if (tag === 'LINK' && rawTarget) {
        node.setAttribute('data-phe-orig-href', rawTarget);
        node.removeAttribute('href');
      }

      emitAuditEntry({
        id: generateLogId(),
        timestamp: new Date().toISOString(),
        pageUrl,
        pageOrigin,
        surface,
        targetUrl: resolvedTarget,
        targetDomain: heuristic.targetDomain,
        isThirdParty: heuristic.isThirdParty,
        riskScore: heuristic.score,
        category: heuristic.category,
        signals: heuristic.signals,
        actionTaken: decision.action,
        reason: decision.reason,
        regulatoryMode: settings.policy.mode,
        consentState: settings.policy.consentState,
        gpcActive,
      });
    }
  }

  if (typeof Node !== 'undefined') {
    const nativeAppendChild = Node.prototype.appendChild;
    Node.prototype.appendChild = new Proxy(nativeAppendChild, {
      apply(target, thisArg, argArray: [Node]) {
        preGuardDynamicNode(argArray[0]);
        return Reflect.apply(target, thisArg, argArray);
      },
    });

    const nativeInsertBefore = Node.prototype.insertBefore;
    Node.prototype.insertBefore = new Proxy(nativeInsertBefore, {
      apply(target, thisArg, argArray: [Node, Node | null]) {
        preGuardDynamicNode(argArray[0]);
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  // Keep domain helper imported cleanly for potential diagnostics
  void extractTargetDomain;
})();
