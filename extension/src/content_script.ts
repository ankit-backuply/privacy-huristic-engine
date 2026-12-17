/**
 * ISOLATED-World DOM Mutation Interception & Policy Coordinator (`content_script.ts`)
 *
 * Runs at `document_start` in Chrome MV3's ISOLATED world:
 *   1. Synchronizes ExtensionSettings (GDPR/CCPA mode, consent state) from
 *      `chrome.storage.local` to the MAIN-world `injected_proxy.ts` via CustomEvent.
 *   2. Attaches a high-priority `MutationObserver` on `document` watching `childList`
 *      and tracking-relevant attributes (`src`, `href`, `style`, `width`, `height`, `type`)
 *      to intercept dynamically injected `<script>`, `<iframe>`, `<img>` (1x1 pixels),
 *      and `<link>` elements BEFORE execution or network fetch.
 *   3. Neutralizes blocked DOM nodes (`type="javascript/blocked"`, `data-phe-blocked="true"`,
 *      and stripping `src`/`href` while preserving `data-phe-orig-src` for auditability).
 *   4. Relays structured `AuditLogEntry` events from both worlds to `background.ts`.
 */

import { evaluateHeuristics } from './heuristic_engine';
import { generateLogId } from './logger';
import { DEFAULT_POLICY_CONFIG, evaluatePolicy } from './policy_engine';
import { safeParseUrl } from './shared/url_utils';
import {
  AuditLogEntry,
  ExtensionSettings,
  InterceptionSurface,
} from './types';

(function initPrivacyContentScript(): void {
  if (typeof document === 'undefined') {
    return;
  }

  let settings: ExtensionSettings = {
    enabled: true,
    policy: { ...DEFAULT_POLICY_CONFIG },
  };
  let settingsLoaded = false;

  interface DeferredDomRecord {
    el: Element;
    heuristic: ReturnType<typeof evaluateHeuristics>;
    surface: InterceptionSurface;
    targetUrl: string;
  }
  const deferredBeforeSettings: DeferredDomRecord[] = [];

  const processedElements = new WeakMap<Element, string>();

  function getPageOrigin(): string {
    try {
      if (window.location?.origin && window.location.origin !== 'null') {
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

  function isGpcActive(): boolean {
    try {
      return Boolean((navigator as Navigator & { globalPrivacyControl?: boolean }).globalPrivacyControl);
    } catch {
      return false;
    }
  }

  function broadcastSettingsToMainWorld(): void {
    try {
      document.documentElement?.setAttribute('data-phe-settings', JSON.stringify(settings));
    } catch {
      // Ignore if root element is unavailable
    }
    window.dispatchEvent(new CustomEvent('phe:policy-update', { detail: settings }));
  }

  function forwardAuditLog(entry: AuditLogEntry): void {
    try {
      if (typeof chrome !== 'undefined' && chrome.runtime?.sendMessage) {
        chrome.runtime.sendMessage({ type: 'LOG_ENTRY', entry }).catch(() => {
          // Service worker may be sleeping or unloading; ignore transient disconnect
        });
      }
    } catch {
      // Ignore extension context invalidated on reload
    }
  }

  // Receive runtime API interception telemetry from MAIN-world injected_proxy.ts
  window.addEventListener('phe:audit-event', (event: Event) => {
    const custom = event as CustomEvent<AuditLogEntry>;
    if (custom.detail) {
      forwardAuditLog(custom.detail);
    }
  });

  // Notify MAIN-world proxy that our audit listener is active
  window.dispatchEvent(new CustomEvent('phe:bridge-ready'));

  function restoreElement(el: Element): void {
    el.removeAttribute('data-phe-blocked');
    el.removeAttribute('data-phe-score');
    el.removeAttribute('data-phe-reason');
    const tag = el.tagName.toUpperCase();
    if (tag === 'SCRIPT') {
      const origSrc = el.getAttribute('data-phe-orig-src');
      const origType = el.getAttribute('data-phe-orig-type');
      if (origSrc) {
        const clone = document.createElement('script');
        clone.src = origSrc;
        if (origType && origType !== 'javascript/blocked') {
          clone.type = origType;
        }
        processedElements.set(clone, `DOM_SCRIPT|${origSrc}|0||`);
        el.replaceWith(clone);
      }
    } else if (tag === 'IMG' || tag === 'IFRAME') {
      const origSrc = el.getAttribute('data-phe-orig-src');
      if (origSrc) {
        el.setAttribute('src', origSrc);
        el.removeAttribute('data-phe-orig-src');
      }
    } else if (tag === 'LINK') {
      const origHref = el.getAttribute('data-phe-orig-href');
      if (origHref) {
        el.setAttribute('href', origHref);
        el.removeAttribute('data-phe-orig-href');
      }
    }
  }

  function finalizeDomDecision(
    el: Element,
    heuristic: ReturnType<typeof evaluateHeuristics>,
    surface: InterceptionSurface,
    targetUrl: string,
    wasPreNeutralized: boolean
  ): void {
    const pageUrl = getPageUrl();
    const pageOrigin = getPageOrigin();
    const gpcActive = isGpcActive();

    if (!settings.enabled) {
      if (wasPreNeutralized) restoreElement(el);
      forwardAuditLog({
        id: generateLogId(),
        timestamp: new Date().toISOString(),
        pageUrl,
        pageOrigin,
        surface,
        targetUrl,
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
      return;
    }

    const decision = evaluatePolicy(heuristic, {
      config: settings.policy,
      gpcSignalActive: gpcActive,
      surface,
    });

    if (!decision.allowed && !wasPreNeutralized) {
      neutralizeElement(el, heuristic.score, decision.reason);
    } else if (decision.allowed && wasPreNeutralized) {
      restoreElement(el);
    }

    forwardAuditLog({
      id: generateLogId(),
      timestamp: new Date().toISOString(),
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
      gpcActive,
    });
  }

  // Load persisted settings immediately and listen for popup/background updates
  if (typeof chrome !== 'undefined' && chrome.storage?.local) {
    chrome.storage.local.get(['phe_settings'], (res) => {
      if (res.phe_settings) {
        settings = {
          enabled: res.phe_settings.enabled ?? true,
          policy: { ...DEFAULT_POLICY_CONFIG, ...(res.phe_settings.policy ?? {}) },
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
            item.el.getAttribute('data-phe-blocked') === 'true'
          );
        }
      }
    });

    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName === 'local' && changes.phe_settings?.newValue) {
        const next = changes.phe_settings.newValue as Partial<ExtensionSettings>;
        settings = {
          enabled: next.enabled ?? true,
          policy: { ...DEFAULT_POLICY_CONFIG, ...(next.policy ?? {}) },
        };
        broadcastSettingsToMainWorld();
      }
    });
  } else {
    settingsLoaded = true;
  }

  function parseDimension(el: Element, attrName: 'width' | 'height'): number | null {
    const attrVal = el.getAttribute(attrName);
    if (attrVal !== null && attrVal.trim() !== '') {
      const parsed = Number.parseFloat(attrVal);
      if (!Number.isNaN(parsed)) return parsed;
    }
    const styleVal = (el as HTMLElement).style?.[attrName];
    if (styleVal && styleVal.endsWith('px')) {
      const parsed = Number.parseFloat(styleVal);
      if (!Number.isNaN(parsed)) return parsed;
    }
    return null;
  }

  function hasHiddenStyle(el: Element): boolean {
    const styleAttr = (el.getAttribute('style') ?? '').toLowerCase();
    if (
      styleAttr.includes('display:none') ||
      styleAttr.includes('display: none') ||
      styleAttr.includes('visibility:hidden') ||
      styleAttr.includes('visibility: hidden') ||
      styleAttr.includes('opacity:0') ||
      styleAttr.includes('opacity: 0')
    ) {
      return true;
    }
    const htmlEl = el as HTMLElement;
    return (
      htmlEl.style?.display === 'none' ||
      htmlEl.style?.visibility === 'hidden' ||
      htmlEl.style?.opacity === '0'
    );
  }

  function neutralizeElement(el: Element, score: number, reason: string): void {
    el.setAttribute('data-phe-blocked', 'true');
    el.setAttribute('data-phe-score', String(score));
    el.setAttribute('data-phe-reason', reason);

    const tag = el.tagName.toUpperCase();
    if (tag === 'SCRIPT') {
      const scriptEl = el as HTMLScriptElement;
      if (scriptEl.type !== 'javascript/blocked') {
        scriptEl.setAttribute('data-phe-orig-type', scriptEl.type || 'text/javascript');
        scriptEl.type = 'javascript/blocked';
      }
      const src = scriptEl.getAttribute('src');
      if (src) {
        scriptEl.setAttribute('data-phe-orig-src', src);
        scriptEl.removeAttribute('src');
      }
      if (scriptEl.textContent && scriptEl.textContent.trim().length > 0) {
        scriptEl.setAttribute('data-phe-orig-inline-len', String(scriptEl.textContent.length));
        scriptEl.textContent = `/* Neutralized by Privacy Heuristic Engine (score=${score}) */`;
      }
    } else if (tag === 'IMG' || tag === 'IFRAME') {
      const src = el.getAttribute('src');
      if (src) {
        el.setAttribute('data-phe-orig-src', src);
        el.removeAttribute('src');
      }
      if (tag === 'IMG') {
        (el as HTMLImageElement).srcset = '';
      }
    } else if (tag === 'LINK') {
      const href = el.getAttribute('href');
      if (href) {
        el.setAttribute('data-phe-orig-href', href);
        el.removeAttribute('href');
      }
    }
  }

  function inspectElement(el: Element): void {
    const tag = el.tagName?.toUpperCase();
    let surface: InterceptionSurface | null = null;
    let rawTarget = '';

    if (tag === 'SCRIPT') {
      if (el.getAttribute('type') === 'javascript/blocked' || el.getAttribute('data-phe-blocked') === 'true') {
        return;
      }
      surface = 'DOM_SCRIPT';
      rawTarget = el.getAttribute('src') ?? '';
    } else if (tag === 'IFRAME') {
      if (el.getAttribute('data-phe-blocked') === 'true') return;
      surface = 'DOM_IFRAME';
      rawTarget = el.getAttribute('src') ?? '';
    } else if (tag === 'IMG') {
      if (el.getAttribute('data-phe-blocked') === 'true') return;
      surface = 'DOM_IMG';
      rawTarget = el.getAttribute('src') ?? '';
    } else if (tag === 'LINK') {
      if (el.getAttribute('data-phe-blocked') === 'true') return;
      const rel = (el.getAttribute('rel') ?? '').toLowerCase();
      if (!/\b(preconnect|dns-prefetch|prefetch|ping)\b/.test(rel)) {
        return;
      }
      surface = 'DOM_LINK';
      rawTarget = el.getAttribute('href') ?? '';
    } else {
      return;
    }

    const inlineText = tag === 'SCRIPT' && !rawTarget ? el.textContent ?? '' : '';
    const pageUrl = getPageUrl();
    const resolvedTarget = rawTarget ? safeParseUrl(rawTarget, pageUrl)?.href ?? rawTarget : '';

    // Avoid re-scoring identical element+target state on unrelated attribute churn
    const fingerprintKey = `${surface}|${resolvedTarget}|${inlineText.length}|${el.getAttribute('width') ?? ''}|${el.getAttribute('height') ?? ''}`;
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
      rel: el.getAttribute('rel') ?? undefined,
      width: parseDimension(el, 'width'),
      height: parseDimension(el, 'height'),
      isHiddenStyle: hasHiddenStyle(el),
      isDynamicInjection: document.readyState !== 'loading',
      inlineContent: inlineText,
    });

    if (!settingsLoaded) {
      // Fail-closed until async chrome.storage.local settles; re-evaluated within ~2ms
      const provisional = evaluatePolicy(heuristic, {
        config: settings.policy,
        gpcSignalActive: isGpcActive(),
        surface,
      });
      if (!provisional.allowed) {
        neutralizeElement(el, heuristic.score, provisional.reason);
      }
      deferredBeforeSettings.push({
        el,
        heuristic,
        surface,
        targetUrl: resolvedTarget,
      });
      return;
    }

    finalizeDomDecision(el, heuristic, surface, resolvedTarget, false);
  }

  function inspectSubtree(node: Node): void {
    if (node.nodeType !== Node.ELEMENT_NODE) return;
    const el = node as Element;
    inspectElement(el);
    const descendants = el.querySelectorAll?.('script, iframe, img, link');
    if (descendants) {
      for (let i = 0; i < descendants.length; i += 1) {
        inspectElement(descendants[i]);
      }
    }
  }

  // High-priority MutationObserver attached at document_start
  const observer = new MutationObserver((mutations) => {
    for (const mutation of mutations) {
      if (mutation.type === 'childList') {
        for (let i = 0; i < mutation.addedNodes.length; i += 1) {
          inspectSubtree(mutation.addedNodes[i]);
        }
      } else if (mutation.type === 'attributes' && mutation.target instanceof Element) {
        inspectElement(mutation.target);
      }
    }
  });

  observer.observe(document, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ['src', 'href', 'style', 'width', 'height', 'type', 'rel'],
  });
})();
