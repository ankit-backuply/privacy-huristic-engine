import assert from 'node:assert/strict';
import test from 'node:test';
import { evaluateHeuristics } from '../extension/src/heuristic_engine';
import { DEFAULT_POLICY_CONFIG, evaluatePolicy } from '../extension/src/policy_engine';
import {
  getRegistrableDomain,
  isOpaqueUrl,
  isThirdPartyOrigin,
  safeParseUrl,
} from '../extension/src/shared/url_utils';

test('url_utils handles opaque origins, malformed URLs, and same-site subdomains', () => {
  assert.equal(isOpaqueUrl('about:blank'), true);
  assert.equal(isOpaqueUrl('data:image/gif;base64,R0lGODlhAQAB'), true);
  assert.equal(isOpaqueUrl('blob:https://example.com/123'), true);
  assert.equal(safeParseUrl('http://[::1:bad'), null);

  assert.equal(getRegistrableDomain('cdn.shop.co.uk'), 'shop.co.uk');
  assert.equal(isThirdPartyOrigin('https://cdn.example.com/app.js', 'https://app.example.com/'), false);
  assert.equal(isThirdPartyOrigin('https://tracker.adtech.net/gtm.js', 'https://app.example.com/'), true);
  assert.equal(isThirdPartyOrigin('about:blank', 'https://app.example.com/'), false);
});

test('essential first-party assets and content-hashed bundles stay ESSENTIAL (< 30)', () => {
  const staticScript = evaluateHeuristics({
    surface: 'DOM_SCRIPT',
    pageOrigin: 'https://app.example.com',
    targetUrl: 'https://cdn.example.com/assets/app.5d41402abc4b2a76b9719d911017c592.js',
    isDynamicInjection: true,
  });
  assert.equal(staticScript.category, 'ESSENTIAL');
  assert.equal(staticScript.score, 0);

  const uiCookie = evaluateHeuristics({
    surface: 'API_COOKIE',
    pageOrigin: 'https://app.example.com',
    targetUrl: 'https://app.example.com',
    cookieString: 'theme=dark; path=/; SameSite=Lax',
  });
  assert.equal(uiCookie.category, 'ESSENTIAL');
  assert.equal(uiCookie.score, 0);
});

test('1x1 third-party tracking pixel with UUID scores as TRACKER (>= 60)', () => {
  const pixel = evaluateHeuristics({
    surface: 'DOM_IMG',
    pageOrigin: 'https://shop.example.com',
    targetUrl: 'https://pixel.adnet.io/pixel?uid=550e8400-e29b-41d4-a716-446655440000',
    width: 1,
    height: 1,
  });
  assert.equal(pixel.category, 'TRACKER');
  assert.ok(pixel.score >= 60, `Expected >= 60, got ${pixel.score}`);
});

test('hashed email + storage correlation exfiltration via fetch is caught', () => {
  const uid = '550e8400-e29b-41d4-a716-446655440000';
  const result = evaluateHeuristics({
    surface: 'API_FETCH',
    pageOrigin: 'https://news.example.com',
    targetUrl: `https://collect.tracker.io/collect?em=5d41402abc4b2a76b9719d911017c592&cid=${uid}`,
    method: 'POST',
    payloadText: `{"uid":"${uid}","userAgent":"Mozilla/5.0"}`,
    knownIdentifiers: [uid],
  });
  assert.equal(result.category, 'TRACKER');
  assert.ok(result.signals.some((s) => s.id === 'URL_HASHED_EMAIL'));
  assert.ok(result.signals.some((s) => s.id === 'STORAGE_PERSISTENT_ID_READ_EXFIL'));
});

test('policy engine enforces GDPR opt-in vs CCPA opt-out + GPC', () => {
  const analyticsTracker = evaluateHeuristics({
    surface: 'API_BEACON',
    pageOrigin: 'https://site.example.com',
    targetUrl: 'https://metrics.thirdparty.io/beacon?utm_source=test',
    method: 'POST',
  });
  assert.ok(analyticsTracker.score >= 45);

  // GDPR BASELINE -> BLOCKED
  const gdprBaseline = evaluatePolicy(analyticsTracker, {
    config: { ...DEFAULT_POLICY_CONFIG, mode: 'GDPR', consentState: 'BASELINE' },
    gpcSignalActive: false,
    surface: 'API_BEACON',
  });
  assert.equal(gdprBaseline.allowed, false);
  assert.equal(gdprBaseline.action, 'BLOCKED');

  // GDPR ACCEPT_ALL -> ALLOWED
  const gdprAccept = evaluatePolicy(analyticsTracker, {
    config: { ...DEFAULT_POLICY_CONFIG, mode: 'GDPR', consentState: 'ACCEPT_ALL' },
    gpcSignalActive: false,
    surface: 'API_BEACON',
  });
  assert.equal(gdprAccept.allowed, true);

  // CCPA BASELINE without GPC -> ALLOWED
  const ccpaBaseline = evaluatePolicy(analyticsTracker, {
    config: { ...DEFAULT_POLICY_CONFIG, mode: 'CCPA', consentState: 'BASELINE' },
    gpcSignalActive: false,
    surface: 'API_BEACON',
  });
  assert.equal(ccpaBaseline.allowed, true);

  // CCPA BASELINE with GPC active -> BLOCKED
  const ccpaGpc = evaluatePolicy(analyticsTracker, {
    config: { ...DEFAULT_POLICY_CONFIG, mode: 'CCPA', consentState: 'BASELINE' },
    gpcSignalActive: true,
    surface: 'API_BEACON',
  });
  assert.equal(ccpaGpc.allowed, false);
  assert.equal(ccpaGpc.action, 'BLOCKED');
});
