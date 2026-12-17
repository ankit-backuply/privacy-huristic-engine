/**
 * Regulatory Policy & Consent State Engine (Module A)
 *
 * Translates a resource's HeuristicResult into an enforceable runtime decision
 * under two distinct legal regimes:
 *   1. GDPR (Opt-In): Default-deny for non-essential resources (score >= threshold)
 *      in BASELINE and REJECT_ALL states until explicit ACCEPT_ALL consent is granted.
 *   2. CCPA/CPRA (Opt-Out): Default-allow in BASELINE until either explicit REJECT_ALL
 *      ("Do Not Sell or Share My Personal Information") or an active Global Privacy
 *      Control signal (`navigator.globalPrivacyControl === true`) is detected.
 */

import { HeuristicResult, PolicyConfig, PolicyContext, PolicyDecision } from './types';

export const DEFAULT_POLICY_CONFIG: PolicyConfig = {
  mode: 'GDPR',
  consentState: 'BASELINE',
  gdprBlockThreshold: 30,
  ccpaBlockThreshold: 45,
  respectGpc: true,
};

/**
 * Evaluates whether a scored interception event is allowed or must be blocked/neutralized.
 */
export function evaluatePolicy(
  heuristic: HeuristicResult,
  context: PolicyContext
): PolicyDecision {
  const { config, gpcSignalActive, surface } = context;
  const isDomSurface =
    surface === 'DOM_SCRIPT' ||
    surface === 'DOM_IFRAME' ||
    surface === 'DOM_IMG' ||
    surface === 'DOM_LINK';

  const blockAction = isDomSurface ? 'NEUTRALIZED' : 'BLOCKED';

  // -------------------------------------------------------------------------
  // REGIME 1: GDPR (Strict Prior Opt-In — Art. 6(1)(a) & ePrivacy Art. 5(3))
  // -------------------------------------------------------------------------
  if (config.mode === 'GDPR') {
    if (config.consentState === 'ACCEPT_ALL') {
      return {
        allowed: true,
        action: 'ALLOWED',
        reason: 'GDPR: Explicit user consent (ACCEPT_ALL) active',
        effectiveOptOut: false,
      };
    }

    if (heuristic.score >= config.gdprBlockThreshold) {
      return {
        allowed: false,
        action: blockAction,
        reason: `GDPR (${config.consentState}): Score ${heuristic.score} >= threshold ${config.gdprBlockThreshold} without consent`,
        effectiveOptOut: true,
      };
    }

    return {
      allowed: true,
      action: 'ALLOWED',
      reason: `GDPR (${config.consentState}): Essential resource (score ${heuristic.score} < ${config.gdprBlockThreshold})`,
      effectiveOptOut: false,
    };
  }

  // -------------------------------------------------------------------------
  // REGIME 2: CCPA / CPRA (Opt-Out + Global Privacy Control — §1798.135)
  // -------------------------------------------------------------------------
  const gpcTriggered = config.respectGpc && gpcSignalActive;
  const effectiveOptOut = config.consentState === 'REJECT_ALL' || gpcTriggered;

  if (!effectiveOptOut) {
    return {
      allowed: true,
      action: 'ALLOWED',
      reason: `CCPA (${config.consentState}): No opt-out or GPC signal active; baseline execution permitted`,
      effectiveOptOut: false,
    };
  }

  // Under CCPA opt-out, block outbound sharing to flagged third-party endpoints,
  // tracking pixels/scripts, fingerprinting, and tracking cookie writes.
  const isOutboundSharingOrTracking =
    heuristic.isThirdParty ||
    surface === 'API_COOKIE' ||
    surface === 'API_STORAGE' ||
    surface === 'API_FINGERPRINT';

  if (isOutboundSharingOrTracking && heuristic.score >= config.ccpaBlockThreshold) {
    const triggerLabel = gpcTriggered ? 'GPC signal' : 'REJECT_ALL opt-out';
    return {
      allowed: false,
      action: blockAction,
      reason: `CCPA (${triggerLabel}): Blocked outbound sharing/tracking (score ${heuristic.score} >= ${config.ccpaBlockThreshold})`,
      effectiveOptOut: true,
    };
  }

  return {
    allowed: true,
    action: 'ALLOWED',
    reason: `CCPA (Opt-Out active): Below third-party sharing threshold (score ${heuristic.score})`,
    effectiveOptOut: true,
  };
}
