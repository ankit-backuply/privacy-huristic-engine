/**
 * Shared TypeScript definitions for the Privacy Heuristic Engine (PHE).
 * Covers interception surfaces, weighted heuristic signals, regulatory modes,
 * policy enforcement decisions, and structured JSON audit logging.
 */

export type RegulatoryMode = 'GDPR' | 'CCPA';

export type ConsentState = 'BASELINE' | 'REJECT_ALL' | 'ACCEPT_ALL';

export type ScriptCategory = 'ESSENTIAL' | 'ANALYTICS' | 'TRACKER';

export type ActionTaken = 'ALLOWED' | 'BLOCKED' | 'NEUTRALIZED';

export type InterceptionSurface =
  | 'DOM_SCRIPT'
  | 'DOM_IFRAME'
  | 'DOM_IMG'
  | 'DOM_LINK'
  | 'API_FETCH'
  | 'API_XHR'
  | 'API_BEACON'
  | 'API_COOKIE'
  | 'API_STORAGE'
  | 'API_FINGERPRINT';

export type HeuristicSignalId =
  | 'DOM_THIRD_PARTY_ORIGIN'
  | 'DOM_TRACKING_PIXEL'
  | 'DOM_DYNAMIC_TAG_INJECTION'
  | 'DOM_HIDDEN_IFRAME'
  | 'DOM_PREFETCH_PING'
  | 'URL_UUID_IDENTIFIER'
  | 'URL_HASHED_EMAIL'
  | 'URL_CROSS_SITE_TRACKING_PARAMS'
  | 'API_FINGERPRINTING_CALL'
  | 'API_BEACON_OR_EXFIL_PAYLOAD'
  | 'STORAGE_THIRD_PARTY_COOKIE_WRITE'
  | 'STORAGE_UNPROMPTED_WEB_STORAGE'
  | 'STORAGE_PERSISTENT_ID_READ_EXFIL';

export interface HeuristicSignalMatch {
  id: HeuristicSignalId;
  category: 'DOM' | 'PAYLOAD' | 'STORAGE';
  weight: number;
  evidence: string;
}

export interface HeuristicConfig {
  weights: Record<HeuristicSignalId, number>;
  /** Scores >= analyticsThreshold and < trackerThreshold classify as ANALYTICS */
  analyticsThreshold: number;
  /** Scores >= trackerThreshold classify as TRACKER */
  trackerThreshold: number;
}

export interface HeuristicInput {
  surface: InterceptionSurface;
  pageOrigin: string;
  targetUrl?: string;
  tagName?: string;
  rel?: string;
  width?: number | null;
  height?: number | null;
  isHiddenStyle?: boolean;
  isDynamicInjection?: boolean;
  inlineContent?: string;
  method?: string;
  payloadText?: string;
  cookieString?: string;
  storageKey?: string;
  storageValue?: string;
  fingerprintApi?: string;
  fingerprintingObservedOnPage?: boolean;
  /** Previously seen persistent IDs in cookies/localStorage for correlation */
  knownIdentifiers?: string[];
}

export interface HeuristicResult {
  score: number;
  rawScore: number;
  category: ScriptCategory;
  isThirdParty: boolean;
  targetDomain: string;
  signals: HeuristicSignalMatch[];
}

export interface PolicyConfig {
  mode: RegulatoryMode;
  consentState: ConsentState;
  /** Threshold at or above which GDPR mode blocks when consent is not granted */
  gdprBlockThreshold: number;
  /** Threshold at or above which CCPA mode blocks when opted out or GPC is active */
  ccpaBlockThreshold: number;
  /** Whether navigator.globalPrivacyControl === true triggers CCPA opt-out */
  respectGpc: boolean;
}

export interface PolicyContext {
  config: PolicyConfig;
  gpcSignalActive: boolean;
  surface: InterceptionSurface;
}

export interface PolicyDecision {
  allowed: boolean;
  action: ActionTaken;
  reason: string;
  effectiveOptOut: boolean;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  pageUrl: string;
  pageOrigin: string;
  surface: InterceptionSurface;
  targetUrl: string;
  targetDomain: string;
  isThirdParty: boolean;
  riskScore: number;
  category: ScriptCategory;
  signals: HeuristicSignalMatch[];
  actionTaken: ActionTaken;
  reason: string;
  regulatoryMode: RegulatoryMode;
  consentState: ConsentState;
  gpcActive: boolean;
}

export interface AuditStats {
  total: number;
  allowed: number;
  blocked: number;
  neutralized: number;
  essential: number;
  analytics: number;
  tracker: number;
}

export interface ExtensionSettings {
  policy: PolicyConfig;
  enabled: boolean;
}

export type RuntimeMessage =
  | { type: 'GET_STATE' }
  | { type: 'UPDATE_SETTINGS'; settings: Partial<ExtensionSettings>; policy?: Partial<PolicyConfig> }
  | { type: 'LOG_ENTRY'; entry: AuditLogEntry }
  | { type: 'CLEAR_LOGS' }
  | { type: 'EXPORT_LOGS' };
