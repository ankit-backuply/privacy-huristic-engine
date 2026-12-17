# Heuristic Scoring Matrix & Regulatory Policy Specification

## 1. Overview
The Privacy Heuristic Engine (PHE) computes a bounded real-time risk score $S \in [0, 100]$ for every intercepted DOM resource (`<script>`, `<iframe>`, `<img>`, `<link>`) and runtime API operation (`document.cookie`, `fetch`, `XMLHttpRequest`, `navigator.sendBeacon`, `localStorage`/`sessionStorage`, and browser fingerprinting APIs).

$$S = \min\left(100,\; \sum_{i \in M} w_i\right)$$

where $M$ is the set of heuristic signals triggered by the inspected artifact or request, and $w_i$ is the point weight defined below.

---

## 2. Weighted Signal Matrix

### Category A: DOM & Attribute Signals
| Signal ID | Weight | Target Surface | Detection Logic | Rationale |
|---|---:|---|---|---|
| `DOM_THIRD_PARTY_ORIGIN` | +20 | `<script>`, `<iframe>`, `<img>`, `<link>`, Network APIs | Target URL resolves to a registrable domain (eTLD+1) different from `location.hostname`. Safely ignores opaque origins (`about:blank`, `data:`, `blob:`) and same-site subdomains (`cdn.example.com` vs `app.example.com`). | Distinguishes external data recipients from first-party/CDN assets. |
| `DOM_TRACKING_PIXEL` | +30 | `<img>` | Explicit width/height $\le 2$ px (e.g., `1x1`, `0x0`) OR CSS hiding (`display:none`, `visibility:hidden`, `opacity:0`) paired with small dimensions or tracking path. | 1x1 beacons bypass `<script>` blockers to fire GET-based tracking requests. |
| `DOM_DYNAMIC_TAG_INJECTION` | +20 | `<script>`, `<iframe>` | Node injected dynamically after initial parser phase (`readyState !== 'loading'`) OR matches tag-manager / pixel-loader URL patterns (`/gtm\.js\|gtag\/js\|fbevents\.js\|analytics\.js\|collect\b\|pixel\|beacon/i`). | Catches piggybacked secondary trackers injected post-load by tag managers. |
| `DOM_HIDDEN_IFRAME` | +25 | `<iframe>` | Third-party `<iframe>` with dimensions $\le 2$ px or hidden CSS attributes (`display:none`, `visibility:hidden`). | Hidden frames are commonly used for cookie syncing and silent third-party storage access. |
| `DOM_PREFETCH_PING` | +15 | `<link>`, `<script>` | `<link rel="preconnect\|dns-prefetch\|prefetch\|ping">` to third-party origin, OR `<script>` URL containing telemetry path tokens (`/tr\b\|/collect\|/pixel\|/telemetry\|/sync\|/match/i`). | Pre-connect hints and beacon endpoints leak visit intent before user interaction. |

### Category B: Payload, URL & Fingerprinting Signals
| Signal ID | Weight | Target Surface | Detection Logic | Rationale |
|---|---:|---|---|---|
| `URL_UUID_IDENTIFIER` | +20 | URL query, POST body | Regex match for RFC 4122 UUIDs (`[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`) or high-entropy ID params (`cid`, `uid`, `client_id`, `visitor_id`, `device_id`, `fbp`, `fbc`, `_ga`). | Persistent pseudonymous IDs constitute personal data under GDPR Art. 4(1) and CCPA §1798.140. |
| `URL_HASHED_EMAIL` | +25 | URL query, POST body | Presence of MD5 (32-hex), SHA-1 (40-hex), or SHA-256 (64-hex) tokens, especially paired with identity keys (`email`, `em`, `hem`, `sha256`, `md5`). | Hashed emails remain deterministic cross-site identifiers ("pseudonymized data"). |
| `URL_CROSS_SITE_TRACKING_PARAMS` | +15 | URL query, payload | Presence of cross-site click/attribution or viewport telemetry params (`gclid`, `fbclid`, `msclkid`, `ttclid`, `utm_*`, `dl=`, `dt=`, `sr=`, `vp=`). | Enables cross-context profiling and referral leakage. |
| `API_FINGERPRINTING_CALL` | +30 | Runtime JS APIs | Invocations of `HTMLCanvasElement.prototype.toDataURL` / `toBlob`, `CanvasRenderingContext2D.prototype.getImageData`, `WebGLRenderingContext.prototype.getParameter` (vendor/renderer), or `AudioContext` / `OfflineAudioContext` probing (correlated with page activity or third-party context). | Stateless device fingerprinting circumvents cookie controls entirely (ePrivacy Art. 5(3)). |
| `API_BEACON_OR_EXFIL_PAYLOAD` | +15 | `sendBeacon`, `fetch`, `XHR` | Outbound beacon or JSON/form POST to a third-party host carrying telemetry keys (`userAgent`, `screen`, `timezone`, `language`, `events`, `cookies`). | Indicates active behavioral or environment exfiltration. |

### Category C: Storage & Cookie Signals
| Signal ID | Weight | Target Surface | Detection Logic | Rationale |
|---|---:|---|---|---|
| `STORAGE_THIRD_PARTY_COOKIE_WRITE` | +25 | `document.cookie` | Cookie write with persistent lifetime (`Max-Age > 0` or `Expires`), `SameSite=None`, or tracking cookie names (`_ga`, `_gid`, `_fbp`, `_fbc`, `uid`, `sid`, `__utm*`). | Detects client-side JS setting long-lived tracking cookies (CNAME/first-party cookie cloaking). |
| `STORAGE_UNPROMPTED_WEB_STORAGE` | +20 | `localStorage`, `sessionStorage` | `setItem(key, val)` where `key` matches tracking/identity tokens (`uuid`, `visitor`, `client_id`, `user_id`, `fp`, `analytics`, `_ga`, `fbp`) or `val` contains a UUID/hash. | Catches trackers migrating identifiers from cookies to Web Storage. |
| `STORAGE_PERSISTENT_ID_READ_EXFIL` | +15 | `fetch`, `XHR`, `sendBeacon`, `<img>` | Outbound third-party request contains an identifier string previously observed in `document.cookie` or `localStorage`. | Proves active storage-to-network identifier exfiltration. |

---

## 3. Classification Thresholds

| Score Range | Classification | Meaning |
|---:|---|---|
| `0 – 29` | `ESSENTIAL` | Functional first-party assets, strictly necessary scripts, benign UI operations. |
| `30 – 59` | `ANALYTICS` | First-party/third-party measurement or moderate telemetry signals requiring consent under GDPR. |
| `60 – 100` | `TRACKER` | High-confidence cross-site tracking, persistent ID exfiltration, tracking pixels, or fingerprinting. |

---

## 4. Regulatory Policy Engine (GDPR vs. CCPA/CPRA)

| Mode | Consent State | `navigator.globalPrivacyControl` | Decision Rule |
|---|---|---|---|
| **GDPR (Opt-In)** | `BASELINE` | Any | **Block** if `score >= 30` (`ANALYTICS` or `TRACKER`). Allow `ESSENTIAL`. |
| **GDPR (Opt-In)** | `REJECT_ALL` | Any | **Block** if `score >= 30` (`ANALYTICS` or `TRACKER`). Allow `ESSENTIAL`. |
| **GDPR (Opt-In)** | `ACCEPT_ALL` | Any | **Allow** all categories (still scored and audit-logged). |
| **CCPA / CPRA (Opt-Out)** | `BASELINE` | `false` / unset | **Allow** baseline execution (log all detections). |
| **CCPA / CPRA (Opt-Out)** | `BASELINE` | `true` (GPC active) | **Enforce Opt-Out**: Block outbound sharing & trackers to third-party endpoints (`score >= 45` and third-party/exfiltration). |
| **CCPA / CPRA (Opt-Out)** | `REJECT_ALL` | Any | **Block** outbound sharing & trackers to third-party endpoints (`score >= 45`). |
| **CCPA / CPRA (Opt-Out)** | `ACCEPT_ALL` | `false` / unset | **Allow** all categories (audit-logged). |
| **CCPA / CPRA (Opt-Out)** | `ACCEPT_ALL` | `true` (GPC active) | **Enforce GPC Override** (configurable; defaults to respecting GPC opt-out for third-party sharing unless explicit site-level override). |
