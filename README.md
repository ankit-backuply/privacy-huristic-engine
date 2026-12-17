# Privacy Heuristic Engine (PHE)

**Automated Client-Side Privacy Compliance: A Real-Time DOM-Mutation Heuristic Engine for Detecting and Blocking Unauthorized Third-Party Trackers Under GDPR and CCPA**

---

## Repository Structure

```text
Privacy-Huristing-Engine/
├── package.json                     # Build, test, and Playwright evaluation scripts
├── tsconfig.json                    # Strict TypeScript configuration
├── README.md                        # Project overview and usage instructions
├── docs/
│   └── HEURISTIC_MATRIX.md          # Complete weighted signal matrix & policy table
├── scripts/
│   └── build.mjs                    # esbuild bundler + MV3 icon & asset packager
├── extension/                       # Module A: Chrome Extension (TypeScript + MV3)
│   ├── manifest.json                # MV3 manifest (MAIN + ISOLATED document_start scripts)
│   ├── popup.html / popup.css       # Popup UI markup and styling
│   ├── icons/                       # 16x16, 48x48, 128x128 extension icons
│   └── src/
│       ├── types.ts                 # Shared telemetry, heuristic, and policy types
│       ├── shared/url_utils.ts      # Safe URL parsing, eTLD+1, opaque-origin guards
│       ├── heuristic_engine.ts      # 0–100 weighted heuristic scoring classifier
│       ├── policy_engine.ts         # GDPR (Opt-In) & CCPA/CPRA + GPC (Opt-Out) engine
│       ├── logger.ts                # Structured JSON audit logger & export builder
│       ├── injected_proxy.ts        # MAIN-world non-destructive API proxy
│       ├── content_script.ts        # ISOLATED-world MutationObserver & DOM neutralizer
│       ├── background.ts            # MV3 service worker & storage coordinator
│       └── popup.ts                 # Popup UI controller & JSON log exporter
├── harness/                         # Module B: Automated Evaluation Harness (Playwright)
│   ├── evaluate.ts                  # Headless Chromium runner (ext ON vs OFF, 3 states)
│   ├── test_fixture_server.ts       # Dual-origin local evaluation server (1P vs 3P)
│   ├── targets.json                 # Target URLs & CMP banner selectors
│   ├── ground_truth.csv             # Ground-truth labels for precision/recall/FPR
│   └── easyprivacy_sample.txt       # Static domain blocklist baseline
├── analysis/                        # Module C: Data Analysis & Benchmarking (Python)
│   ├── requirements.txt             # pandas, scikit-learn, matplotlib, numpy
│   └── analyze.py                   # Computes metrics, leakage, overhead, & PNG plots
├── tests/
│   └── heuristic_and_policy.test.ts # Unit tests for heuristics, policy, & edge cases
└── dist/                            # Built unpacked extension (`dist/extension/`) & bundles
```

---

## Quick Start

### 1. Install Dependencies & Build
```bash
npm install
npm run typecheck
npm run build
npm run test:unit
```
Load `dist/extension/` in Chrome (`chrome://extensions` → Developer Mode → **Load unpacked**).

### 2. Run Automated Evaluation Harness (Module B)
```bash
# Full evaluation across GDPR & CCPA and BASELINE / REJECT_ALL / ACCEPT_ALL
npm run evaluate

# Fast smoke run
npm run evaluate:smoke
```
Outputs `.har` traces, cookies snapshots, Core Web Vitals (`LCP`, `TBT`, script duration, heap size), and extension JSON audit logs to `results/runs/` and `results/evaluation_summary.json`.

### 3. Run Python Benchmarking & Plotting (Module C)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r analysis/requirements.txt
python3 analysis/analyze.py
```
Generates thesis-ready charts (`confusion_matrix.png`, `detection_metrics.png`, `compliance_leakage.png`, `performance_overhead.png`) and Markdown/CSV tables in `results/analysis/`.
