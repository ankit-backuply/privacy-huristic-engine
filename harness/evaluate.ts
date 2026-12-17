/**
 * Automated Playwright Evaluation Harness (Module B)
 *
 * Launches headless Chromium with the built MV3 Privacy Heuristic Engine
 * enabled vs. disabled across three consent states:
 *   1. BASELINE   (no CMP banner interaction)
 *   2. REJECT_ALL (opt-out / reject consent)
 *   3. ACCEPT_ALL (opt-in / accept consent)
 *
 * Captures per run:
 *   - Extension structured JSON audit logs
 *   - Full HTTP Archive (.har) network traces
 *   - Browser cookies snapshot
 *   - Core Web Vitals & runtime metrics (LCP, TBT, ScriptDuration, JSHeapUsedSize)
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { BrowserContext, chromium, Page } from 'playwright';
import { startFixtureServers } from './test_fixture_server';

type RegulatoryMode = 'GDPR' | 'CCPA';
type ConsentState = 'BASELINE' | 'REJECT_ALL' | 'ACCEPT_ALL';

interface TargetEntry {
  id: string;
  name: string;
  url: string;
  rejectSelector: string | null;
  acceptSelector: string | null;
  waitMs: number;
}

interface TargetConfig {
  modes: RegulatoryMode[];
  consentStates: ConsentState[];
  targets: TargetEntry[];
}

interface PerfMetrics {
  lcpMs: number | null;
  tbtMs: number;
  domContentLoadedMs: number | null;
  loadEventMs: number | null;
  scriptDurationMs: number | null;
  jsHeapUsedBytes: number | null;
}

interface RunSummaryRecord {
  runId: string;
  targetId: string;
  targetUrl: string;
  extensionEnabled: boolean;
  mode: RegulatoryMode;
  consentState: ConsentState;
  harFile: string;
  cookiesFile: string;
  perfFile: string;
  auditFile: string | null;
  cookieCount: number;
  harRequestCount: number;
  blockedAuditCount: number;
  allowedAuditCount: number;
  perf: PerfMetrics;
}

const ROOT_DIR = path.resolve(import.meta.dirname, '..', '..');
const EXTENSION_DIR = path.join(ROOT_DIR, 'dist', 'extension');
const TARGETS_PATH = path.join(ROOT_DIR, 'harness', 'targets.json');
const RESULTS_DIR = path.join(ROOT_DIR, 'results');
const RUNS_DIR = path.join(RESULTS_DIR, 'runs');

function resolveChromeExecutable(): string | undefined {
  const candidates = [
    process.env.CHROME_PATH,
    '/root/.cache/puppeteer/chrome/linux-131.0.6778.204/chrome-linux64/chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter((p): p is string => Boolean(p));

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

function ensureCleanResultsDir(): void {
  fs.mkdirSync(RUNS_DIR, { recursive: true });
}

async function getExtensionId(context: BrowserContext): Promise<string> {
  let workers = context.serviceWorkers();
  if (workers.length === 0) {
    const sw = await context.waitForEvent('serviceworker', { timeout: 10000 });
    workers = [sw];
  }
  const swUrl = workers[0].url();
  const match = swUrl.match(/^chrome-extension:\/\/([a-z]{32})\//);
  if (!match) {
    throw new Error(`Unable to parse extension ID from service worker URL: ${swUrl}`);
  }
  return match[1];
}

async function configureExtensionViaPopup(
  context: BrowserContext,
  extensionId: string,
  mode: RegulatoryMode,
  consentState: ConsentState
): Promise<void> {
  const popupPage = await context.newPage();
  await popupPage.goto(`chrome-extension://${extensionId}/popup.html`, {
    waitUntil: 'domcontentloaded',
  });

  await popupPage.evaluate(
    async ({ m, c }) => {
      await new Promise<void>((resolve) => {
        chrome.runtime.sendMessage(
          {
            type: 'UPDATE_SETTINGS',
            settings: { enabled: true },
            policy: { mode: m, consentState: c, respectGpc: true },
          },
          () => resolve()
        );
      });
      await new Promise<void>((resolve) => {
        chrome.runtime.sendMessage({ type: 'CLEAR_LOGS' }, () => resolve());
      });
    },
    { m: mode, c: consentState }
  );

  await popupPage.close();
}

async function exportExtensionLogsViaPopup(
  context: BrowserContext,
  extensionId: string
): Promise<{ entries: unknown[]; stats: Record<string, number> }> {
  const popupPage = await context.newPage();
  await popupPage.goto(`chrome-extension://${extensionId}/popup.html`, {
    waitUntil: 'domcontentloaded',
  });

  const exported = await popupPage.evaluate(async () => {
    return await new Promise<{ json: string }>((resolve) => {
      chrome.runtime.sendMessage({ type: 'EXPORT_LOGS' }, (res: { json: string }) =>
        resolve(res)
      );
    });
  });

  await popupPage.close();
  return JSON.parse(exported.json) as { entries: unknown[]; stats: Record<string, number> };
}

async function installWebVitalsObserver(context: BrowserContext): Promise<void> {
  await context.addInitScript(() => {
    const w = window as unknown as {
      __phePerf?: { lcpMs: number | null; tbtMs: number };
    };
    w.__phePerf = { lcpMs: null, tbtMs: 0 };

    try {
      const lcpObserver = new PerformanceObserver((list) => {
        const entries = list.getEntries();
        const last = entries[entries.length - 1];
        if (last && w.__phePerf) {
          w.__phePerf.lcpMs = Math.round(last.startTime * 100) / 100;
        }
      });
      lcpObserver.observe({ type: 'largest-contentful-paint', buffered: true });
    } catch {
      // LCP observer unsupported in some contexts
    }

    try {
      const ltObserver = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const blocking = Math.max(0, entry.duration - 50);
          if (w.__phePerf) {
            w.__phePerf.tbtMs += blocking;
          }
        }
      });
      ltObserver.observe({ type: 'longtask', buffered: true });
    } catch {
      // Longtask observer unsupported
    }
  });
}

async function collectPerfMetrics(page: Page): Promise<PerfMetrics> {
  let scriptDurationMs: number | null = null;
  let jsHeapUsedBytes: number | null = null;

  try {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Performance.enable');
    const { metrics } = await cdp.send('Performance.getMetrics');
    for (const m of metrics) {
      if (m.name === 'ScriptDuration') {
        scriptDurationMs = Math.round(m.value * 1000 * 100) / 100;
      } else if (m.name === 'JSHeapUsedSize') {
        jsHeapUsedBytes = Math.round(m.value);
      }
    }
    await cdp.detach();
  } catch {
    // CDP fallback handled below
  }

  const pagePerf = await page.evaluate(() => {
    const w = window as unknown as {
      __phePerf?: { lcpMs: number | null; tbtMs: number };
    };
    const nav = performance.getEntriesByType('navigation')[0] as
      | PerformanceNavigationTiming
      | undefined;
    const mem = (performance as Performance & { memory?: { usedJSHeapSize: number } }).memory;
    return {
      lcpMs: w.__phePerf?.lcpMs ?? null,
      tbtMs: Math.round((w.__phePerf?.tbtMs ?? 0) * 100) / 100,
      domContentLoadedMs: nav ? Math.round(nav.domContentLoadedEventEnd * 100) / 100 : null,
      loadEventMs: nav ? Math.round(nav.loadEventEnd * 100) / 100 : null,
      fallbackHeap: mem?.usedJSHeapSize ?? null,
    };
  });

  return {
    lcpMs: pagePerf.lcpMs,
    tbtMs: pagePerf.tbtMs,
    domContentLoadedMs: pagePerf.domContentLoadedMs,
    loadEventMs: pagePerf.loadEventMs,
    scriptDurationMs,
    jsHeapUsedBytes: jsHeapUsedBytes ?? pagePerf.fallbackHeap,
  };
}

function countHarEntries(harPath: string): number {
  try {
    const raw = JSON.parse(fs.readFileSync(harPath, 'utf-8')) as {
      log?: { entries?: Array<{ request?: { url?: string } }> };
    };
    const entries = raw.log?.entries ?? [];
    return entries.filter((e) => !e.request?.url?.startsWith('chrome-extension://')).length;
  } catch {
    return 0;
  }
}

async function runSingleScenario(params: {
  target: TargetEntry;
  extensionEnabled: boolean;
  mode: RegulatoryMode;
  consentState: ConsentState;
  executablePath?: string;
}): Promise<RunSummaryRecord> {
  const { target, extensionEnabled, mode, consentState, executablePath } = params;
  const runId = `${target.id}__${extensionEnabled ? 'ext-on' : 'ext-off'}__${mode}__${consentState}`;
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), `phe-eval-${runId}-`));

  const harFile = path.join(RUNS_DIR, `${runId}.har`);
  const cookiesFile = path.join(RUNS_DIR, `${runId}.cookies.json`);
  const perfFile = path.join(RUNS_DIR, `${runId}.perf.json`);
  const auditFile = extensionEnabled ? path.join(RUNS_DIR, `${runId}.audit.json`) : null;

  const args = [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--disable-dev-shm-usage',
  ];
  if (extensionEnabled) {
    args.push(`--disable-extensions-except=${EXTENSION_DIR}`);
    args.push(`--load-extension=${EXTENSION_DIR}`);
  }

  let context: BrowserContext | null = null;
  try {
    context = await chromium.launchPersistentContext(userDataDir, {
      headless: false, // Controlled via --headless=new so MV3 extensions load reliably
      executablePath,
      args,
      recordHar: {
        path: harFile,
        mode: 'full',
      },
      viewport: { width: 1280, height: 800 },
    });

    await installWebVitalsObserver(context);

    let extensionId = '';
    if (extensionEnabled) {
      extensionId = await getExtensionId(context);
      await configureExtensionViaPopup(context, extensionId, mode, consentState);
    }

    const page = context.pages()[0] ?? (await context.newPage());
    await page.goto(target.url, { waitUntil: 'networkidle', timeout: 20000 }).catch(async () => {
      await page.waitForLoadState('load');
    });

    if (consentState === 'REJECT_ALL' && target.rejectSelector) {
      const btn = page.locator(target.rejectSelector).first();
      if ((await btn.count()) > 0) {
        await btn.click().catch(() => {});
      }
    } else if (consentState === 'ACCEPT_ALL' && target.acceptSelector) {
      const btn = page.locator(target.acceptSelector).first();
      if ((await btn.count()) > 0) {
        await btn.click().catch(() => {});
      }
    }

    await page.waitForTimeout(target.waitMs);

    const perf = await collectPerfMetrics(page);
    const cookies = await context.cookies();
    fs.writeFileSync(cookiesFile, JSON.stringify(cookies, null, 2));
    fs.writeFileSync(perfFile, JSON.stringify(perf, null, 2));

    let blockedAuditCount = 0;
    let allowedAuditCount = 0;
    if (extensionEnabled && auditFile) {
      const exported = await exportExtensionLogsViaPopup(context, extensionId);
      fs.writeFileSync(auditFile, JSON.stringify(exported, null, 2));
      blockedAuditCount = (exported.stats.blocked ?? 0) + (exported.stats.neutralized ?? 0);
      allowedAuditCount = exported.stats.allowed ?? 0;
    }

    await context.close();
    context = null;

    const harRequestCount = countHarEntries(harFile);
    return {
      runId,
      targetId: target.id,
      targetUrl: target.url,
      extensionEnabled,
      mode,
      consentState,
      harFile: path.relative(ROOT_DIR, harFile),
      cookiesFile: path.relative(ROOT_DIR, cookiesFile),
      perfFile: path.relative(ROOT_DIR, perfFile),
      auditFile: auditFile ? path.relative(ROOT_DIR, auditFile) : null,
      cookieCount: cookies.length,
      harRequestCount,
      blockedAuditCount,
      allowedAuditCount,
      perf,
    };
  } finally {
    if (context) {
      await context.close().catch(() => {});
    }
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

async function main(): Promise<void> {
  if (!fs.existsSync(path.join(EXTENSION_DIR, 'manifest.json'))) {
    throw new Error(`Built extension not found at ${EXTENSION_DIR}. Run "npm run build" first.`);
  }

  ensureCleanResultsDir();
  const isSmoke = process.argv.includes('--smoke');
  const executablePath = resolveChromeExecutable();
  const rawConfig = JSON.parse(fs.readFileSync(TARGETS_PATH, 'utf-8')) as TargetConfig;

  const fixture = await startFixtureServers();
  console.log(`Fixture servers started: FP=${fixture.firstPartyOrigin} TP=${fixture.thirdPartyOrigin}`);

  try {
    const resolvedTargets: TargetEntry[] = rawConfig.targets.map((t) => ({
      ...t,
      url: t.url.replace('${FIRST_PARTY_ORIGIN}', fixture.firstPartyOrigin),
    }));

    const modes: RegulatoryMode[] = isSmoke ? ['GDPR'] : rawConfig.modes;
    const states: ConsentState[] = rawConfig.consentStates;
    const targets = isSmoke
      ? resolvedTargets.filter((t) => t.id === 'fixture-shop' || t.id === 'fixture-clean-app')
      : resolvedTargets;

    const summaries: RunSummaryRecord[] = [];

    for (const target of targets) {
      for (const mode of modes) {
        for (const consentState of states) {
          for (const extensionEnabled of [true, false]) {
            // Baseline disabled runs don't depend on GDPR vs CCPA toggle
            if (!extensionEnabled && mode !== modes[0]) {
              continue;
            }
            console.log(
              `Running [${target.id}] ext=${extensionEnabled ? 'ON' : 'OFF'} mode=${mode} state=${consentState}`
            );
            const record = await runSingleScenario({
              target,
              extensionEnabled,
              mode,
              consentState,
              executablePath,
            });
            summaries.push(record);
          }
        }
      }
    }

    const summaryPath = path.join(RESULTS_DIR, 'evaluation_summary.json');
    fs.writeFileSync(
      summaryPath,
      JSON.stringify(
        {
          generatedAt: new Date().toISOString(),
          firstPartyOrigin: fixture.firstPartyOrigin,
          thirdPartyOrigin: fixture.thirdPartyOrigin,
          chromeExecutable: executablePath ?? 'playwright-default',
          runs: summaries,
        },
        null,
        2
      )
    );
    console.log(`Evaluation complete. ${summaries.length} runs saved to ${summaryPath}`);
  } finally {
    await fixture.close();
  }
}

void main();
