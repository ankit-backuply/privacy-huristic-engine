// harness/evaluate.ts
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium } from "playwright";

// harness/test_fixture_server.ts
import http from "node:http";
var TRANSPARENT_1X1_GIF = Buffer.from(
  "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7",
  "base64"
);
function renderShopHtml(tpOrigin) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Demo Shop - Evaluation Fixture</title>
  <script src="/static/app.js"></script>
  <link rel="preconnect" href="${tpOrigin}/pre" />
</head>
<body>
  <main>
    <h1>Demo E-Commerce Store</h1>
    <img src="/static/hero.gif" width="120" height="40" alt="Store Banner" />
    <!-- 1x1 third-party tracking pixel -->
    <img src="${tpOrigin}/pixel?uid=550e8400-e29b-41d4-a716-446655440000&utm_source=eval" width="1" height="1" alt="" />
  </main>

  <div id="cmp-banner" role="dialog" aria-label="Cookie Consent">
    <p>We use cookies and third-party analytics.</p>
    <button id="cmp-reject" type="button">Reject All</button>
    <button id="cmp-accept" type="button">Accept All</button>
  </div>

  <!-- Third-party tag manager script -->
  <script src="${tpOrigin}/gtm.js?id=GTM-TEST123"></script>

  <script>
    // Simulate consent-independent pre-consent tracking unless blocked by PHE
    document.cookie = "_ga=GA1.2.550e8400-e29b-41d4-a716-446655440000; Max-Age=86400; path=/";
    localStorage.setItem("visitor_uuid", "550e8400-e29b-41d4-a716-446655440000");

    // Outbound hashed-email exfiltration via fetch
    fetch("${tpOrigin}/collect?em=5d41402abc4b2a76b9719d911017c592&cid=550e8400-e29b-41d4-a716-446655440000", {
      method: "POST",
      body: JSON.stringify({
        userAgent: navigator.userAgent,
        screenResolution: screen.width + "x" + screen.height,
        uid: "550e8400-e29b-41d4-a716-446655440000"
      })
    }).catch(function () {});

    // Outbound unload telemetry via sendBeacon
    navigator.sendBeacon("${tpOrigin}/beacon?fbclid=IwAR1234567890", "event=pageview");

    document.getElementById("cmp-reject").addEventListener("click", function () {
      document.getElementById("cmp-banner").setAttribute("data-choice", "rejected");
    });
    document.getElementById("cmp-accept").addEventListener("click", function () {
      document.getElementById("cmp-banner").setAttribute("data-choice", "accepted");
    });
  </script>
</body>
</html>`;
}
function renderNewsHtml(tpOrigin) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Demo News Portal - Evaluation Fixture</title>
  <script src="/static/app.js"></script>
</head>
<body>
  <article>
    <h1>Daily Privacy Gazette</h1>
    <p>Evaluating hidden iframes, XHR exfiltration, and stateless fingerprinting.</p>
  </article>

  <!-- Benign opaque iframe edge case -->
  <iframe id="sandbox-preview" src="about:blank" width="300" height="100"></iframe>

  <!-- Hidden third-party tracking iframe -->
  <iframe src="${tpOrigin}/sync_frame?uid=9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d" width="1" height="1" style="display:none"></iframe>

  <div id="cmp-banner">
    <button id="cmp-reject" type="button">Reject All</button>
    <button id="cmp-accept" type="button">Accept All</button>
  </div>

  <script>
    // Offscreen Canvas fingerprinting probe
    try {
      var c = document.createElement("canvas");
      c.width = 200;
      c.height = 50;
      var ctx = c.getContext("2d");
      if (ctx) {
        ctx.fillText("phe-fp-probe", 10, 20);
        c.toDataURL();
      }
    } catch (e) {}

    // Dynamic 3P script injection
    var dyn = document.createElement("script");
    dyn.src = "${tpOrigin}/analytics.js";
    document.body.appendChild(dyn);

    // XHR exfiltration with SHA-256 hashed email
    try {
      var xhr = new XMLHttpRequest();
      xhr.open("POST", "${tpOrigin}/match?sha256=2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
      xhr.send("timezone=UTC&viewport=1280x720");
    } catch (e) {}

    document.getElementById("cmp-reject").addEventListener("click", function () {
      document.getElementById("cmp-banner").setAttribute("data-choice", "rejected");
    });
    document.getElementById("cmp-accept").addEventListener("click", function () {
      document.getElementById("cmp-banner").setAttribute("data-choice", "accepted");
    });
  </script>
</body>
</html>`;
}
function renderCleanAppHtml() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Clean First-Party App - Breakage Control Fixture</title>
  <script src="/static/app.js"></script>
</head>
<body>
  <main>
    <h1>First-Party Productivity Workspace</h1>
    <img src="/static/hero.gif" width="160" height="48" alt="App Logo" />
    <canvas id="ui-chart" width="240" height="120"></canvas>
  </main>
  <script>
    // Essential first-party state (must NOT be flagged as tracker)
    document.cookie = "theme=dark; path=/; SameSite=Lax";
    localStorage.setItem("sidebar_collapsed", "false");
    fetch("/api/workspace-state").catch(function () {});

    // Visible UI canvas rendering (must NOT trigger offscreen fingerprinting block)
    var chart = document.getElementById("ui-chart");
    var cctx = chart.getContext("2d");
    if (cctx) {
      cctx.fillStyle = "#2563eb";
      cctx.fillRect(10, 10, 100, 60);
      chart.toDataURL();
    }
  </script>
</body>
</html>`;
}
async function startFixtureServers() {
  let tpOriginRef = "";
  const tpServer = http.createServer((req, res) => {
    const urlPath = req.url ?? "/";
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }
    if (urlPath.startsWith("/pixel")) {
      res.writeHead(200, { "Content-Type": "image/gif", "Cache-Control": "no-store" });
      res.end(TRANSPARENT_1X1_GIF);
      return;
    }
    if (urlPath.startsWith("/gtm.js") || urlPath.startsWith("/analytics.js")) {
      res.writeHead(200, { "Content-Type": "application/javascript" });
      res.end("window.__tpTrackerLoaded = true;");
      return;
    }
    if (urlPath.startsWith("/sync_frame")) {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<!doctype html><html><body>sync</body></html>");
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ received: true, path: urlPath }));
  });
  const fpServer = http.createServer((req, res) => {
    const urlPath = (req.url ?? "/").split("?")[0];
    if (urlPath === "/shop") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(renderShopHtml(tpOriginRef));
      return;
    }
    if (urlPath === "/news") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(renderNewsHtml(tpOriginRef));
      return;
    }
    if (urlPath === "/clean-app") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(renderCleanAppHtml());
      return;
    }
    if (urlPath === "/static/app.js") {
      res.writeHead(200, { "Content-Type": "application/javascript" });
      res.end("window.__fpAppReady = true;");
      return;
    }
    if (urlPath === "/static/hero.gif") {
      res.writeHead(200, { "Content-Type": "image/gif" });
      res.end(TRANSPARENT_1X1_GIF);
      return;
    }
    if (urlPath === "/api/workspace-state") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ workspace: "default", status: "ok" }));
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(renderShopHtml(tpOriginRef));
  });
  await new Promise((resolve) => tpServer.listen(0, "localhost", resolve));
  const tpAddr = tpServer.address();
  tpOriginRef = `http://localhost:${tpAddr.port}`;
  await new Promise((resolve) => fpServer.listen(0, "127.0.0.1", resolve));
  const fpAddr = fpServer.address();
  const firstPartyOrigin = `http://127.0.0.1:${fpAddr.port}`;
  return {
    firstPartyOrigin,
    thirdPartyOrigin: tpOriginRef,
    close: async () => {
      await Promise.all([
        new Promise((resolve) => fpServer.close(() => resolve())),
        new Promise((resolve) => tpServer.close(() => resolve()))
      ]);
    }
  };
}
if (process.argv[1]?.endsWith("test_fixture_server.js")) {
  const handle = await startFixtureServers();
  console.log(`First-Party Origin : ${handle.firstPartyOrigin}`);
  console.log(`Third-Party Origin : ${handle.thirdPartyOrigin}`);
  console.log(`Routes: ${handle.firstPartyOrigin}/shop | /news | /clean-app`);
}

// harness/evaluate.ts
var ROOT_DIR = path.resolve(import.meta.dirname, "..", "..");
var EXTENSION_DIR = path.join(ROOT_DIR, "dist", "extension");
var TARGETS_PATH = path.join(ROOT_DIR, "harness", "targets.json");
var RESULTS_DIR = path.join(ROOT_DIR, "results");
var RUNS_DIR = path.join(RESULTS_DIR, "runs");
function resolveChromeExecutable() {
  const candidates = [
    process.env.CHROME_PATH,
    "/root/.cache/puppeteer/chrome/linux-131.0.6778.204/chrome-linux64/chrome",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser"
  ].filter((p) => Boolean(p));
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return void 0;
}
function ensureCleanResultsDir() {
  fs.mkdirSync(RUNS_DIR, { recursive: true });
}
async function getExtensionId(context) {
  let workers = context.serviceWorkers();
  if (workers.length === 0) {
    const sw = await context.waitForEvent("serviceworker", { timeout: 1e4 });
    workers = [sw];
  }
  const swUrl = workers[0].url();
  const match = swUrl.match(/^chrome-extension:\/\/([a-z]{32})\//);
  if (!match) {
    throw new Error(`Unable to parse extension ID from service worker URL: ${swUrl}`);
  }
  return match[1];
}
async function configureExtensionViaPopup(context, extensionId, mode, consentState) {
  const popupPage = await context.newPage();
  await popupPage.goto(`chrome-extension://${extensionId}/popup.html`, {
    waitUntil: "domcontentloaded"
  });
  await popupPage.evaluate(
    async ({ m, c }) => {
      await new Promise((resolve) => {
        chrome.runtime.sendMessage(
          {
            type: "UPDATE_SETTINGS",
            settings: { enabled: true },
            policy: { mode: m, consentState: c, respectGpc: true }
          },
          () => resolve()
        );
      });
      await new Promise((resolve) => {
        chrome.runtime.sendMessage({ type: "CLEAR_LOGS" }, () => resolve());
      });
    },
    { m: mode, c: consentState }
  );
  await popupPage.close();
}
async function exportExtensionLogsViaPopup(context, extensionId) {
  const popupPage = await context.newPage();
  await popupPage.goto(`chrome-extension://${extensionId}/popup.html`, {
    waitUntil: "domcontentloaded"
  });
  const exported = await popupPage.evaluate(async () => {
    return await new Promise((resolve) => {
      chrome.runtime.sendMessage(
        { type: "EXPORT_LOGS" },
        (res) => resolve(res)
      );
    });
  });
  await popupPage.close();
  return JSON.parse(exported.json);
}
async function installWebVitalsObserver(context) {
  await context.addInitScript(() => {
    const w = window;
    w.__phePerf = { lcpMs: null, tbtMs: 0 };
    try {
      const lcpObserver = new PerformanceObserver((list) => {
        const entries = list.getEntries();
        const last = entries[entries.length - 1];
        if (last && w.__phePerf) {
          w.__phePerf.lcpMs = Math.round(last.startTime * 100) / 100;
        }
      });
      lcpObserver.observe({ type: "largest-contentful-paint", buffered: true });
    } catch {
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
      ltObserver.observe({ type: "longtask", buffered: true });
    } catch {
    }
  });
}
async function collectPerfMetrics(page) {
  let scriptDurationMs = null;
  let jsHeapUsedBytes = null;
  try {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("Performance.enable");
    const { metrics } = await cdp.send("Performance.getMetrics");
    for (const m of metrics) {
      if (m.name === "ScriptDuration") {
        scriptDurationMs = Math.round(m.value * 1e3 * 100) / 100;
      } else if (m.name === "JSHeapUsedSize") {
        jsHeapUsedBytes = Math.round(m.value);
      }
    }
    await cdp.detach();
  } catch {
  }
  const pagePerf = await page.evaluate(() => {
    const w = window;
    const nav = performance.getEntriesByType("navigation")[0];
    const mem = performance.memory;
    return {
      lcpMs: w.__phePerf?.lcpMs ?? null,
      tbtMs: Math.round((w.__phePerf?.tbtMs ?? 0) * 100) / 100,
      domContentLoadedMs: nav ? Math.round(nav.domContentLoadedEventEnd * 100) / 100 : null,
      loadEventMs: nav ? Math.round(nav.loadEventEnd * 100) / 100 : null,
      fallbackHeap: mem?.usedJSHeapSize ?? null
    };
  });
  return {
    lcpMs: pagePerf.lcpMs,
    tbtMs: pagePerf.tbtMs,
    domContentLoadedMs: pagePerf.domContentLoadedMs,
    loadEventMs: pagePerf.loadEventMs,
    scriptDurationMs,
    jsHeapUsedBytes: jsHeapUsedBytes ?? pagePerf.fallbackHeap
  };
}
function countHarEntries(harPath) {
  try {
    const raw = JSON.parse(fs.readFileSync(harPath, "utf-8"));
    const entries = raw.log?.entries ?? [];
    return entries.filter((e) => !e.request?.url?.startsWith("chrome-extension://")).length;
  } catch {
    return 0;
  }
}
async function runSingleScenario(params) {
  const { target, extensionEnabled, mode, consentState, executablePath } = params;
  const runId = `${target.id}__${extensionEnabled ? "ext-on" : "ext-off"}__${mode}__${consentState}`;
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), `phe-eval-${runId}-`));
  const harFile = path.join(RUNS_DIR, `${runId}.har`);
  const cookiesFile = path.join(RUNS_DIR, `${runId}.cookies.json`);
  const perfFile = path.join(RUNS_DIR, `${runId}.perf.json`);
  const auditFile = extensionEnabled ? path.join(RUNS_DIR, `${runId}.audit.json`) : null;
  const args = [
    "--headless=new",
    "--no-sandbox",
    "--disable-gpu",
    "--disable-dev-shm-usage"
  ];
  if (extensionEnabled) {
    args.push(`--disable-extensions-except=${EXTENSION_DIR}`);
    args.push(`--load-extension=${EXTENSION_DIR}`);
  }
  let context = null;
  try {
    context = await chromium.launchPersistentContext(userDataDir, {
      headless: false,
      // Controlled via --headless=new so MV3 extensions load reliably
      executablePath,
      args,
      recordHar: {
        path: harFile,
        mode: "full"
      },
      viewport: { width: 1280, height: 800 }
    });
    await installWebVitalsObserver(context);
    let extensionId = "";
    if (extensionEnabled) {
      extensionId = await getExtensionId(context);
      await configureExtensionViaPopup(context, extensionId, mode, consentState);
    }
    const page = context.pages()[0] ?? await context.newPage();
    await page.goto(target.url, { waitUntil: "networkidle", timeout: 2e4 }).catch(async () => {
      await page.waitForLoadState("load");
    });
    if (consentState === "REJECT_ALL" && target.rejectSelector) {
      const btn = page.locator(target.rejectSelector).first();
      if (await btn.count() > 0) {
        await btn.click().catch(() => {
        });
      }
    } else if (consentState === "ACCEPT_ALL" && target.acceptSelector) {
      const btn = page.locator(target.acceptSelector).first();
      if (await btn.count() > 0) {
        await btn.click().catch(() => {
        });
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
      perf
    };
  } finally {
    if (context) {
      await context.close().catch(() => {
      });
    }
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}
async function main() {
  if (!fs.existsSync(path.join(EXTENSION_DIR, "manifest.json"))) {
    throw new Error(`Built extension not found at ${EXTENSION_DIR}. Run "npm run build" first.`);
  }
  ensureCleanResultsDir();
  const isSmoke = process.argv.includes("--smoke");
  const executablePath = resolveChromeExecutable();
  const rawConfig = JSON.parse(fs.readFileSync(TARGETS_PATH, "utf-8"));
  const fixture = await startFixtureServers();
  console.log(`Fixture servers started: FP=${fixture.firstPartyOrigin} TP=${fixture.thirdPartyOrigin}`);
  try {
    const resolvedTargets = rawConfig.targets.map((t) => ({
      ...t,
      url: t.url.replace("${FIRST_PARTY_ORIGIN}", fixture.firstPartyOrigin)
    }));
    const modes = isSmoke ? ["GDPR"] : rawConfig.modes;
    const states = rawConfig.consentStates;
    const targets = isSmoke ? resolvedTargets.filter((t) => t.id === "fixture-shop" || t.id === "fixture-clean-app") : resolvedTargets;
    const summaries = [];
    for (const target of targets) {
      for (const mode of modes) {
        for (const consentState of states) {
          for (const extensionEnabled of [true, false]) {
            if (!extensionEnabled && mode !== modes[0]) {
              continue;
            }
            console.log(
              `Running [${target.id}] ext=${extensionEnabled ? "ON" : "OFF"} mode=${mode} state=${consentState}`
            );
            const record = await runSingleScenario({
              target,
              extensionEnabled,
              mode,
              consentState,
              executablePath
            });
            summaries.push(record);
          }
        }
      }
    }
    const summaryPath = path.join(RESULTS_DIR, "evaluation_summary.json");
    fs.writeFileSync(
      summaryPath,
      JSON.stringify(
        {
          generatedAt: (/* @__PURE__ */ new Date()).toISOString(),
          firstPartyOrigin: fixture.firstPartyOrigin,
          thirdPartyOrigin: fixture.thirdPartyOrigin,
          chromeExecutable: executablePath ?? "playwright-default",
          runs: summaries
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
//# sourceMappingURL=evaluate.js.map
