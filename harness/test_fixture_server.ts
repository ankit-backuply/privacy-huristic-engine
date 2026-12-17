/**
 * Deterministic Local Evaluation Fixture Server (Module B)
 *
 * Spins up two distinct HTTP origins:
 *   - First-party origin: http://127.0.0.1:<fpPort>
 *   - Third-party origin: http://localhost:<tpPort>
 *
 * Because `127.0.0.1` and `localhost` resolve to different registrable domains
 * in the browser and in `url_utils.ts`, this provides an offline, zero-flake,
 * reproducible testbed covering essential first-party behavior, CMP banners,
 * tracking pixels, dynamic tag-manager injection, fingerprinting, cookie/storage
 * writes, and edge cases (opaque about:blank iframes, malformed URLs).
 */

import http from 'node:http';
import { AddressInfo } from 'node:net';

export interface FixtureServerHandle {
  firstPartyOrigin: string;
  thirdPartyOrigin: string;
  close: () => Promise<void>;
}

const TRANSPARENT_1X1_GIF = Buffer.from(
  'R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7',
  'base64'
);

function renderShopHtml(tpOrigin: string): string {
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

function renderNewsHtml(tpOrigin: string): string {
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

function renderCleanAppHtml(): string {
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

export async function startFixtureServers(): Promise<FixtureServerHandle> {
  let tpOriginRef = '';

  const tpServer = http.createServer((req, res) => {
    const urlPath = req.url ?? '/';
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (urlPath.startsWith('/pixel')) {
      res.writeHead(200, { 'Content-Type': 'image/gif', 'Cache-Control': 'no-store' });
      res.end(TRANSPARENT_1X1_GIF);
      return;
    }
    if (urlPath.startsWith('/gtm.js') || urlPath.startsWith('/analytics.js')) {
      res.writeHead(200, { 'Content-Type': 'application/javascript' });
      res.end('window.__tpTrackerLoaded = true;');
      return;
    }
    if (urlPath.startsWith('/sync_frame')) {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<!doctype html><html><body>sync</body></html>');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ received: true, path: urlPath }));
  });

  const fpServer = http.createServer((req, res) => {
    const urlPath = (req.url ?? '/').split('?')[0];
    if (urlPath === '/shop') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderShopHtml(tpOriginRef));
      return;
    }
    if (urlPath === '/news') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderNewsHtml(tpOriginRef));
      return;
    }
    if (urlPath === '/clean-app') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderCleanAppHtml());
      return;
    }
    if (urlPath === '/static/app.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript' });
      res.end('window.__fpAppReady = true;');
      return;
    }
    if (urlPath === '/static/hero.gif') {
      res.writeHead(200, { 'Content-Type': 'image/gif' });
      res.end(TRANSPARENT_1X1_GIF);
      return;
    }
    if (urlPath === '/api/workspace-state') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ workspace: 'default', status: 'ok' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(renderShopHtml(tpOriginRef));
  });

  await new Promise<void>((resolve) => tpServer.listen(0, 'localhost', resolve));
  const tpAddr = tpServer.address() as AddressInfo;
  tpOriginRef = `http://localhost:${tpAddr.port}`;

  await new Promise<void>((resolve) => fpServer.listen(0, '127.0.0.1', resolve));
  const fpAddr = fpServer.address() as AddressInfo;
  const firstPartyOrigin = `http://127.0.0.1:${fpAddr.port}`;

  return {
    firstPartyOrigin,
    thirdPartyOrigin: tpOriginRef,
    close: async () => {
      await Promise.all([
        new Promise<void>((resolve) => fpServer.close(() => resolve())),
        new Promise<void>((resolve) => tpServer.close(() => resolve())),
      ]);
    },
  };
}

// Allow running standalone via `npm run fixture-server` for manual browser inspection
if (process.argv[1]?.endsWith('test_fixture_server.js')) {
  const handle = await startFixtureServers();
  console.log(`First-Party Origin : ${handle.firstPartyOrigin}`);
  console.log(`Third-Party Origin : ${handle.thirdPartyOrigin}`);
  console.log(`Routes: ${handle.firstPartyOrigin}/shop | /news | /clean-app`);
}
