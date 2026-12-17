"use strict";
(() => {
  // extension/src/logger.ts
  function createEmptyStats() {
    return {
      total: 0,
      allowed: 0,
      blocked: 0,
      neutralized: 0,
      essential: 0,
      analytics: 0,
      tracker: 0
    };
  }
  function computeStats(entries) {
    const stats = createEmptyStats();
    for (const entry of entries) {
      stats.total += 1;
      if (entry.actionTaken === "ALLOWED") stats.allowed += 1;
      else if (entry.actionTaken === "BLOCKED") stats.blocked += 1;
      else if (entry.actionTaken === "NEUTRALIZED") stats.neutralized += 1;
      if (entry.category === "ESSENTIAL") stats.essential += 1;
      else if (entry.category === "ANALYTICS") stats.analytics += 1;
      else if (entry.category === "TRACKER") stats.tracker += 1;
    }
    return stats;
  }

  // extension/src/policy_engine.ts
  var DEFAULT_POLICY_CONFIG = {
    mode: "GDPR",
    consentState: "BASELINE",
    gdprBlockThreshold: 30,
    ccpaBlockThreshold: 45,
    respectGpc: true
  };

  // extension/src/popup.ts
  var elModeGdpr = document.getElementById("mode-gdpr");
  var elModeCcpa = document.getElementById("mode-ccpa");
  var elConsentSelect = document.getElementById("consent-state");
  var elEngineToggle = document.getElementById("engine-enabled");
  var elGpcToggle = document.getElementById("respect-gpc");
  var elBlockedCount = document.getElementById("stat-blocked");
  var elAllowedCount = document.getElementById("stat-allowed");
  var elTrackerCount = document.getElementById("stat-trackers");
  var elAnalyticsCount = document.getElementById("stat-analytics");
  var elLogList = document.getElementById("log-list");
  var elExportBtn = document.getElementById("btn-export");
  var elClearBtn = document.getElementById("btn-clear");
  var elModeHint = document.getElementById("mode-hint");
  var currentSettings = {
    enabled: true,
    policy: { ...DEFAULT_POLICY_CONFIG }
  };
  function sendMessage(payload) {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendMessage(payload, (response) => {
        if (chrome.runtime.lastError) {
          reject(new Error(chrome.runtime.lastError.message));
          return;
        }
        resolve(response);
      });
    });
  }
  function renderSettings(settings) {
    currentSettings = settings;
    const isGdpr = settings.policy.mode === "GDPR";
    elModeGdpr.classList.toggle("active", isGdpr);
    elModeCcpa.classList.toggle("active", !isGdpr);
    elConsentSelect.value = settings.policy.consentState;
    elEngineToggle.checked = settings.enabled;
    elGpcToggle.checked = settings.policy.respectGpc;
    elModeHint.textContent = isGdpr ? "GDPR Opt-In: Blocks scripts & telemetry >= 30 until ACCEPT_ALL." : "CCPA Opt-Out: Allows baseline until REJECT_ALL or GPC signal.";
  }
  function renderStats(stats) {
    elBlockedCount.textContent = String(stats.blocked + stats.neutralized);
    elAllowedCount.textContent = String(stats.allowed);
    elTrackerCount.textContent = String(stats.tracker);
    elAnalyticsCount.textContent = String(stats.analytics);
  }
  function renderLogs(logs) {
    if (!logs || logs.length === 0) {
      elLogList.innerHTML = '<div class="empty-state">No intercepted events recorded yet.</div>';
      return;
    }
    const recent = logs.slice(-30).reverse();
    elLogList.innerHTML = "";
    for (const entry of recent) {
      const row = document.createElement("div");
      row.className = "log-row";
      const top = document.createElement("div");
      top.className = "log-top";
      const domainSpan = document.createElement("span");
      domainSpan.className = "log-domain";
      domainSpan.textContent = `${entry.targetDomain} (${entry.surface})`;
      const badge = document.createElement("span");
      const isBlocked = entry.actionTaken !== "ALLOWED";
      badge.className = `badge ${isBlocked ? "badge-blocked" : "badge-allowed"}`;
      badge.textContent = `${entry.actionTaken} \xB7 ${entry.riskScore}`;
      top.appendChild(domainSpan);
      top.appendChild(badge);
      const meta = document.createElement("div");
      meta.className = "log-meta";
      const signalNames = entry.signals.map((s) => s.id).join(", ") || "NONE";
      meta.textContent = `[${entry.category}] ${signalNames}`;
      row.appendChild(top);
      row.appendChild(meta);
      elLogList.appendChild(row);
    }
  }
  async function refresh() {
    const res = await sendMessage({ type: "GET_STATE" });
    if (res?.ok) {
      renderSettings(res.settings);
      renderStats(res.stats ?? computeStats(res.logs));
      renderLogs(res.logs);
    }
  }
  async function updatePolicy(partial) {
    const res = await sendMessage({
      type: "UPDATE_SETTINGS",
      settings: { enabled: currentSettings.enabled },
      policy: partial
    });
    if (res?.ok) {
      renderSettings(res.settings);
    }
  }
  elModeGdpr.addEventListener("click", () => {
    void updatePolicy({ mode: "GDPR" });
  });
  elModeCcpa.addEventListener("click", () => {
    void updatePolicy({ mode: "CCPA" });
  });
  elConsentSelect.addEventListener("change", () => {
    void updatePolicy({ consentState: elConsentSelect.value });
  });
  elGpcToggle.addEventListener("change", () => {
    void updatePolicy({ respectGpc: elGpcToggle.checked });
  });
  elEngineToggle.addEventListener("change", () => {
    void (async () => {
      const res = await sendMessage({
        type: "UPDATE_SETTINGS",
        settings: { enabled: elEngineToggle.checked }
      });
      if (res?.ok) renderSettings(res.settings);
    })();
  });
  elExportBtn.addEventListener("click", () => {
    void (async () => {
      const res = await sendMessage({ type: "EXPORT_LOGS" });
      if (!res?.ok) return;
      const blob = new Blob([res.json], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `phe-audit-log-${Date.now()}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    })();
  });
  elClearBtn.addEventListener("click", () => {
    void (async () => {
      await sendMessage({ type: "CLEAR_LOGS" });
      await refresh();
    })();
  });
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName === "local" && (changes.phe_audit_logs || changes.phe_stats || changes.phe_settings)) {
      void refresh();
    }
  });
  void refresh();
})();
//# sourceMappingURL=popup.js.map
