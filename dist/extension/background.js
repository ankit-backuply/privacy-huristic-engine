// extension/src/logger.ts
var MAX_AUDIT_LOG_ENTRIES = 1500;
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
function appendBoundedLog(existing, entry, maxEntries = MAX_AUDIT_LOG_ENTRIES) {
  const next = [...existing, entry];
  if (next.length > maxEntries) {
    return next.slice(next.length - maxEntries);
  }
  return next;
}
function buildAuditExportPayload(entries, metadata = {}) {
  const payload = {
    exportedAt: (/* @__PURE__ */ new Date()).toISOString(),
    engine: "Privacy Heuristic Engine v1.0.0",
    stats: computeStats(entries),
    metadata,
    entries
  };
  return JSON.stringify(payload, null, 2);
}

// extension/src/policy_engine.ts
var DEFAULT_POLICY_CONFIG = {
  mode: "GDPR",
  consentState: "BASELINE",
  gdprBlockThreshold: 30,
  ccpaBlockThreshold: 45,
  respectGpc: true
};

// extension/src/background.ts
var DEFAULT_SETTINGS = {
  enabled: true,
  policy: { ...DEFAULT_POLICY_CONFIG }
};
var writeQueue = Promise.resolve();
function enqueueWrite(task) {
  writeQueue = writeQueue.then(task).catch(() => {
  });
  return writeQueue;
}
async function ensureInitialized() {
  const existing = await chrome.storage.local.get(["phe_settings", "phe_audit_logs", "phe_stats"]);
  const updates = {};
  if (!existing.phe_settings) {
    updates.phe_settings = DEFAULT_SETTINGS;
  }
  if (!Array.isArray(existing.phe_audit_logs)) {
    updates.phe_audit_logs = [];
  }
  if (!existing.phe_stats) {
    updates.phe_stats = createEmptyStats();
  }
  if (Object.keys(updates).length > 0) {
    await chrome.storage.local.set(updates);
  }
}
async function updateBadge(blockedCount) {
  try {
    const text = blockedCount > 0 ? blockedCount > 999 ? "999+" : String(blockedCount) : "";
    await chrome.action.setBadgeText({ text });
    await chrome.action.setBadgeBackgroundColor({ color: "#dc2626" });
  } catch {
  }
}
chrome.runtime.onInstalled.addListener(() => {
  void enqueueWrite(async () => {
    await ensureInitialized();
    await updateBadge(0);
  });
});
chrome.runtime.onStartup.addListener(() => {
  void enqueueWrite(async () => {
    await ensureInitialized();
    const res = await chrome.storage.local.get(["phe_stats"]);
    const stats = res.phe_stats ?? createEmptyStats();
    await updateBadge((stats.blocked ?? 0) + (stats.neutralized ?? 0));
  });
});
chrome.runtime.onMessage.addListener(
  (message, _sender, sendResponse) => {
    if (!message || typeof message.type !== "string") {
      return false;
    }
    if (message.type === "LOG_ENTRY") {
      void enqueueWrite(async () => {
        await ensureInitialized();
        const res = await chrome.storage.local.get(["phe_audit_logs"]);
        const logs = Array.isArray(res.phe_audit_logs) ? res.phe_audit_logs : [];
        const nextLogs = appendBoundedLog(logs, message.entry, MAX_AUDIT_LOG_ENTRIES);
        const nextStats = computeStats(nextLogs);
        await chrome.storage.local.set({
          phe_audit_logs: nextLogs,
          phe_stats: nextStats
        });
        await updateBadge(nextStats.blocked + nextStats.neutralized);
        sendResponse({ ok: true, stats: nextStats });
      });
      return true;
    }
    if (message.type === "GET_STATE") {
      void (async () => {
        await ensureInitialized();
        const res = await chrome.storage.local.get([
          "phe_settings",
          "phe_audit_logs",
          "phe_stats"
        ]);
        sendResponse({
          ok: true,
          settings: res.phe_settings ?? DEFAULT_SETTINGS,
          logs: res.phe_audit_logs ?? [],
          stats: res.phe_stats ?? createEmptyStats()
        });
      })();
      return true;
    }
    if (message.type === "UPDATE_SETTINGS") {
      void enqueueWrite(async () => {
        await ensureInitialized();
        const res = await chrome.storage.local.get(["phe_settings"]);
        const current = res.phe_settings ?? DEFAULT_SETTINGS;
        const next = {
          enabled: message.settings?.enabled ?? current.enabled,
          policy: {
            ...current.policy,
            ...message.settings?.policy ?? {},
            ...message.policy ?? {}
          }
        };
        await chrome.storage.local.set({ phe_settings: next });
        sendResponse({ ok: true, settings: next });
      });
      return true;
    }
    if (message.type === "CLEAR_LOGS") {
      void enqueueWrite(async () => {
        const emptyStats = createEmptyStats();
        await chrome.storage.local.set({
          phe_audit_logs: [],
          phe_stats: emptyStats
        });
        await updateBadge(0);
        sendResponse({ ok: true, stats: emptyStats });
      });
      return true;
    }
    if (message.type === "EXPORT_LOGS") {
      void (async () => {
        await ensureInitialized();
        const res = await chrome.storage.local.get(["phe_settings", "phe_audit_logs"]);
        const logs = res.phe_audit_logs ?? [];
        const json = buildAuditExportPayload(logs, {
          settings: res.phe_settings ?? DEFAULT_SETTINGS
        });
        sendResponse({ ok: true, json, count: logs.length });
      })();
      return true;
    }
    return false;
  }
);
//# sourceMappingURL=background.js.map
