/**
 * MV3 Background Service Worker (`background.ts`)
 *
 * Coordinates extension state, persists audit logs in `chrome.storage.local`,
 * updates the toolbar badge with blocked/neutralized request counts, and
 * serves log-export requests for both the popup UI and Playwright evaluation.
 */

import {
  appendBoundedLog,
  buildAuditExportPayload,
  computeStats,
  createEmptyStats,
  MAX_AUDIT_LOG_ENTRIES,
} from './logger';
import { DEFAULT_POLICY_CONFIG } from './policy_engine';
import { AuditLogEntry, ExtensionSettings, RuntimeMessage } from './types';

const DEFAULT_SETTINGS: ExtensionSettings = {
  enabled: true,
  policy: { ...DEFAULT_POLICY_CONFIG },
};

// Serialize storage writes to prevent race conditions across concurrent frames/tabs
let writeQueue: Promise<void> = Promise.resolve();

function enqueueWrite(task: () => Promise<void>): Promise<void> {
  writeQueue = writeQueue.then(task).catch(() => {
    // Keep queue alive even if a single storage write fails
  });
  return writeQueue;
}

async function ensureInitialized(): Promise<void> {
  const existing = await chrome.storage.local.get(['phe_settings', 'phe_audit_logs', 'phe_stats']);
  const updates: Record<string, unknown> = {};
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

async function updateBadge(blockedCount: number): Promise<void> {
  try {
    const text = blockedCount > 0 ? (blockedCount > 999 ? '999+' : String(blockedCount)) : '';
    await chrome.action.setBadgeText({ text });
    await chrome.action.setBadgeBackgroundColor({ color: '#dc2626' });
  } catch {
    // Ignore if action API unavailable in headless edge states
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
    const res = await chrome.storage.local.get(['phe_stats']);
    const stats = res.phe_stats ?? createEmptyStats();
    await updateBadge((stats.blocked ?? 0) + (stats.neutralized ?? 0));
  });
});

chrome.runtime.onMessage.addListener(
  (message: RuntimeMessage, _sender, sendResponse): boolean => {
    if (!message || typeof message.type !== 'string') {
      return false;
    }

    if (message.type === 'LOG_ENTRY') {
      void enqueueWrite(async () => {
        await ensureInitialized();
        const res = await chrome.storage.local.get(['phe_audit_logs']);
        const logs = Array.isArray(res.phe_audit_logs)
          ? (res.phe_audit_logs as AuditLogEntry[])
          : [];
        const nextLogs = appendBoundedLog(logs, message.entry, MAX_AUDIT_LOG_ENTRIES);
        const nextStats = computeStats(nextLogs);
        await chrome.storage.local.set({
          phe_audit_logs: nextLogs,
          phe_stats: nextStats,
        });
        await updateBadge(nextStats.blocked + nextStats.neutralized);
        sendResponse({ ok: true, stats: nextStats });
      });
      return true;
    }

    if (message.type === 'GET_STATE') {
      void (async () => {
        await ensureInitialized();
        const res = await chrome.storage.local.get([
          'phe_settings',
          'phe_audit_logs',
          'phe_stats',
        ]);
        sendResponse({
          ok: true,
          settings: res.phe_settings ?? DEFAULT_SETTINGS,
          logs: res.phe_audit_logs ?? [],
          stats: res.phe_stats ?? createEmptyStats(),
        });
      })();
      return true;
    }

    if (message.type === 'UPDATE_SETTINGS') {
      void enqueueWrite(async () => {
        await ensureInitialized();
        const res = await chrome.storage.local.get(['phe_settings']);
        const current = (res.phe_settings as ExtensionSettings | undefined) ?? DEFAULT_SETTINGS;
        const next: ExtensionSettings = {
          enabled: message.settings?.enabled ?? current.enabled,
          policy: {
            ...current.policy,
            ...(message.settings?.policy ?? {}),
            ...(message.policy ?? {}),
          },
        };
        await chrome.storage.local.set({ phe_settings: next });
        sendResponse({ ok: true, settings: next });
      });
      return true;
    }

    if (message.type === 'CLEAR_LOGS') {
      void enqueueWrite(async () => {
        const emptyStats = createEmptyStats();
        await chrome.storage.local.set({
          phe_audit_logs: [],
          phe_stats: emptyStats,
        });
        await updateBadge(0);
        sendResponse({ ok: true, stats: emptyStats });
      });
      return true;
    }

    if (message.type === 'EXPORT_LOGS') {
      void (async () => {
        await ensureInitialized();
        const res = await chrome.storage.local.get(['phe_settings', 'phe_audit_logs']);
        const logs = (res.phe_audit_logs as AuditLogEntry[] | undefined) ?? [];
        const json = buildAuditExportPayload(logs, {
          settings: res.phe_settings ?? DEFAULT_SETTINGS,
        });
        sendResponse({ ok: true, json, count: logs.length });
      })();
      return true;
    }

    return false;
  }
);
