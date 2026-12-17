/**
 * Extension Popup Controller (`popup.ts`)
 *
 * Provides interactive controls for regulatory mode (GDPR vs CCPA),
 * consent state (BASELINE / REJECT_ALL / ACCEPT_ALL), live counters,
 * recent audit decision inspection, and JSON Audit Log export.
 */

import { computeStats } from './logger';
import { DEFAULT_POLICY_CONFIG } from './policy_engine';
import { AuditLogEntry, AuditStats, ConsentState, ExtensionSettings, RegulatoryMode } from './types';

interface GetStateResponse {
  ok: boolean;
  settings: ExtensionSettings;
  logs: AuditLogEntry[];
  stats: AuditStats;
}

const elModeGdpr = document.getElementById('mode-gdpr') as HTMLButtonElement;
const elModeCcpa = document.getElementById('mode-ccpa') as HTMLButtonElement;
const elConsentSelect = document.getElementById('consent-state') as HTMLSelectElement;
const elEngineToggle = document.getElementById('engine-enabled') as HTMLInputElement;
const elGpcToggle = document.getElementById('respect-gpc') as HTMLInputElement;
const elBlockedCount = document.getElementById('stat-blocked') as HTMLElement;
const elAllowedCount = document.getElementById('stat-allowed') as HTMLElement;
const elTrackerCount = document.getElementById('stat-trackers') as HTMLElement;
const elAnalyticsCount = document.getElementById('stat-analytics') as HTMLElement;
const elLogList = document.getElementById('log-list') as HTMLElement;
const elExportBtn = document.getElementById('btn-export') as HTMLButtonElement;
const elClearBtn = document.getElementById('btn-clear') as HTMLButtonElement;
const elModeHint = document.getElementById('mode-hint') as HTMLElement;

let currentSettings: ExtensionSettings = {
  enabled: true,
  policy: { ...DEFAULT_POLICY_CONFIG },
};

function sendMessage<T>(payload: unknown): Promise<T> {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(payload, (response: T) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve(response);
    });
  });
}

function renderSettings(settings: ExtensionSettings): void {
  currentSettings = settings;
  const isGdpr = settings.policy.mode === 'GDPR';
  elModeGdpr.classList.toggle('active', isGdpr);
  elModeCcpa.classList.toggle('active', !isGdpr);
  elConsentSelect.value = settings.policy.consentState;
  elEngineToggle.checked = settings.enabled;
  elGpcToggle.checked = settings.policy.respectGpc;
  elModeHint.textContent = isGdpr
    ? 'GDPR Opt-In: Blocks scripts & telemetry >= 30 until ACCEPT_ALL.'
    : 'CCPA Opt-Out: Allows baseline until REJECT_ALL or GPC signal.';
}

function renderStats(stats: AuditStats): void {
  elBlockedCount.textContent = String(stats.blocked + stats.neutralized);
  elAllowedCount.textContent = String(stats.allowed);
  elTrackerCount.textContent = String(stats.tracker);
  elAnalyticsCount.textContent = String(stats.analytics);
}

function renderLogs(logs: AuditLogEntry[]): void {
  if (!logs || logs.length === 0) {
    elLogList.innerHTML = '<div class="empty-state">No intercepted events recorded yet.</div>';
    return;
  }

  const recent = logs.slice(-30).reverse();
  elLogList.innerHTML = '';
  for (const entry of recent) {
    const row = document.createElement('div');
    row.className = 'log-row';

    const top = document.createElement('div');
    top.className = 'log-top';

    const domainSpan = document.createElement('span');
    domainSpan.className = 'log-domain';
    domainSpan.textContent = `${entry.targetDomain} (${entry.surface})`;

    const badge = document.createElement('span');
    const isBlocked = entry.actionTaken !== 'ALLOWED';
    badge.className = `badge ${isBlocked ? 'badge-blocked' : 'badge-allowed'}`;
    badge.textContent = `${entry.actionTaken} · ${entry.riskScore}`;

    top.appendChild(domainSpan);
    top.appendChild(badge);

    const meta = document.createElement('div');
    meta.className = 'log-meta';
    const signalNames = entry.signals.map((s) => s.id).join(', ') || 'NONE';
    meta.textContent = `[${entry.category}] ${signalNames}`;

    row.appendChild(top);
    row.appendChild(meta);
    elLogList.appendChild(row);
  }
}

async function refresh(): Promise<void> {
  const res = await sendMessage<GetStateResponse>({ type: 'GET_STATE' });
  if (res?.ok) {
    renderSettings(res.settings);
    renderStats(res.stats ?? computeStats(res.logs));
    renderLogs(res.logs);
  }
}

async function updatePolicy(partial: Partial<ExtensionSettings['policy']>): Promise<void> {
  const res = await sendMessage<{ ok: boolean; settings: ExtensionSettings }>({
    type: 'UPDATE_SETTINGS',
    settings: { enabled: currentSettings.enabled },
    policy: partial,
  });
  if (res?.ok) {
    renderSettings(res.settings);
  }
}

elModeGdpr.addEventListener('click', () => {
  void updatePolicy({ mode: 'GDPR' as RegulatoryMode });
});

elModeCcpa.addEventListener('click', () => {
  void updatePolicy({ mode: 'CCPA' as RegulatoryMode });
});

elConsentSelect.addEventListener('change', () => {
  void updatePolicy({ consentState: elConsentSelect.value as ConsentState });
});

elGpcToggle.addEventListener('change', () => {
  void updatePolicy({ respectGpc: elGpcToggle.checked });
});

elEngineToggle.addEventListener('change', () => {
  void (async () => {
    const res = await sendMessage<{ ok: boolean; settings: ExtensionSettings }>({
      type: 'UPDATE_SETTINGS',
      settings: { enabled: elEngineToggle.checked },
    });
    if (res?.ok) renderSettings(res.settings);
  })();
});

elExportBtn.addEventListener('click', () => {
  void (async () => {
    const res = await sendMessage<{ ok: boolean; json: string }>({ type: 'EXPORT_LOGS' });
    if (!res?.ok) return;
    const blob = new Blob([res.json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `phe-audit-log-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  })();
});

elClearBtn.addEventListener('click', () => {
  void (async () => {
    await sendMessage({ type: 'CLEAR_LOGS' });
    await refresh();
  })();
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === 'local' && (changes.phe_audit_logs || changes.phe_stats || changes.phe_settings)) {
    void refresh();
  }
});

void refresh();
