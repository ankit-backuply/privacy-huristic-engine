/**
 * Audit Logger & Telemetry Aggregator (Module A)
 *
 * Maintains structured JSON decision logs and aggregate counters for the
 * extension popup UI and automated Playwright evaluation export.
 */

import { AuditLogEntry, AuditStats } from './types';

export const MAX_AUDIT_LOG_ENTRIES = 1500;

export function createEmptyStats(): AuditStats {
  return {
    total: 0,
    allowed: 0,
    blocked: 0,
    neutralized: 0,
    essential: 0,
    analytics: 0,
    tracker: 0,
  };
}

export function computeStats(entries: AuditLogEntry[]): AuditStats {
  const stats = createEmptyStats();
  for (const entry of entries) {
    stats.total += 1;
    if (entry.actionTaken === 'ALLOWED') stats.allowed += 1;
    else if (entry.actionTaken === 'BLOCKED') stats.blocked += 1;
    else if (entry.actionTaken === 'NEUTRALIZED') stats.neutralized += 1;

    if (entry.category === 'ESSENTIAL') stats.essential += 1;
    else if (entry.category === 'ANALYTICS') stats.analytics += 1;
    else if (entry.category === 'TRACKER') stats.tracker += 1;
  }
  return stats;
}

export function appendBoundedLog(
  existing: AuditLogEntry[],
  entry: AuditLogEntry,
  maxEntries: number = MAX_AUDIT_LOG_ENTRIES
): AuditLogEntry[] {
  const next = [...existing, entry];
  if (next.length > maxEntries) {
    return next.slice(next.length - maxEntries);
  }
  return next;
}

export function buildAuditExportPayload(
  entries: AuditLogEntry[],
  metadata: Record<string, unknown> = {}
): string {
  const payload = {
    exportedAt: new Date().toISOString(),
    engine: 'Privacy Heuristic Engine v1.0.0',
    stats: computeStats(entries),
    metadata,
    entries,
  };
  return JSON.stringify(payload, null, 2);
}

export function generateLogId(): string {
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
}
