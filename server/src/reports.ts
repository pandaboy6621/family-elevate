import { audit } from "./audit.js";
import type { DB, RequestRow } from "./db.js";
import { emitRequest } from "./events.js";
import { getRequestForDevice } from "./requests.js";

/**
 * When an approved grant ends, the agent reports what it closed and what changed on the PC
 * during the grant. A report that never arrives is itself a warning sign (agent stopped,
 * PC kept off the network), so the server alerts on it.
 */

export type ChangeKind = "admin" | "user" | "task" | "service" | "agentfile";

export interface GrantReport {
  outcome: "removed" | "not_granted" | "one_action";
  detail?: string;
  baseline: "ok" | "missing" | "error";
  closed_processes: string[];
  changes: { kind: ChangeKind; change: "added" | "removed" | "changed"; name: string }[];
  changes_total: number;
  /**
   * Sign-ins made while the user was an administrator that are still open after removal. Windows
   * fixes group membership at sign-in, so each can still approve its own admin prompts (no
   * password) until it signs out. Optional: older agents don't send it.
   */
  admin_capable_sessions?: { session_id: number; process_count: number; processes: string[] }[];
}

/** The agent has 120 s to act on a decision; then the grant runs; then this much slack. */
export const DECISION_PICKUP_SECONDS = 120;
export const REPORT_GRACE_SECONDS = 10 * 60;

const NO_CONTROL = "^[^\\u0000-\\u001f\\u007f]*$";
const text = (max: number) => ({ type: "string", maxLength: max, pattern: NO_CONTROL }) as const;

export const reportSchema = {
  body: {
    type: "object",
    additionalProperties: false,
    required: ["outcome", "baseline", "closed_processes", "changes", "changes_total"],
    properties: {
      outcome: { enum: ["removed", "not_granted", "one_action"] },
      detail: text(200),
      baseline: { enum: ["ok", "missing", "error"] },
      closed_processes: { type: "array", maxItems: 30, items: text(200) },
      changes: {
        type: "array",
        maxItems: 50,
        items: {
          type: "object",
          additionalProperties: false,
          required: ["kind", "change", "name"],
          properties: {
            kind: { enum: ["admin", "user", "task", "service", "agentfile"] },
            change: { enum: ["added", "removed", "changed"] },
            name: { ...text(200), minLength: 1 },
          },
        },
      },
      changes_total: { type: "integer", minimum: 0, maximum: 1_000_000 },
      admin_capable_sessions: {
        type: "array",
        maxItems: 10,
        items: {
          type: "object",
          additionalProperties: false,
          required: ["session_id", "process_count", "processes"],
          properties: {
            session_id: { type: "integer", minimum: 0, maximum: 65535 },
            process_count: { type: "integer", minimum: 0, maximum: 100_000 },
            processes: { type: "array", maxItems: 5, items: text(100) },
          },
        },
      },
    },
  },
} as const;

export type ReportResult = { code: 200; body: { ok: true; duplicate?: true } } | { code: 404 | 409; body: { error: string } };

export function recordReport(
  db: DB,
  nowMs: number,
  deviceId: string,
  id: string,
  report: GrantReport,
  ip: string,
): ReportResult {
  const row = getRequestForDevice(db, nowMs, id, deviceId);
  if (!row) return { code: 404, body: { error: "not_found" } };
  if (row.status !== "approved") return { code: 409, body: { error: "not_approved" } };
  // Agent retries after a lost response: accept, don't record twice.
  if (row.reported_at) return { code: 200, body: { ok: true, duplicate: true } };

  const nowSec = Math.floor(nowMs / 1000);
  const recorded = db.transaction(() => {
    const changed = db
      .prepare("UPDATE requests SET reported_at = ?, report_json = ? WHERE id = ? AND reported_at IS NULL")
      .run(nowSec, JSON.stringify(report), id).changes;
    if (changed !== 1) return false;
    audit(db, nowMs, {
      event: "elevation.report",
      deviceId,
      requestId: id,
      ip,
      detail: { ...report, late: Boolean(row.overdue_at) },
    });
    return true;
  })();
  if (recorded) emitRequest({ db, type: "reported", requestId: id });
  return { code: 200, body: recorded ? { ok: true } : { ok: true, duplicate: true } };
}

/** Unix second by which an approved grant should have been reported. */
export function reportDueAt(r: Pick<RequestRow, "decided_at" | "decided_minutes">): number {
  return (r.decided_at ?? 0) + (r.decided_minutes ?? 0) * 60 + DECISION_PICKUP_SECONDS + REPORT_GRACE_SECONDS;
}

/** Flag approved grants that should have reported by now. Each is flagged (and alerted) once. */
export function checkOverdueReports(db: DB, nowMs: number): string[] {
  const nowSec = Math.floor(nowMs / 1000);
  const due = db
    .prepare<[number, number], Pick<RequestRow, "id" | "device_id" | "decided_at" | "decided_minutes">>(
      `SELECT id, device_id, decided_at, decided_minutes FROM requests
       WHERE status = 'approved' AND reported_at IS NULL AND overdue_at IS NULL
         AND decided_at + decided_minutes * 60 + ? <= ?`,
    )
    .all(DECISION_PICKUP_SECONDS + REPORT_GRACE_SECONDS, nowSec);
  if (due.length === 0) return [];
  const flagged: string[] = [];
  db.transaction(() => {
    const mark = db.prepare("UPDATE requests SET overdue_at = ? WHERE id = ? AND overdue_at IS NULL");
    for (const r of due) {
      if (mark.run(nowSec, r.id).changes !== 1) continue;
      audit(db, nowMs, {
        event: "elevation.report_overdue",
        deviceId: r.device_id,
        requestId: r.id,
        detail: { grant_ended: (r.decided_at ?? 0) + (r.decided_minutes ?? 0) * 60 },
      });
      flagged.push(r.id);
    }
  })();
  for (const id of flagged) emitRequest({ db, type: "overdue", requestId: id });
  return flagged;
}

export function parseReport(r: Pick<RequestRow, "report_json">): GrantReport | undefined {
  if (!r.report_json) return undefined;
  try {
    return JSON.parse(r.report_json) as GrantReport;
  } catch {
    return undefined;
  }
}
