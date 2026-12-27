import { audit } from "./audit.js";
import { newRequestId } from "./crypto.js";
import type { DB, RequestRow } from "./db.js";
import { emitRequest } from "./events.js";

export const REQUEST_TTL_SECONDS = 10 * 60;
export const MAX_MINUTES = 60;
export const MAX_PENDING_PER_DEVICE = 3;
export const MAX_PER_HOUR_PER_DEVICE = 10;

/** Mark every pending request whose window has passed as expired, auditing each one. */
export function expireStale(db: DB, nowMs: number): number {
  const nowSec = Math.floor(nowMs / 1000);
  const stale = db
    .prepare<[number], Pick<RequestRow, "id" | "device_id">>(
      "SELECT id, device_id FROM requests WHERE status = 'pending' AND expires_at <= ?",
    )
    .all(nowSec);
  if (stale.length === 0) return 0;
  const mark = db.prepare("UPDATE requests SET status = 'expired' WHERE id = ? AND status = 'pending'");
  const expired: string[] = [];
  const run = () => {
    for (const r of stale) {
      if (mark.run(r.id).changes === 1) {
        audit(db, nowMs, { event: "request.expired", deviceId: r.device_id, requestId: r.id });
        expired.push(r.id);
      }
    }
  };
  if (db.inTransaction) {
    // Nested in a caller's transaction: no event, the caller's commit isn't certain yet.
    run();
    return expired.length;
  }
  db.transaction(run)();
  for (const id of expired) emitRequest({ db, type: "expired", requestId: id });
  return expired.length;
}

export interface NewRequestInput {
  windows_user: string;
  reason: string;
  requested_minutes: number;
  /** From the UAC prompt tile: one action, finished as the PC's admin account. */
  once?: boolean;
  /** 32 hex chars chosen by the agent; bound into the passkey challenge. */
  agent_nonce: string;
}

export type CreateResult =
  | { ok: true; request: RequestRow }
  | { ok: false; code: 429; error: "too_many_pending" | "too_many_requests" };

export function createRequest(
  db: DB,
  nowMs: number,
  deviceId: string,
  input: NewRequestInput,
  ip: string,
): CreateResult {
  const nowSec = Math.floor(nowMs / 1000);
  expireStale(db, nowMs);

  const result = db.transaction((): CreateResult => {
    const pending = db
      .prepare<[string], { n: number }>(
        "SELECT COUNT(*) AS n FROM requests WHERE device_id = ? AND status = 'pending'",
      )
      .get(deviceId)!.n;
    if (pending >= MAX_PENDING_PER_DEVICE) {
      audit(db, nowMs, { event: "request.rate_limited", deviceId, ip, detail: { rule: "pending", pending } });
      return { ok: false, code: 429, error: "too_many_pending" };
    }
    const lastHour = db
      .prepare<[string, number], { n: number }>(
        "SELECT COUNT(*) AS n FROM requests WHERE device_id = ? AND created_at > ?",
      )
      .get(deviceId, nowSec - 3600)!.n;
    if (lastHour >= MAX_PER_HOUR_PER_DEVICE) {
      audit(db, nowMs, { event: "request.rate_limited", deviceId, ip, detail: { rule: "hourly", lastHour } });
      return { ok: false, code: 429, error: "too_many_requests" };
    }

    const once = input.once === true;
    const minutes = once ? 1 : Math.min(input.requested_minutes, MAX_MINUTES);
    const row: RequestRow = {
      id: newRequestId(),
      device_id: deviceId,
      windows_user: input.windows_user,
      reason: input.reason,
      requested_minutes: minutes,
      status: "pending",
      created_at: nowSec,
      expires_at: nowSec + REQUEST_TTL_SECONDS,
      decided_at: null,
      decided_minutes: null,
      decision_nonce: null,
      decision_sig: null,
      discord_message_id: null,
      reported_at: null,
      report_json: null,
      overdue_at: null,
      agent_nonce: input.agent_nonce,
      assertion_json: null,
      decided_by: null,
      once: once ? 1 : 0,
    };
    db.prepare(
      `INSERT INTO requests (id, device_id, windows_user, reason, requested_minutes, status, created_at, expires_at, agent_nonce, once)
       VALUES (@id, @device_id, @windows_user, @reason, @requested_minutes, @status, @created_at, @expires_at, @agent_nonce, @once)`,
    ).run(row);

    if (!once && minutes !== input.requested_minutes) {
      audit(db, nowMs, {
        event: "request.duration_capped",
        deviceId,
        requestId: row.id,
        detail: { asked: input.requested_minutes, capped: minutes },
      });
    }
    audit(db, nowMs, {
      event: "request.created",
      deviceId,
      requestId: row.id,
      ip,
      detail: { windows_user: row.windows_user, minutes, reason: row.reason, ...(once ? { once: true } : {}) },
    });
    return { ok: true, request: row };
  })();
  if (result.ok) emitRequest({ db, type: "created", requestId: result.request.id });
  return result;
}

export function getRequestForDevice(db: DB, nowMs: number, id: string, deviceId: string): RequestRow | undefined {
  expireStale(db, nowMs);
  return db
    .prepare<[string, string], RequestRow>("SELECT * FROM requests WHERE id = ? AND device_id = ?")
    .get(id, deviceId);
}

/**
 * The PC no longer needs an answer (that UAC prompt was closed and a new one opened). Shown as
 * expired: it stops counting as pending and its approval link stops working.
 */
export function cancelRequest(db: DB, nowMs: number, id: string, deviceId: string, ip?: string): boolean {
  const done = db.prepare("UPDATE requests SET status = 'expired' WHERE id = ? AND device_id = ? AND status = 'pending'").run(id, deviceId).changes === 1;
  if (!done) return false;
  audit(db, nowMs, { event: "request.cancelled", deviceId, requestId: id, ip });
  emitRequest({ db, type: "expired", requestId: id });
  return true;
}

/** What the agent sees. The signed decision block appears only once decided. */
export function toDeviceView(r: RequestRow) {
  const base = {
    id: r.id,
    status: r.status,
    windows_user: r.windows_user,
    requested_minutes: r.requested_minutes,
    created_at: r.created_at,
    expires_at: r.expires_at,
  };
  if ((r.status === "approved" || r.status === "denied") && r.decision_sig && r.decision_nonce && r.decided_at) {
    return {
      ...base,
      decision: {
        decision: r.status,
        minutes: r.decided_minutes ?? 0,
        nonce: r.decision_nonce,
        decided_at: r.decided_at,
        sig: r.decision_sig,
        // The passkey's own signature: the agent verifies it against keys pinned at install.
        assertion: r.assertion_json ? JSON.parse(r.assertion_json) : null,
      },
    };
  }
  return base;
}
