import type { DB } from "./db.js";

export type AuditEvent =
  | "device.added"
  | "device.revoked"
  | "device.auth_failed"
  | "device.install_code"
  | "device.installed"
  | "device.install_failed"
  | "device.agent_version"
  | "device.unattended"
  | "request.created"
  | "request.rejected"
  | "request.rate_limited"
  | "request.duration_capped"
  | "request.expired"
  | "request.cancelled"
  | "request.decided"
  | "assertion.failed"
  | "passkey.added"
  | "passkey.add_authorized"
  | "enroll.rejected"
  | "passkey.removed"
  | "passkey.renamed"
  | "passkeys.unlocked"
  | "user.created"
  | "user.requested"
  | "user.updated"
  | "user.deleted"
  | "user.setup_reset"
  | "user.totp_signin"
  | "user.totp_failed"
  | "settings.changed"
  | "enroll_token.created"
  | "notify.failed"
  | "elevation.report"
  | "elevation.report_overdue";

export interface AuditEntry {
  event: AuditEvent;
  deviceId?: string | null;
  requestId?: string | null;
  ip?: string | null;
  /** Free-form context. Must never contain secrets, signatures or tokens. */
  detail?: Record<string, unknown>;
}

export function audit(db: DB, nowMs: number, e: AuditEntry): void {
  db.prepare(
    `INSERT INTO audit_log (ts, event, device_id, request_id, ip, detail)
     VALUES (?, ?, ?, ?, ?, ?)`,
  ).run(
    nowMs,
    e.event,
    e.deviceId ?? null,
    e.requestId ?? null,
    e.ip ?? null,
    e.detail ? JSON.stringify(e.detail) : null,
  );
}
