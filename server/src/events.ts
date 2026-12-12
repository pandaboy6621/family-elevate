import { EventEmitter } from "node:events";
import type { DB } from "./db.js";

/**
 * Request lifecycle events, emitted only after the database change has committed.
 * Carries the DB handle so an app instance only reacts to its own database (tests run many).
 */
export interface RequestEvent {
  db: DB;
  type: "created" | "decided" | "expired" | "reported" | "overdue";
  requestId: string;
}

export const bus = new EventEmitter();
bus.setMaxListeners(0);

export function emitRequest(e: RequestEvent): void {
  bus.emit("request", e);
}

/**
 * Account changes (users, passkeys, settings), emitted after commit. Anyone who can add a passkey
 * or assign PCs can approve admin, so every change is announced.
 */
export type AccountAction =
  | "passkey_added"
  | "passkey_removed"
  | "passkey_renamed"
  | "user_created"
  | "user_requested"
  | "user_updated"
  | "user_deleted"
  | "setup_reset"
  | "settings_changed"
  | "device_added"
  | "device_revoked"
  | "device_installed";

export interface AccountEvent {
  db: DB;
  action: AccountAction;
  /** Who or what changed, e.g. a user's display name or a passkey label. */
  subject: string;
  /** Who made the change (display name, or "enrollment token" / "CLI"). */
  by: string;
  /** Plain extra detail, e.g. "role approver → admin" or "renamed from Mac". */
  detail?: string;
  /** True when some PC's pinned passkey bundle is now out of date. */
  pcsAffected: boolean;
}

export function emitAccount(e: AccountEvent): void {
  bus.emit("account", e);
}
