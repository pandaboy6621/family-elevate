import { randomBytes } from "node:crypto";
import { audit } from "./audit.js";
import type { DB, DeviceRow, PasskeyRow, RequestRow, Role, UserRow, UserStatus } from "./db.js";
import { newInstallCode, pendingInstallExpiry } from "./agent.js";
import { addDevice, revokeDevice } from "./devices.js";
import { emitAccount, emitRequest } from "./events.js";
import { FlowError, cleanLabel, sha256hex } from "./flow.js";
import { bundleFingerprint, encodeBundle, exportBundle } from "./passkeyBundle.js";
import { matchTotp, newTotpSecret, otpauthUri, qrMatrix } from "./totp.js";

/**
 * Users and roles.
 *
 * - admin: approves for every PC, manages users, their passkeys and PC assignments, and settings.
 * - approver: approves only for the PCs the admin assigns, and manages their own passkeys.
 *
 * Signing in is with a passkey. TOTP exists only for a user's first sign-in, to register a
 * passkey: the admin creates the user and shows a setup QR code (valid 24 hours), and the
 * secret is deleted as soon as the first passkey is registered. TOTP can never approve anything.
 *
 * With invite-only off, anyone who can reach the page (home network or VPN) can request an
 * account. It starts pending: no PCs, no approvals, until the admin activates it.
 */

export const SESSION_TTL_MS = 5 * 60 * 1000;
export const SETUP_SESSION_TTL_MS = 10 * 60 * 1000;
export const SETUP_TTL_MS = 24 * 60 * 60 * 1000;
export const MAX_TOTP_FAILURES = 5;
export const TOTP_LOCK_MS = 15 * 60 * 1000;
export const MAX_PENDING_USERS = 5;
const ISSUER = "Family Elevate";

export type SessionKind = "passkey" | "setup";

export interface Session {
  hash: string;
  kind: SessionKind;
  user: UserRow;
  passkey?: PasskeyRow;
  /** When it was checked: views use it to list unexpired requests. */
  nowMs: number;
}

export interface Cfg {
  rpID: string;
  origin: string;
}

// ───── settings ─────

export function getSetting(db: DB, key: string): string | undefined {
  return db.prepare<[string], { value: string }>("SELECT value FROM settings WHERE key = ?").get(key)?.value;
}

export function inviteOnly(db: DB): boolean {
  return getSetting(db, "invite_only") !== "0";
}

// ───── lookups ─────

export function getUser(db: DB, id: string): UserRow | undefined {
  return db.prepare<[string], UserRow>("SELECT * FROM users WHERE id = ?").get(id);
}

export function firstAdmin(db: DB): UserRow {
  return db.prepare<[], UserRow>("SELECT * FROM users WHERE role = 'admin' ORDER BY created_at, rowid LIMIT 1").get()!;
}

function activeAdmins(db: DB, exceptId = ""): number {
  return db
    .prepare<[string], { n: number }>("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND status = 'active' AND id != ?")
    .get(exceptId)!.n;
}

function userPasskeyCount(db: DB, userId: string): number {
  return db.prepare<[string], { n: number }>("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?").get(userId)!.n;
}

/** Users who may decide requests for this PC: active admins, and active approvers assigned to it. */
const ALLOWED_SQL = `u.status = 'active' AND (u.role = 'admin' OR EXISTS (
  SELECT 1 FROM user_devices ud WHERE ud.user_id = u.id AND ud.device_id = ?))`;

export function allowedForDevice(db: DB, userId: string, deviceId: string): boolean {
  return !!db.prepare(`SELECT 1 FROM users u WHERE u.id = ? AND ${ALLOWED_SQL}`).get(userId, deviceId);
}

export function approverPasskeys(db: DB, deviceId: string): PasskeyRow[] {
  return db
    .prepare<[string], PasskeyRow>(
      `SELECT p.* FROM passkeys p JOIN users u ON u.id = p.user_id WHERE ${ALLOWED_SQL} ORDER BY p.created_at`,
    )
    .all(deviceId);
}

/** Passkeys pinned on a PC: its approvers'. Without a PC, the active admins' (for a new install). */
export function bundlePasskeys(db: DB, deviceId?: string): PasskeyRow[] {
  if (deviceId) return approverPasskeys(db, deviceId);
  return db
    .prepare<[], PasskeyRow>(
      "SELECT p.* FROM passkeys p JOIN users u ON u.id = p.user_id WHERE u.status = 'active' AND u.role = 'admin' ORDER BY p.created_at",
    )
    .all();
}

// ───── sessions ─────

export function openSession(db: DB, nowMs: number, user: UserRow, kind: SessionKind, passkeyId = "") {
  const token = randomBytes(32).toString("hex");
  const expiresAt = nowMs + (kind === "setup" ? SETUP_SESSION_TTL_MS : SESSION_TTL_MS);
  db.prepare("DELETE FROM manage_sessions WHERE expires_at <= ?").run(nowMs);
  db.prepare(
    "INSERT INTO manage_sessions (token_hash, passkey_id, user_id, kind, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
  ).run(sha256hex(token), passkeyId, user.id, kind, nowMs, expiresAt);
  return { session: token, expires_at: expiresAt };
}

/**
 * A session is valid while unexpired, while its user isn't disabled and, for a passkey session,
 * while the passkey that opened it still belongs to that user.
 */
export function checkSession(
  db: DB,
  nowMs: number,
  token: unknown,
  need: { kind?: SessionKind; admin?: boolean } = { kind: "passkey" },
): Session {
  if (typeof token !== "string" || !/^[0-9a-f]{64}$/.test(token)) throw new FlowError(401, "session_invalid");
  return loadSession(db, nowMs, sha256hex(token), need);
}

/** As checkSession, by the stored hash (to re-check a session when a registration commits). */
export function loadSession(db: DB, nowMs: number, hash: string, need: { kind?: SessionKind; admin?: boolean } = {}): Session {
  const s = db
    .prepare<[string, number], { kind: SessionKind; user_id: string; passkey_id: string }>(
      "SELECT kind, user_id, passkey_id FROM manage_sessions WHERE token_hash = ? AND expires_at > ?",
    )
    .get(hash, nowMs);
  if (!s) throw new FlowError(401, "session_invalid");
  const user = getUser(db, s.user_id);
  if (!user || user.status === "disabled") throw new FlowError(401, "session_invalid");
  let passkey: PasskeyRow | undefined;
  if (s.kind === "passkey") {
    passkey = db
      .prepare<[string, string], PasskeyRow>("SELECT * FROM passkeys WHERE credential_id = ? AND user_id = ?")
      .get(s.passkey_id, user.id);
    if (!passkey) throw new FlowError(401, "session_invalid");
  } else if (!user.totp_secret || !user.setup_expires_at || user.setup_expires_at <= nowMs) {
    throw new FlowError(401, "session_invalid");
  }
  if (need.kind && s.kind !== need.kind) throw new FlowError(403, "forbidden");
  if (need.admin && !(user.role === "admin" && user.status === "active")) throw new FlowError(403, "forbidden");
  return { hash, kind: s.kind, user, passkey, nowMs };
}

export function endUserSessions(db: DB, userId: string) {
  db.prepare("DELETE FROM manage_sessions WHERE user_id = ?").run(userId);
}

// ───── validation ─────

const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{1,31}$/;

function cleanUsername(v: unknown): string {
  if (typeof v !== "string") throw new FlowError(400, "invalid_username");
  const u = v.trim().toLowerCase();
  if (!USERNAME_RE.test(u)) throw new FlowError(400, "invalid_username");
  return u;
}

function cleanRole(v: unknown): Role {
  if (v !== "admin" && v !== "approver") throw new FlowError(400, "invalid_role");
  return v;
}

function cleanStatus(v: unknown): UserStatus {
  if (v !== "active" && v !== "pending" && v !== "disabled") throw new FlowError(400, "invalid_status");
  return v;
}

function cleanDevices(db: DB, v: unknown): string[] {
  if (!Array.isArray(v) || v.length > 200) throw new FlowError(400, "invalid_devices");
  const ids = [...new Set(v)];
  for (const id of ids) {
    if (typeof id !== "string" || !db.prepare("SELECT 1 FROM devices WHERE id = ?").get(id)) {
      throw new FlowError(400, "invalid_devices");
    }
  }
  return ids as string[];
}

function userDeviceIds(db: DB, userId: string): string[] {
  return db
    .prepare<[string], { device_id: string }>("SELECT device_id FROM user_devices WHERE user_id = ? ORDER BY device_id")
    .all(userId)
    .map((r) => r.device_id);
}

function setDevices(db: DB, userId: string, ids: string[]) {
  db.prepare("DELETE FROM user_devices WHERE user_id = ?").run(userId);
  const ins = db.prepare("INSERT INTO user_devices (user_id, device_id) VALUES (?, ?)");
  for (const id of ids) ins.run(userId, id);
}

// ───── setup (TOTP first sign-in) ─────

export function setupInfo(user: UserRow) {
  const uri = otpauthUri(ISSUER, user.username, user.totp_secret!);
  return { username: user.username, secret: user.totp_secret!, uri, qr: qrMatrix(uri), expires_at: user.setup_expires_at! };
}

function startSetup(db: DB, nowMs: number, userId: string) {
  db.prepare(
    `UPDATE users SET totp_secret = ?, setup_expires_at = ?, totp_last_step = 0, totp_failures = 0, totp_locked_until = 0
     WHERE id = ?`,
  ).run(newTotpSecret(), nowMs + SETUP_TTL_MS, userId);
  return getUser(db, userId)!;
}

/** Called when a setup session registers a passkey: the TOTP secret is no longer needed. */
export function finishSetup(db: DB, userId: string) {
  db.prepare("UPDATE users SET totp_secret = NULL, setup_expires_at = NULL WHERE id = ?").run(userId);
  db.prepare("DELETE FROM manage_sessions WHERE user_id = ? AND kind = 'setup'").run(userId);
}

/**
 * First sign-in: username + current code. Same answer for an unknown user, a wrong code or an
 * expired setup, so the page can't be used to find usernames. Five wrong codes lock it 15 minutes.
 */
export function totpSignIn(db: DB, nowMs: number, body: { username?: unknown; code?: unknown }, ip: string) {
  const code = typeof body.code === "string" ? body.code.replace(/\s/g, "") : "";
  let username: string;
  try {
    username = cleanUsername(body.username);
  } catch {
    throw new FlowError(401, "code_invalid");
  }
  const user = db.prepare<[string], UserRow>("SELECT * FROM users WHERE username = ?").get(username);
  const usable = user && user.status !== "disabled" && user.totp_secret && (user.setup_expires_at ?? 0) > nowMs;
  if (!usable) {
    audit(db, nowMs, { event: "user.totp_failed", ip, detail: { username, reason: "no_setup" } });
    throw new FlowError(401, "code_invalid");
  }
  if (user.totp_locked_until > nowMs) throw new FlowError(429, "too_many_attempts");

  const step = matchTotp(user.totp_secret!, code, nowMs, user.totp_last_step);
  if (step === undefined) {
    const failures = user.totp_failures + 1;
    const lock = failures >= MAX_TOTP_FAILURES ? nowMs + TOTP_LOCK_MS : 0;
    db.prepare("UPDATE users SET totp_failures = ?, totp_locked_until = ? WHERE id = ?").run(
      lock ? 0 : failures,
      lock,
      user.id,
    );
    audit(db, nowMs, { event: "user.totp_failed", ip, detail: { username, failures, locked: !!lock } });
    throw new FlowError(lock ? 429 : 401, lock ? "too_many_attempts" : "code_invalid");
  }
  db.prepare("UPDATE users SET totp_last_step = ?, totp_failures = 0 WHERE id = ?").run(step, user.id);
  audit(db, nowMs, { event: "user.totp_signin", ip, detail: { username } });
  return { ...openSession(db, nowMs, user, "setup"), user: { display_name: user.display_name, status: user.status } };
}

/** Invite-only off: anyone on the home network / VPN can ask for an account. It starts pending. */
export function requestAccount(db: DB, nowMs: number, body: { username?: unknown; display_name?: unknown }, ip: string) {
  if (inviteOnly(db)) throw new FlowError(403, "invite_only");
  const username = cleanUsername(body.username);
  const display = cleanLabel(body.display_name, "invalid_display_name");
  const pending = db.prepare<[], { n: number }>("SELECT COUNT(*) AS n FROM users WHERE status = 'pending'").get()!.n;
  if (pending >= MAX_PENDING_USERS) throw new FlowError(429, "too_many_pending");
  const user = insertUser(db, nowMs, { username, display, role: "approver", status: "pending" });
  audit(db, nowMs, { event: "user.requested", ip, detail: { username, display_name: display } });
  emitAccount({ db, action: "user_requested", subject: display, by: username, pcsAffected: false });
  return setupInfo(user);
}

function insertUser(db: DB, nowMs: number, u: { username: string; display: string; role: Role; status: UserStatus }) {
  if (db.prepare("SELECT 1 FROM users WHERE username = ?").get(u.username)) throw new FlowError(409, "username_taken");
  const id = "usr_" + randomBytes(9).toString("base64url");
  db.prepare(
    `INSERT INTO users (id, username, display_name, role, status, user_handle, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).run(id, u.username, u.display, u.role, u.status, randomBytes(16), Math.floor(nowMs / 1000));
  return startSetup(db, nowMs, id);
}

// ───── admin actions ─────

export function createUser(
  db: DB,
  nowMs: number,
  s: Session,
  body: { username?: unknown; display_name?: unknown; role?: unknown; devices?: unknown },
  ip: string,
) {
  const username = cleanUsername(body.username);
  const display = cleanLabel(body.display_name, "invalid_display_name");
  const role = cleanRole(body.role ?? "approver");
  const devices = role === "admin" ? [] : cleanDevices(db, body.devices ?? []);
  const user = db.transaction(() => {
    const u = insertUser(db, nowMs, { username, display, role, status: "active" });
    setDevices(db, u.id, devices);
    return u;
  })();
  audit(db, nowMs, { event: "user.created", ip, detail: { username, role, devices: devices.length, by: s.user.username } });
  emitAccount({ db, action: "user_created", subject: display, by: s.user.display_name, detail: role, pcsAffected: false });
  return { setup: setupInfo(user), ...adminView(db, s) };
}

export function updateUser(
  db: DB,
  nowMs: number,
  s: Session,
  body: { id?: unknown; display_name?: unknown; role?: unknown; status?: unknown; devices?: unknown },
  ip: string,
) {
  const user = typeof body.id === "string" ? getUser(db, body.id) : undefined;
  if (!user) throw new FlowError(404, "no_such_user");
  const display = body.display_name === undefined ? user.display_name : cleanLabel(body.display_name, "invalid_display_name");
  const role = body.role === undefined ? user.role : cleanRole(body.role);
  const status = body.status === undefined ? user.status : cleanStatus(body.status);
  const devices = role === "admin" ? [] : body.devices === undefined ? userDeviceIds(db, user.id) : cleanDevices(db, body.devices);

  const before = { role: user.role, status: user.status, devices: userDeviceIds(db, user.id) };
  const changes: string[] = [];
  if (display !== user.display_name) changes.push(`name ${user.display_name} → ${display}`);
  if (role !== before.role) changes.push(`role ${before.role} → ${role}`);
  if (status !== before.status) changes.push(`${before.status} → ${status}`);
  const devicesChanged = devices.join(",") !== before.devices.join(",");
  if (devicesChanged) changes.push(`PCs: ${deviceNames(db, devices) || "none"}`);
  if (changes.length === 0) return adminView(db, s);

  db.transaction(() => {
    // Never leave the system without an active admin.
    const stillAdmin = role === "admin" && status === "active";
    if (user.role === "admin" && user.status === "active" && !stillAdmin && activeAdmins(db, user.id) === 0) {
      throw new FlowError(409, "last_admin");
    }
    db.prepare("UPDATE users SET display_name = ?, role = ?, status = ? WHERE id = ?").run(display, role, status, user.id);
    setDevices(db, user.id, devices);
    if (status === "disabled") endUserSessions(db, user.id);
  })();
  // Who's pinned on a PC changes with role, status (active or not) and assignments.
  const pcsAffected = role !== before.role || (status === "active") !== (before.status === "active") || devicesChanged;
  audit(db, nowMs, {
    event: "user.updated",
    ip,
    detail: { username: user.username, changes, by: s.user.username },
  });
  emitAccount({ db, action: "user_updated", subject: display, by: s.user.display_name, detail: changes.join(", "), pcsAffected });
  // If you changed your own access, the session may have just ended.
  const me = getUser(db, s.user.id)!;
  if (me.status === "disabled" || me.role !== "admin") return { ended: me.status === "disabled", ...selfView(db, me, s.passkey, s.nowMs) };
  return adminView(db, s);
}

function deviceNames(db: DB, ids: string[]): string {
  if (ids.length === 0) return "";
  const q = db.prepare<[string], { name: string }>("SELECT name FROM devices WHERE id = ?");
  return ids.map((id) => q.get(id)?.name ?? id).join(", ");
}

export function resetSetup(db: DB, nowMs: number, s: Session, body: { id?: unknown; remove_passkeys?: unknown }, ip: string) {
  const user = typeof body.id === "string" ? getUser(db, body.id) : undefined;
  if (!user) throw new FlowError(404, "no_such_user");
  const removePasskeys = body.remove_passkeys === true;
  const removed = removePasskeys ? userPasskeyCount(db, user.id) : 0;
  const fresh = db.transaction(() => {
    if (removePasskeys) {
      // The last admin keeps a way in: their passkeys stay unless another admin exists.
      if (user.role === "admin" && user.status === "active" && activeAdmins(db, user.id) === 0 && removed > 0) {
        throw new FlowError(409, "last_admin");
      }
      db.prepare("DELETE FROM passkeys WHERE user_id = ?").run(user.id);
      endUserSessions(db, user.id);
    }
    return startSetup(db, nowMs, user.id);
  })();
  audit(db, nowMs, {
    event: "user.setup_reset",
    ip,
    detail: { username: user.username, passkeys_removed: removed, by: s.user.username },
  });
  emitAccount({
    db,
    action: "setup_reset",
    subject: user.display_name,
    by: s.user.display_name,
    detail: removed ? `${removed} passkey${removed === 1 ? "" : "s"} removed` : undefined,
    pcsAffected: removed > 0,
  });
  return { setup: setupInfo(fresh), ...(user.id === s.user.id && removed ? { ended: true } : adminView(db, s)) };
}

export function deleteUser(db: DB, nowMs: number, s: Session, body: { id?: unknown }, ip: string) {
  const user = typeof body.id === "string" ? getUser(db, body.id) : undefined;
  if (!user) throw new FlowError(404, "no_such_user");
  const removed = userPasskeyCount(db, user.id);
  db.transaction(() => {
    if (user.role === "admin" && user.status === "active" && activeAdmins(db, user.id) === 0) {
      throw new FlowError(409, "last_admin");
    }
    endUserSessions(db, user.id);
    db.prepare("DELETE FROM passkeys WHERE user_id = ?").run(user.id);
    db.prepare("DELETE FROM users WHERE id = ?").run(user.id);
  })();
  audit(db, nowMs, { event: "user.deleted", ip, detail: { username: user.username, passkeys_removed: removed, by: s.user.username } });
  emitAccount({ db, action: "user_deleted", subject: user.display_name, by: s.user.display_name, pcsAffected: removed > 0 });
  if (user.id === s.user.id) return { ended: true };
  return adminView(db, s);
}

export function setSettings(db: DB, nowMs: number, s: Session, body: { invite_only?: unknown }, ip: string) {
  if (typeof body.invite_only !== "boolean") throw new FlowError(400, "invalid_setting");
  if (body.invite_only !== inviteOnly(db)) {
    db.prepare("INSERT INTO settings (key, value) VALUES ('invite_only', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(
      body.invite_only ? "1" : "0",
    );
    audit(db, nowMs, { event: "settings.changed", ip, detail: { invite_only: body.invite_only, by: s.user.username } });
    emitAccount({
      db,
      action: "settings_changed",
      subject: body.invite_only ? "Invite only: on" : "Invite only: off (anyone at home or on the VPN can request an account)",
      by: s.user.display_name,
      pcsAffected: false,
    });
  }
  return adminView(db, s);
}

// ───── PCs ─────

/**
 * Add a PC from the admin page: returns its id and secret once, with the full install command
 * (including this PC's passkey bundle). The secret is never shown again or stored in clear
 * anywhere but the server's database, exactly as with the CLI.
 */
export function createDevice(db: DB, nowMs: number, s: Session, body: { name?: unknown; approvers?: unknown }, ip: string) {
  const name = cleanLabel(body.name, "invalid_device_name");
  const approvers = body.approvers === undefined ? [] : body.approvers;
  if (!Array.isArray(approvers) || approvers.length > 100) throw new FlowError(400, "invalid_approvers");
  const ids = [...new Set(approvers)] as unknown[];
  for (const id of ids) {
    const u = typeof id === "string" ? getUser(db, id) : undefined;
    if (!u || u.role !== "approver") throw new FlowError(400, "invalid_approvers");
  }
  const created = db.transaction(() => {
    const d = addDevice(db, name, nowMs, "web");
    const ins = db.prepare("INSERT INTO user_devices (user_id, device_id) VALUES (?, ?)");
    for (const id of ids as string[]) ins.run(id, d.id);
    return d;
  })();
  audit(db, nowMs, { event: "device.added", deviceId: created.id, ip, detail: { name, via: "web", approvers: ids.length, by: s.user.username } });
  emitAccount({ db, action: "device_added", subject: name, by: s.user.display_name, pcsAffected: false });
  const row = db.prepare<[string], DeviceRow>("SELECT * FROM devices WHERE id = ?").get(created.id)!;
  return installView(db, nowMs, s, row, ip);
}

/** A new one-time install code for an existing PC (first install, reinstall, or a lost code). */
export function deviceInstallCode(db: DB, nowMs: number, s: Session, body: { id?: unknown }, ip: string) {
  const d = typeof body.id === "string" ? db.prepare<[string], DeviceRow>("SELECT * FROM devices WHERE id = ?").get(body.id) : undefined;
  if (!d || d.revoked) throw new FlowError(404, "no_such_device");
  return installView(db, nowMs, s, d, ip);
}

function installView(db: DB, nowMs: number, s: Session, d: DeviceRow, ip: string) {
  const install = newInstallCode(db, nowMs, d, s.user.username, ip, cfgForViews?.origin ?? "");
  return { device: { id: d.id, name: d.name, fingerprint: bundleFor(db, d.id).fingerprint }, install, ...adminView(db, s, nowMs) };
}

export function revokeDeviceWeb(db: DB, nowMs: number, s: Session, body: { id?: unknown }, ip: string) {
  const d = typeof body.id === "string" ? db.prepare<[string], DeviceRow>("SELECT * FROM devices WHERE id = ?").get(body.id) : undefined;
  if (!d || d.revoked) throw new FlowError(404, "no_such_device");
  revokeDevice(db, d.id, nowMs, "web", ip, s.user.username);
  // Its pending requests can't be decided any more; update their Discord messages.
  const pending = db.prepare<[string], { id: string }>("SELECT id FROM requests WHERE device_id = ? AND status = 'pending'").all(d.id);
  for (const r of pending) emitRequest({ db, type: "decided", requestId: r.id });
  emitAccount({ db, action: "device_revoked", subject: d.name, by: s.user.display_name, pcsAffected: false });
  return adminView(db, s);
}

// ───── views ─────

function passkeyView(p: PasskeyRow, current?: PasskeyRow) {
  return {
    id: p.credential_id,
    label: p.label,
    created_at: p.created_at,
    last_used_at: p.last_used_at,
    current: p.credential_id === current?.credential_id,
  };
}

/** Undecided, unexpired requests from PCs this user may approve, newest first. */
function pendingRequests(db: DB, user: UserRow, nowMs: number) {
  if (user.status !== "active") return [];
  const rows = db
    .prepare<[number], RequestRow & { device_name: string }>(
      `SELECT r.*, d.name AS device_name FROM requests r JOIN devices d ON d.id = r.device_id
       WHERE r.status = 'pending' AND r.expires_at > ? AND d.revoked = 0 ORDER BY r.created_at DESC, r.rowid DESC LIMIT 50`,
    )
    .all(Math.floor(nowMs / 1000));
  return rows
    .filter((r) => allowedForDevice(db, user.id, r.device_id))
    .map((r) => ({
      id: r.id,
      device: r.device_name,
      windows_user: r.windows_user,
      reason: r.reason,
      minutes: r.requested_minutes,
      once: r.once === 1,
      created_at: r.created_at,
      expires_at: r.expires_at,
    }));
}

/** What every signed-in user sees: themselves, their own passkeys and requests they can decide. */
export function selfView(db: DB, user: UserRow, current?: PasskeyRow, nowMs = Date.now()) {
  const own = db.prepare<[string], PasskeyRow>("SELECT * FROM passkeys WHERE user_id = ? ORDER BY created_at").all(user.id);
  return {
    me: {
      id: user.id,
      username: user.username,
      display_name: user.display_name,
      role: user.role,
      status: user.status,
      devices: deviceNames(db, userDeviceIds(db, user.id)),
    },
    passkeys: own.map((p) => passkeyView(p, current)),
    requests: pendingRequests(db, user, nowMs),
  };
}

let cfgForViews: Cfg | undefined;
/** The bundle needs RP id and origin; set once at startup by the app. */
export function setViewConfig(cfg: Cfg) {
  cfgForViews = cfg;
}

function bundleFor(db: DB, deviceId?: string) {
  const keys = bundlePasskeys(db, deviceId);
  if (keys.length === 0 || !cfgForViews) return { bundle: null, fingerprint: null };
  try {
    const b = exportBundle(keys, cfgForViews.rpID, cfgForViews.origin);
    return { bundle: encodeBundle(b), fingerprint: bundleFingerprint(b) };
  } catch {
    return { bundle: null, fingerprint: null };
  }
}

/** The admin's view: everything, plus each PC's bundle. */
export function adminView(db: DB, s: Session, nowMs = s.nowMs) {
  const me = getUser(db, s.user.id)!;
  const base = selfView(db, me, s.passkey, s.nowMs);
  if (me.role !== "admin" || me.status !== "active") return base;
  const users = db.prepare<[], UserRow>("SELECT * FROM users ORDER BY role = 'admin' DESC, created_at, rowid").all();
  const pk = db.prepare<[string], PasskeyRow>("SELECT * FROM passkeys WHERE user_id = ? ORDER BY created_at");
  const devices = db.prepare<[], DeviceRow>("SELECT * FROM devices WHERE revoked = 0 ORDER BY created_at").all();
  return {
    ...base,
    admin: {
      invite_only: inviteOnly(db),
      users: users.map((u) => ({
        id: u.id,
        username: u.username,
        display_name: u.display_name,
        role: u.role,
        status: u.status,
        devices: userDeviceIds(db, u.id),
        setup_expires_at: u.totp_secret ? u.setup_expires_at : null,
        passkeys: pk.all(u.id).map((p) => passkeyView(p, s.passkey)),
      })),
      devices: devices.map((d) => ({
        id: d.id,
        name: d.name,
        approvers: approverNames(db, d.id),
        created_at: d.created_at,
        installed_at: d.installed_at,
        last_seen_at: d.last_seen_at,
        agent_version: d.agent_version,
        unattended: d.unattended === 1,
        install_expires_at: pendingInstallExpiry(db, nowMs, d.id),
        ...bundleFor(db, d.id),
      })),
      new_pc: bundleFor(db),
    },
  };
}

function approverNames(db: DB, deviceId: string): string[] {
  return db
    .prepare<[string], { display_name: string }>(`SELECT u.display_name FROM users u WHERE ${ALLOWED_SQL} ORDER BY u.role = 'admin' DESC, u.created_at, u.rowid`)
    .all(deviceId)
    .map((r) => r.display_name);
}

/** View for whatever the session may see. */
export function sessionView(db: DB, s: Session) {
  return adminView(db, s);
}

// ───── CLI (server shell access is the recovery path) ─────

/** New setup code for a user, e.g. an admin who lost every passkey. No last-admin checks: you have the server. */
export function cliResetUser(db: DB, username: string, removePasskeys: boolean, nowMs = Date.now()) {
  const user = db.prepare<[string], UserRow>("SELECT * FROM users WHERE username = ?").get(username.toLowerCase());
  if (!user) throw new Error(`no user "${username}"`);
  const removed = removePasskeys ? userPasskeyCount(db, user.id) : 0;
  const fresh = db.transaction(() => {
    if (removePasskeys) db.prepare("DELETE FROM passkeys WHERE user_id = ?").run(user.id);
    endUserSessions(db, user.id);
    // A disabled admin locked themselves out: bring them back.
    if (user.status === "disabled") db.prepare("UPDATE users SET status = 'active' WHERE id = ?").run(user.id);
    return startSetup(db, nowMs, user.id);
  })();
  audit(db, nowMs, { event: "user.setup_reset", detail: { username: user.username, passkeys_removed: removed, by: "cli" } });
  return setupInfo(fresh);
}

export function cliListUsers(db: DB) {
  return db
    .prepare<[], UserRow & { passkeys: number }>(
      "SELECT u.*, (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkeys FROM users u ORDER BY created_at, rowid",
    )
    .all()
    .map((u) => ({ ...u, devices: deviceNames(db, userDeviceIds(db, u.id)) }));
}
