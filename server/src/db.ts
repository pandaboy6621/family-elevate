import { createHash, randomBytes } from "node:crypto";
import Database from "better-sqlite3";

export type DB = Database.Database;

/**
 * Schema migrations, applied in order. Index + 1 == PRAGMA user_version after it runs.
 * Never edit a migration that has shipped; append a new one.
 */
const MIGRATIONS: string[] = [
  `
  CREATE TABLE devices (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    hmac_secret  TEXT NOT NULL,          -- 32 random bytes, hex
    created_at   INTEGER NOT NULL,       -- unix seconds
    revoked      INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE requests (
    id                TEXT PRIMARY KEY,  -- 128-bit random, base64url
    device_id         TEXT NOT NULL REFERENCES devices(id),
    windows_user      TEXT NOT NULL,
    reason            TEXT NOT NULL,
    requested_minutes INTEGER NOT NULL,
    status            TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired')),
    created_at        INTEGER NOT NULL,
    expires_at        INTEGER NOT NULL,
    decided_at        INTEGER,
    decided_minutes   INTEGER,
    decision_nonce    TEXT,
    decision_sig      TEXT,
    discord_message_id TEXT
  );
  CREATE INDEX requests_device_status ON requests(device_id, status);
  CREATE INDEX requests_device_created ON requests(device_id, created_at);

  CREATE TABLE passkeys (
    credential_id TEXT PRIMARY KEY,      -- base64url
    public_key    BLOB NOT NULL,
    counter       INTEGER NOT NULL,
    transports    TEXT,                  -- JSON array
    label         TEXT NOT NULL,
    created_at    INTEGER NOT NULL
  );

  CREATE TABLE audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         INTEGER NOT NULL,         -- unix ms
    event      TEXT NOT NULL,
    device_id  TEXT,
    request_id TEXT,
    ip         TEXT,
    detail     TEXT                      -- JSON, never secrets
  );
  CREATE INDEX audit_log_request ON audit_log(request_id);

  -- Append-only: refuse edits and deletes at the database level.
  CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
  CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
  `,
  `
  -- WebAuthn challenges. Single use, short TTL. For purpose 'approve' the challenge bytes are
  -- sha256(binding string incl. request, decision, minutes, nonce), so the passkey signs the decision.
  CREATE TABLE challenges (
    challenge  TEXT PRIMARY KEY,         -- base64url, exactly as sent to the browser
    purpose    TEXT NOT NULL CHECK (purpose IN ('approve','register','enroll-auth')),
    request_id TEXT,
    decision   TEXT,
    minutes    INTEGER,
    nonce      TEXT,
    auth_ref   TEXT,                     -- register: which token/grant authorised it (hash)
    label      TEXT,                     -- register: passkey label
    expires_at INTEGER NOT NULL,         -- unix ms
    used       INTEGER NOT NULL DEFAULT 0
  );
  CREATE INDEX challenges_request ON challenges(request_id);

  -- Enrollment tokens (CLI / env, only while no passkey exists) and short-lived grants
  -- (issued after an existing passkey verifies). Stored as sha256 hashes only.
  CREATE TABLE enroll_tokens (
    token_hash TEXT PRIMARY KEY,
    kind       TEXT NOT NULL CHECK (kind IN ('cli','env','grant')),
    created_at INTEGER NOT NULL,         -- unix ms
    expires_at INTEGER NOT NULL,         -- unix ms
    used       INTEGER NOT NULL DEFAULT 0
  );

  -- Signatures of device POSTs already accepted, so a captured request can't be replayed
  -- inside the clock-skew window.
  CREATE TABLE device_sigs (
    sig     TEXT PRIMARY KEY,
    seen_at INTEGER NOT NULL             -- unix ms
  );
  `,
  `
  -- After an approved grant ends, the agent reports back: programs it closed and changes made
  -- during the grant. If no report arrives, the server raises an alert (overdue_at).
  ALTER TABLE requests ADD COLUMN reported_at INTEGER;   -- unix s
  ALTER TABLE requests ADD COLUMN report_json TEXT;
  ALTER TABLE requests ADD COLUMN overdue_at INTEGER;    -- unix s; 0 = not applicable
  UPDATE requests SET overdue_at = 0 WHERE status = 'approved';
  `,
  `
  -- The agent picks a random nonce per request; the passkey signs it (via the challenge), and the
  -- agent checks the stored assertion itself, so the server can't forge or reuse approvals.
  ALTER TABLE requests ADD COLUMN agent_nonce TEXT;
  ALTER TABLE requests ADD COLUMN assertion_json TEXT;
  `,
  `
  -- Passkeys page: a confirmed passkey opens a short session (held in the page's memory, sent in
  -- the request body, never a cookie) that can list, rename, add and remove passkeys.
  CREATE TABLE manage_sessions (
    token_hash TEXT PRIMARY KEY,         -- sha256 of the session token
    passkey_id TEXT NOT NULL,            -- the passkey that opened it; removing it ends the session
    created_at INTEGER NOT NULL,         -- unix ms
    expires_at INTEGER NOT NULL          -- unix ms
  );
  ALTER TABLE passkeys ADD COLUMN last_used_at INTEGER;  -- unix s
  `,
  `
  -- Users. The admin manages users, their passkeys and which PCs each approver may decide for.
  -- TOTP is only for a user's first sign-in, to register a passkey; the secret is deleted then.
  CREATE TABLE users (
    id                TEXT PRIMARY KEY,
    username          TEXT NOT NULL UNIQUE,      -- lowercase
    display_name      TEXT NOT NULL,
    role              TEXT NOT NULL CHECK (role IN ('admin','approver')),
    status            TEXT NOT NULL CHECK (status IN ('active','pending','disabled')),
    user_handle       BLOB NOT NULL,             -- WebAuthn user.id
    totp_secret       TEXT,                      -- base32, only until the first passkey
    setup_expires_at  INTEGER,                   -- unix ms
    totp_last_step    INTEGER NOT NULL DEFAULT 0,
    totp_failures     INTEGER NOT NULL DEFAULT 0,
    totp_locked_until INTEGER NOT NULL DEFAULT 0, -- unix ms
    created_at        INTEGER NOT NULL           -- unix s
  );
  CREATE TABLE user_devices (
    user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, device_id)
  );
  CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
  INSERT INTO settings (key, value) VALUES ('invite_only', '1');
  ALTER TABLE passkeys ADD COLUMN user_id TEXT REFERENCES users(id);
  ALTER TABLE requests ADD COLUMN decided_by TEXT;         -- approver's display name then
  ALTER TABLE manage_sessions ADD COLUMN user_id TEXT;
  ALTER TABLE manage_sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'passkey'; -- passkey | setup
  `,
  `
  -- One-time install codes: the PC trades one for its device secret and passkey bundle, so the
  -- secret is never shown or copied. Only the hash is stored.
  CREATE TABLE install_codes (
    code_hash  TEXT PRIMARY KEY,            -- sha256 of the normalized code
    device_id  TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    created_by TEXT NOT NULL,               -- username
    created_at INTEGER NOT NULL,            -- unix ms
    expires_at INTEGER NOT NULL,            -- unix ms
    used_at    INTEGER                      -- unix ms
  );
  ALTER TABLE devices ADD COLUMN installed_at INTEGER;  -- unix s, last install from a code
  `,
  `
  -- 1 = from the UAC prompt tile: approving finishes that one admin prompt as the PC's admin
  -- account; nobody is added to Administrators.
  ALTER TABLE requests ADD COLUMN once INTEGER NOT NULL DEFAULT 0;
  `,
  `
  -- From the agent's hourly check-in.
  ALTER TABLE devices ADD COLUMN last_seen_at INTEGER;            -- unix s
  ALTER TABLE devices ADD COLUMN agent_version TEXT;
  ALTER TABLE devices ADD COLUMN unattended INTEGER NOT NULL DEFAULT 0;
  `,
];

export function openDb(path: string): DB {
  const db = new Database(path);
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");
  db.pragma("busy_timeout = 5000");
  migrate(db);
  ensureAdmin(db);
  return db;
}

/** WebAuthn user handle the single-approver version used; the first admin keeps it. */
const LEGACY_USER_HANDLE = createHash("sha256").update("family-elevate/approver").digest().subarray(0, 16);

/**
 * There is always a first admin. On upgrade it takes over the existing passkeys (and their user
 * handle, so iCloud Keychain treats them as the same account); on a fresh install it's the user
 * the first enrollment token registers.
 */
function ensureAdmin(db: DB): void {
  if (db.prepare("SELECT 1 FROM users LIMIT 1").get()) return;
  db.transaction(() => {
    const id = "usr_" + randomBytes(9).toString("base64url");
    db.prepare(
      `INSERT INTO users (id, username, display_name, role, status, user_handle, created_at)
       VALUES (?, 'admin', 'Admin', 'admin', 'active', ?, ?)`,
    ).run(id, LEGACY_USER_HANDLE, Math.floor(Date.now() / 1000));
    db.prepare("UPDATE passkeys SET user_id = ? WHERE user_id IS NULL").run(id);
  })();
}

function migrate(db: DB): void {
  const current = db.pragma("user_version", { simple: true }) as number;
  for (let v = current; v < MIGRATIONS.length; v++) {
    db.transaction(() => {
      db.exec(MIGRATIONS[v]!);
      db.pragma(`user_version = ${v + 1}`);
    })();
  }
}

export interface DeviceRow {
  id: string;
  name: string;
  hmac_secret: string;
  created_at: number;
  revoked: number;
  installed_at: number | null;
  last_seen_at: number | null;
  agent_version: string | null;
  unattended: number;
}

export interface PasskeyRow {
  credential_id: string;
  public_key: Buffer;
  counter: number;
  transports: string | null;
  label: string;
  created_at: number;
  last_used_at: number | null;
  user_id: string | null;
}

export type Role = "admin" | "approver";
export type UserStatus = "active" | "pending" | "disabled";

export interface UserRow {
  id: string;
  username: string;
  display_name: string;
  role: Role;
  status: UserStatus;
  user_handle: Buffer;
  totp_secret: string | null;
  setup_expires_at: number | null;
  totp_last_step: number;
  totp_failures: number;
  totp_locked_until: number;
  created_at: number;
}

export interface ChallengeRow {
  challenge: string;
  purpose: "approve" | "register" | "enroll-auth";
  request_id: string | null;
  decision: "approved" | "denied" | null;
  minutes: number | null;
  nonce: string | null;
  auth_ref: string | null;
  label: string | null;
  expires_at: number;
  used: number;
}

export type RequestStatus = "pending" | "approved" | "denied" | "expired";

export interface RequestRow {
  id: string;
  device_id: string;
  windows_user: string;
  reason: string;
  requested_minutes: number;
  status: RequestStatus;
  created_at: number;
  expires_at: number;
  decided_at: number | null;
  decided_minutes: number | null;
  decision_nonce: string | null;
  decision_sig: string | null;
  discord_message_id: string | null;
  reported_at: number | null;
  report_json: string | null;
  overdue_at: number | null;
  agent_nonce: string | null;
  assertion_json: string | null;
  decided_by: string | null;
  once: number;
}
