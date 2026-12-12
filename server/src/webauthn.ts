import { createHash, randomBytes } from "node:crypto";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { audit } from "./audit.js";
import { emitAccount, emitRequest } from "./events.js";
import { FlowError, cleanLabel, safeEq, sha256hex, withEnrollAudit } from "./flow.js";
import { newNonce, signDecision, type Decision } from "./crypto.js";
import type { ChallengeRow, DB, DeviceRow, PasskeyRow, RequestRow } from "./db.js";
import { MAX_MINUTES, expireStale } from "./requests.js";
import {
  allowedForDevice,
  approverPasskeys,
  checkSession,
  finishSetup,
  firstAdmin,
  getUser,
  loadSession,
  openSession,
  sessionView,
  type Session,
} from "./users.js";

export { FlowError } from "./flow.js";

export interface WebAuthnConfig {
  rpID: string;
  origin: string;
  rpName?: string;
  /** Bootstrap token from the environment. Usable once, and only while no passkey exists. */
  enrollToken?: string;
}

export const CHALLENGE_TTL_MS = 2 * 60 * 1000;
export const CLI_TOKEN_TTL_MS = 30 * 60 * 1000;
const MAX_OPEN_CHALLENGES_PER_REQUEST = 10;

export type Choice = "approved" | "denied";


/**
 * Challenge = sha256 of everything the decision depends on, so the passkey signs the decision itself.
 * agentNonce is chosen by the PC's agent when it asks, and the agent recomputes this challenge and
 * checks the passkey signature itself, so even this server can't reuse an approval for another
 * request, PC, decision or duration. Keep in step with Get-FEApprovalChallenge (windows/).
 */
export function approvalChallenge(
  requestId: string,
  deviceId: string,
  agentNonce: string,
  decision: Choice,
  minutes: number,
  nonce: string,
): string {
  return createHash("sha256")
    .update(`family-elevate/approve/v2|${requestId}|${deviceId}|${agentNonce}|${decision}|${minutes}|${nonce}`, "utf8")
    .digest("base64url");
}

/** What the agent needs to check the passkey signature itself. */
export interface StoredAssertion {
  credential_id: string;
  authenticator_data: string;
  client_data_json: string;
  signature: string;
}

/** Read the challenge out of a WebAuthn response without trusting anything else in it. */
export function challengeFromResponse(resp: { response?: { clientDataJSON?: unknown } }): string {
  const cdj = resp?.response?.clientDataJSON;
  if (typeof cdj !== "string" || cdj.length > 4096) throw new FlowError(400, "invalid_response");
  try {
    const parsed = JSON.parse(Buffer.from(cdj, "base64url").toString("utf8"));
    if (typeof parsed.challenge !== "string") throw new Error();
    return parsed.challenge;
  } catch {
    throw new FlowError(400, "invalid_response");
  }
}

function passkeys(db: DB): PasskeyRow[] {
  return db.prepare<[], PasskeyRow>("SELECT * FROM passkeys ORDER BY created_at").all();
}

export function passkeyCount(db: DB): number {
  return db.prepare<[], { n: number }>("SELECT COUNT(*) AS n FROM passkeys").get()!.n;
}


/** Atomically mark a challenge used and return it, or undefined if unknown, used, expired or the wrong purpose. */
function claimChallenge(db: DB, nowMs: number, challenge: string, purpose: ChallengeRow["purpose"]) {
  return db
    .prepare<[string, string, number], ChallengeRow>(
      `UPDATE challenges SET used = 1
       WHERE challenge = ? AND purpose = ? AND used = 0 AND expires_at > ?
       RETURNING *`,
    )
    .get(challenge, purpose, nowMs);
}

function purgeChallenges(db: DB, nowMs: number) {
  db.prepare("DELETE FROM challenges WHERE expires_at <= ?").run(nowMs - CHALLENGE_TTL_MS);
}

/** Verify an assertion against a stored passkey and bump its counter. Throws FlowError on failure. */
async function verifyAssertion(
  db: DB,
  cfg: WebAuthnConfig,
  nowMs: number,
  response: AuthenticationResponseJSON,
  expectedChallenge: string,
): Promise<PasskeyRow> {
  const pk = db
    .prepare<[string], PasskeyRow>("SELECT * FROM passkeys WHERE credential_id = ?")
    .get(String(response?.id ?? ""));
  if (!pk || response.rawId !== response.id) throw new FlowError(400, "unknown_credential");

  let result;
  try {
    result = await verifyAuthenticationResponse({
      response,
      expectedChallenge,
      expectedOrigin: cfg.origin,
      expectedRPID: cfg.rpID,
      requireUserVerification: true,
      credential: {
        id: pk.credential_id,
        publicKey: new Uint8Array(pk.public_key),
        counter: pk.counter,
        transports: pk.transports ? JSON.parse(pk.transports) : undefined,
      },
    });
  } catch (e) {
    throw new FlowError(400, "assertion_invalid:" + (e instanceof Error ? e.message.slice(0, 120) : "unknown"));
  }
  if (!result.verified || !result.authenticationInfo.userVerified) throw new FlowError(400, "assertion_invalid");

  // SimpleWebAuthn rejects a counter that fails to increase when non-zero. iCloud passkeys report 0.
  db.prepare("UPDATE passkeys SET counter = ?, last_used_at = ? WHERE credential_id = ?").run(
    result.authenticationInfo.newCounter,
    Math.floor(nowMs / 1000),
    pk.credential_id,
  );
  return pk;
}

// ───────────────────────────── Approval ─────────────────────────────

export interface ApprovalContext {
  request: RequestRow;
  device: DeviceRow;
}

export function loadApproval(db: DB, nowMs: number, requestId: string): ApprovalContext | undefined {
  expireStale(db, nowMs);
  const request = db.prepare<[string], RequestRow>("SELECT * FROM requests WHERE id = ?").get(requestId);
  if (!request) return undefined;
  const device = db.prepare<[string], DeviceRow>("SELECT * FROM devices WHERE id = ?").get(request.device_id)!;
  return { request, device };
}

function normaliseChoice(decision: unknown, minutes: unknown): { decision: Choice; minutes: number } {
  if (decision === "denied") return { decision, minutes: 0 };
  if (decision !== "approved") throw new FlowError(400, "invalid_decision");
  if (typeof minutes !== "number" || !Number.isInteger(minutes) || minutes < 1 || minutes > MAX_MINUTES) {
    throw new FlowError(400, "invalid_minutes");
  }
  return { decision, minutes };
}

function assertDecidable(ctx: ApprovalContext | undefined, nowMs: number): asserts ctx is ApprovalContext {
  if (!ctx) throw new FlowError(404, "not_found");
  if (ctx.request.status !== "pending") throw new FlowError(409, `request_${ctx.request.status}`);
  if (ctx.request.expires_at * 1000 <= nowMs) throw new FlowError(409, "request_expired");
  if (ctx.device.revoked) throw new FlowError(409, "device_revoked");
}

export async function approvalOptions(
  db: DB,
  cfg: WebAuthnConfig,
  nowMs: number,
  requestId: string,
  body: { decision?: unknown; minutes?: unknown },
) {
  const ctx = loadApproval(db, nowMs, requestId);
  assertDecidable(ctx, nowMs);
  const { request, device } = ctx;
  const { decision, minutes } = normaliseChoice(body.decision, body.minutes);
  // Only passkeys of users who may decide for this PC are offered.
  const allowed = approverPasskeys(db, device.id);
  if (allowed.length === 0) throw new FlowError(409, "no_approvers");

  purgeChallenges(db, nowMs);
  const open = db
    .prepare<[string, number], { n: number }>(
      "SELECT COUNT(*) AS n FROM challenges WHERE request_id = ? AND used = 0 AND expires_at > ?",
    )
    .get(requestId, nowMs)!.n;
  if (open >= MAX_OPEN_CHALLENGES_PER_REQUEST) throw new FlowError(429, "too_many_challenges");

  const nonce = newNonce();
  const challenge = approvalChallenge(requestId, device.id, request.agent_nonce ?? "", decision, minutes, nonce);
  db.prepare(
    `INSERT INTO challenges (challenge, purpose, request_id, decision, minutes, nonce, expires_at)
     VALUES (?, 'approve', ?, ?, ?, ?, ?)`,
  ).run(challenge, requestId, decision, minutes, nonce, nowMs + CHALLENGE_TTL_MS);

  return generateAuthenticationOptions({
    rpID: cfg.rpID,
    challenge: Buffer.from(challenge, "base64url"),
    allowCredentials: allowed.map((p) => ({
      id: p.credential_id,
      transports: p.transports ? (JSON.parse(p.transports) as AuthenticatorTransport[]) : undefined,
    })),
    userVerification: "required",
    timeout: CHALLENGE_TTL_MS,
  });
}

export async function approvalVerify(
  db: DB,
  cfg: WebAuthnConfig,
  nowMs: number,
  requestId: string,
  body: { decision?: unknown; minutes?: unknown; response?: unknown },
  ip: string,
): Promise<{ status: Choice; minutes: number }> {
  try {
    const { decision, minutes } = normaliseChoice(body.decision, body.minutes);
    const response = body.response as AuthenticationResponseJSON;
    const challenge = challengeFromResponse(response);

    // Single use: claimed before verifying, so a replayed assertion always fails here.
    const row = claimChallenge(db, nowMs, challenge, "approve");
    if (!row) throw new FlowError(400, "challenge_invalid");

    // The challenge must be the one for exactly this request, PC, decision and duration.
    const pre = loadApproval(db, nowMs, requestId);
    if (!pre) throw new FlowError(404, "not_found");
    const expected = approvalChallenge(requestId, pre.device.id, pre.request.agent_nonce ?? "", decision, minutes, row.nonce ?? "");
    const bound =
      row.request_id === requestId &&
      row.decision === decision &&
      row.minutes === minutes &&
      safeEq(expected, challenge);
    if (!bound) throw new FlowError(400, "challenge_mismatch");

    const pk = await verifyAssertion(db, cfg, nowMs, response, challenge);
    // A valid passkey of someone who may not decide for this PC (the PC would refuse it too).
    if (!pk.user_id || !allowedForDevice(db, pk.user_id, pre.device.id)) throw new FlowError(403, "not_allowed");
    const approver = getUser(db, pk.user_id)!;

    // Outside the transaction: a refusal below rolls back, and the expiry must stick.
    expireStale(db, nowMs);
    const outcome = db.transaction(() => {
      const ctx = loadApproval(db, nowMs, requestId);
      assertDecidable(ctx, nowMs);
      if (!allowedForDevice(db, approver.id, ctx.device.id)) throw new FlowError(403, "not_allowed");
      // The decision nonce is the one the passkey signed, so the agent can rebuild the challenge.
      const d: Decision = {
        request_id: requestId,
        device_id: ctx.device.id,
        decision,
        minutes,
        nonce: row.nonce!,
        decided_at: Math.floor(nowMs / 1000),
      };
      const assertion: StoredAssertion = {
        credential_id: response.id,
        authenticator_data: response.response.authenticatorData,
        client_data_json: response.response.clientDataJSON,
        signature: response.response.signature,
      };
      const changed = db
        .prepare(
          `UPDATE requests SET status = ?, decided_at = ?, decided_minutes = ?, decision_nonce = ?, decision_sig = ?,
                  assertion_json = ?, decided_by = ?
           WHERE id = ? AND status = 'pending'`,
        )
        .run(
          decision,
          d.decided_at,
          minutes,
          d.nonce,
          signDecision(ctx.device.hmac_secret, d),
          JSON.stringify(assertion),
          approver.display_name,
          requestId,
        ).changes;
      if (changed !== 1) throw new FlowError(409, "request_not_pending");
      audit(db, nowMs, {
        event: "request.decided",
        deviceId: ctx.device.id,
        requestId,
        ip,
        detail: { decision, minutes, passkey: pk.label, user: approver.username, windows_user: ctx.request.windows_user },
      });
      return { status: decision, minutes };
    })();
    emitRequest({ db, type: "decided", requestId });
    return outcome;
  } catch (e) {
    const err = e instanceof FlowError ? e : new FlowError(500, "internal_error");
    audit(db, nowMs, {
      event: "assertion.failed",
      requestId,
      ip,
      detail: { reason: err.code, decision: typeof body.decision === "string" ? body.decision.slice(0, 16) : null },
    });
    // Don't echo verifier internals to the browser.
    throw new FlowError(err.status, err.code.split(":")[0]!);
  }
}

// ───────────────────────────── Enrollment and account pages ─────────────────────────────
//
// The very first passkey (the first admin's) needs a one-use token from the server. After that,
// a user signs in with a passkey (or, the first time, with a TOTP setup code) and gets a short
// session; passkeys are added from a session only. See users.ts for users and roles.

type AuthRef = { kind: "cli" | "env" | "session"; hash: string; userId: string };

function checkAuthRef(db: DB, cfg: WebAuthnConfig, nowMs: number, opts: { token?: unknown; session?: unknown }): AuthRef {
  if (opts.session !== undefined) {
    const s = checkSession(db, nowMs, opts.session, {});
    return { kind: "session", hash: s.hash, userId: s.user.id };
  }
  const count = passkeyCount(db);
  if (typeof opts.token !== "string" || !opts.token) throw new FlowError(403, count > 0 ? "passkey_required" : "token_required");
  // Spec: once a passkey exists, only an existing passkey can add another.
  if (count > 0) throw new FlowError(403, "passkey_required");
  const userId = firstAdmin(db).id;

  const hash = sha256hex(opts.token);
  const row = db
    .prepare<[string], { kind: string; used: number; expires_at: number }>(
      "SELECT kind, used, expires_at FROM enroll_tokens WHERE token_hash = ?",
    )
    .get(hash);
  if (row) {
    if (row.kind === "cli" && !row.used && row.expires_at > nowMs) return { hash, kind: "cli", userId };
    throw new FlowError(403, "token_invalid");
  }
  if (cfg.enrollToken && safeEq(opts.token, cfg.enrollToken)) return { hash, kind: "env", userId };
  throw new FlowError(403, "token_invalid");
}

/** At commit time: the token is still unused, or the session still valid. */
function consumeAuthRef(db: DB, nowMs: number, ref: AuthRef): Session | undefined {
  if (ref.kind === "session") return loadSession(db, nowMs, ref.hash);
  if (ref.kind === "env") {
    // Record the env token as used so the same value never works twice.
    const ok = db
      .prepare(
        "INSERT OR IGNORE INTO enroll_tokens (token_hash, kind, created_at, expires_at, used) VALUES (?, 'env', ?, ?, 1)",
      )
      .run(ref.hash, nowMs, nowMs).changes;
    if (ok !== 1) throw new FlowError(403, "token_invalid");
    return undefined;
  }
  const ok = db
    .prepare("UPDATE enroll_tokens SET used = 1 WHERE token_hash = ? AND used = 0 AND expires_at > ?")
    .run(ref.hash, nowMs).changes;
  if (ok !== 1) throw new FlowError(403, "token_invalid");
  return undefined;
}

function userCredentials(db: DB, userId: string) {
  return db
    .prepare<[string], PasskeyRow>("SELECT * FROM passkeys WHERE user_id = ? ORDER BY created_at")
    .all(userId)
    .map((p) => ({ id: p.credential_id, transports: p.transports ? (JSON.parse(p.transports) as string[]) : undefined }));
}

export function registrationOptions(
  db: DB,
  cfg: WebAuthnConfig,
  nowMs: number,
  body: { token?: unknown; session?: unknown; label?: unknown },
  ip: string,
) {
  return withEnrollAudit(db, nowMs, ip, async () => {
    const label = cleanLabel(body.label);
    const ref = checkAuthRef(db, cfg, nowMs, { token: body.token, session: body.session });
    const user = getUser(db, ref.userId)!;
    purgeChallenges(db, nowMs);
    const opts = await generateRegistrationOptions({
      rpName: cfg.rpName ?? "Family Elevate",
      rpID: cfg.rpID,
      userName: user.username,
      userDisplayName: user.display_name,
      userID: new Uint8Array(user.user_handle),
      attestationType: "none",
      // Only this user's: another user's passkey on a shared device is a separate account.
      excludeCredentials: userCredentials(db, user.id),
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required",
        authenticatorAttachment: "platform",
      },
      supportedAlgorithmIDs: [-7], // ES256 only: Apple passkeys use it, and the Windows agent verifies it
      timeout: CHALLENGE_TTL_MS,
    });
    db.prepare(
      `INSERT INTO challenges (challenge, purpose, auth_ref, label, expires_at) VALUES (?, 'register', ?, ?, ?)`,
    ).run(opts.challenge, `${ref.kind}:${ref.hash}:${ref.userId}`, label, nowMs + CHALLENGE_TTL_MS);
    return opts;
  });
}

export function registrationVerify(db: DB, cfg: WebAuthnConfig, nowMs: number, body: { response?: unknown }, ip: string) {
  return withEnrollAudit(db, nowMs, ip, async () => {
    const response = body.response as RegistrationResponseJSON;
    const challenge = challengeFromResponse(response);
    const row = claimChallenge(db, nowMs, challenge, "register");
    if (!row || !row.auth_ref || !row.label) throw new FlowError(400, "challenge_invalid");

    let result;
    try {
      result = await verifyRegistrationResponse({
        response,
        expectedChallenge: challenge,
        expectedOrigin: cfg.origin,
        expectedRPID: cfg.rpID,
        requireUserVerification: true,
        supportedAlgorithmIDs: [-7], // ES256 only: Apple passkeys use it, and the Windows agent verifies it
      });
    } catch (e) {
      throw new FlowError(400, "registration_invalid:" + (e instanceof Error ? e.message.slice(0, 120) : ""));
    }
    if (!result.verified || !result.registrationInfo.userVerified) throw new FlowError(400, "registration_invalid");
    const cred = result.registrationInfo.credential;

    const [kind, hash, userId] = row.auth_ref.split(":") as [AuthRef["kind"], string, string];
    let session: Session | undefined;
    const user = db.transaction(() => {
      // Re-check at commit time: a token only bootstraps the first passkey.
      if (kind !== "session" && passkeyCount(db) > 0) throw new FlowError(403, "passkey_required");
      session = consumeAuthRef(db, nowMs, { kind, hash, userId });
      const u = getUser(db, userId);
      if (!u || u.status === "disabled") throw new FlowError(403, "account_disabled");
      const inserted = db
        .prepare(
          `INSERT OR IGNORE INTO passkeys (credential_id, public_key, counter, transports, label, created_at, user_id)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          cred.id,
          Buffer.from(cred.publicKey),
          cred.counter,
          JSON.stringify(cred.transports ?? []),
          row.label,
          Math.floor(nowMs / 1000),
          u.id,
        ).changes;
      if (inserted !== 1) throw new FlowError(409, "credential_exists");
      // A setup code is for the first passkey only.
      if (session?.kind === "setup") finishSetup(db, u.id);
      audit(db, nowMs, {
        event: "passkey.added",
        ip,
        detail: {
          label: row.label,
          user: u.username,
          via: session ? session.kind : kind,
          credential: cred.id.slice(0, 8),
          backed_up: result.registrationInfo.credentialBackedUp,
        },
      });
      return u;
    })();
    emitAccount({
      db,
      action: "passkey_added",
      subject: `${row.label} (${user.display_name})`,
      by: session ? (session.kind === "setup" ? `${user.display_name}'s setup code` : session.user.display_name) : `${kind} token`,
      pcsAffected: user.status === "active",
    });
    return { ok: true, label: row.label, setup_done: session?.kind === "setup" };
  });
}

/** Sign-in step 1: a challenge for any passkey of a user who isn't disabled. */
export function unlockOptions(db: DB, cfg: WebAuthnConfig, nowMs: number, ip: string) {
  return withEnrollAudit(db, nowMs, ip, async () => {
    if (passkeyCount(db) === 0) throw new FlowError(409, "no_passkeys");
    purgeChallenges(db, nowMs);
    const challenge = randomBytes(32);
    db.prepare(`INSERT INTO challenges (challenge, purpose, expires_at) VALUES (?, 'enroll-auth', ?)`).run(
      challenge.toString("base64url"),
      nowMs + CHALLENGE_TTL_MS,
    );
    const creds = db
      .prepare<[], PasskeyRow>(
        "SELECT p.* FROM passkeys p JOIN users u ON u.id = p.user_id WHERE u.status != 'disabled' ORDER BY p.created_at",
      )
      .all()
      .map((p) => ({ id: p.credential_id, transports: p.transports ? (JSON.parse(p.transports) as string[]) : undefined }));
    return generateAuthenticationOptions({
      rpID: cfg.rpID,
      challenge,
      allowCredentials: creds,
      userVerification: "required",
      timeout: CHALLENGE_TTL_MS,
    });
  });
}

/** Sign-in step 2: a verified assertion opens a 5-minute session for that passkey's user. */
export function unlockVerify(db: DB, cfg: WebAuthnConfig, nowMs: number, body: { response?: unknown }, ip: string) {
  return withEnrollAudit(db, nowMs, ip, async () => {
    const response = body.response as AuthenticationResponseJSON;
    const challenge = challengeFromResponse(response);
    if (!claimChallenge(db, nowMs, challenge, "enroll-auth")) throw new FlowError(400, "challenge_invalid");
    const pk = await verifyAssertion(db, cfg, nowMs, response, challenge);
    const user = pk.user_id ? getUser(db, pk.user_id) : undefined;
    if (!user || user.status === "disabled") throw new FlowError(403, "account_disabled");
    const opened = openSession(db, nowMs, user, "passkey", pk.credential_id);
    audit(db, nowMs, { event: "passkeys.unlocked", ip, detail: { by: pk.label, user: user.username } });
    const s = loadSession(db, nowMs, sha256hex(opened.session));
    return { ...opened, ...sessionView(db, s) };
  });
}

export function manageList(db: DB, _cfg: WebAuthnConfig, nowMs: number, body: { session?: unknown }, ip: string) {
  return withEnrollAudit(db, nowMs, ip, () => sessionView(db, checkSession(db, nowMs, body.session)));
}

/** Your own passkeys, or anyone's for an admin. */
function passkeyFor(db: DB, s: Session, id: unknown): PasskeyRow {
  if (typeof id !== "string" || id.length > 1400) throw new FlowError(404, "no_such_passkey");
  const pk = db.prepare<[string], PasskeyRow>("SELECT * FROM passkeys WHERE credential_id = ?").get(id);
  const isAdmin = s.user.role === "admin" && s.user.status === "active";
  if (!pk || (pk.user_id !== s.user.id && !isAdmin)) throw new FlowError(404, "no_such_passkey");
  return pk;
}

export function manageRename(
  db: DB,
  _cfg: WebAuthnConfig,
  nowMs: number,
  body: { session?: unknown; id?: unknown; label?: unknown },
  ip: string,
) {
  return withEnrollAudit(db, nowMs, ip, async () => {
    const s = checkSession(db, nowMs, body.session);
    const label = cleanLabel(body.label);
    const pk = passkeyFor(db, s, body.id);
    if (pk.label !== label) {
      db.prepare("UPDATE passkeys SET label = ? WHERE credential_id = ?").run(label, pk.credential_id);
      const owner = getUser(db, pk.user_id ?? "");
      audit(db, nowMs, {
        event: "passkey.renamed",
        ip,
        detail: { from: pk.label, to: label, user: owner?.username, credential: pk.credential_id.slice(0, 8), by: s.user.username },
      });
      emitAccount({
        db,
        action: "passkey_renamed",
        subject: `${label} (${owner?.display_name ?? "?"})`,
        by: s.user.display_name,
        detail: `was ${pk.label}`,
        pcsAffected: false,
      });
    }
    return sessionView(db, s);
  });
}

export function manageRemove(
  db: DB,
  _cfg: WebAuthnConfig,
  nowMs: number,
  body: { session?: unknown; id?: unknown },
  ip: string,
) {
  return withEnrollAudit(db, nowMs, ip, async () => {
    const s = checkSession(db, nowMs, body.session);
    const pk = passkeyFor(db, s, body.id);
    const owner = getUser(db, pk.user_id ?? "")!;
    db.transaction(() => {
      const left = db.prepare<[string], { n: number }>("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?").get(owner.id)!.n;
      // Your own last passkey stays (an admin can reset you); the admin can remove other users' last ones.
      if (left <= 1 && owner.id === s.user.id) throw new FlowError(409, "last_passkey");
      db.prepare("DELETE FROM manage_sessions WHERE passkey_id = ?").run(pk.credential_id);
      db.prepare("DELETE FROM passkeys WHERE credential_id = ?").run(pk.credential_id);
      audit(db, nowMs, {
        event: "passkey.removed",
        ip,
        detail: { label: pk.label, user: owner.username, credential: pk.credential_id.slice(0, 8), via: "web", by: s.user.username },
      });
    })();
    emitAccount({
      db,
      action: "passkey_removed",
      subject: `${pk.label} (${owner.display_name})`,
      by: s.user.display_name,
      pcsAffected: owner.status === "active",
    });
    // Removed the passkey that opened this session: the session ended with it.
    if (pk.credential_id === s.passkey?.credential_id) return { ended: true };
    return sessionView(db, s);
  });
}

// ───────────────────────────── CLI helpers ─────────────────────────────

export function createEnrollToken(db: DB, nowMs = Date.now()): { token: string; expiresAt: number } {
  const token = randomBytes(32).toString("base64url");
  const expiresAt = nowMs + CLI_TOKEN_TTL_MS;
  db.prepare("INSERT INTO enroll_tokens (token_hash, kind, created_at, expires_at) VALUES (?, 'cli', ?, ?)").run(
    sha256hex(token),
    nowMs,
    expiresAt,
  );
  audit(db, nowMs, { event: "enroll_token.created", detail: { via: "cli", expires_at: expiresAt } });
  return { token, expiresAt };
}

export function listPasskeys(db: DB) {
  return passkeys(db).map(({ credential_id, label, created_at, counter }) => ({ credential_id, label, created_at, counter }));
}

export function removePasskey(db: DB, credentialIdOrPrefix: string, nowMs = Date.now()): PasskeyRow {
  const matches = db
    .prepare<[string], PasskeyRow>("SELECT * FROM passkeys WHERE credential_id LIKE ? ESCAPE '\\'")
    .all(credentialIdOrPrefix.replace(/[\\%_]/g, (c) => "\\" + c) + "%");
  if (matches.length !== 1) throw new Error(matches.length ? "prefix matches more than one passkey" : "no such passkey");
  const pk = matches[0]!;
  db.transaction(() => {
    db.prepare("DELETE FROM manage_sessions WHERE passkey_id = ?").run(pk.credential_id);
    db.prepare("DELETE FROM passkeys WHERE credential_id = ?").run(pk.credential_id);
    audit(db, nowMs, { event: "passkey.removed", detail: { label: pk.label, credential: pk.credential_id.slice(0, 8), via: "cli" } });
  })();
  return pk;
}
