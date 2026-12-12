import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { openDb, type DB } from "../src/db.js";
import { addDevice } from "../src/devices.js";
import { hmacHex, sha256Hex, stringToSign } from "../src/crypto.js";
import { AGENT_FILES, installerCmd, normalizeCode } from "../src/agent.js";
import { decodeBundle } from "../src/passkeyBundle.js";
import { createRequest } from "../src/requests.js";
import { base32Decode, base32Encode, hotp, totpStep } from "../src/totp.js";
import { SoftAuthenticator } from "./softAuthenticator.js";

const RP_ID = "elevate.example.test";
const ORIGIN = `https://${RP_ID}`;
const ENV_TOKEN = "env-token-0123456789abcdefghijklmnopqrstuvwxyz";
const T0 = Date.UTC(2026, 11, 12, 12, 0, 0);

let db: DB;
let app: FastifyInstance;
let clock: number;
let mumPc: { id: string; secret: string };
let dadPc: { id: string; secret: string };
let adminKey: SoftAuthenticator;
let adminSession: string;

beforeEach(async () => {
  db = openDb(":memory:");
  clock = T0;
  app = buildApp({ db, nowMs: () => clock, webauthn: { rpID: RP_ID, origin: ORIGIN, enrollToken: ENV_TOKEN } });
  await app.ready();
  mumPc = addDevice(db, "Mum's PC", clock);
  dadPc = addDevice(db, "Dad's PC", clock);
  adminKey = new SoftAuthenticator(RP_ID, ORIGIN);
  await register(adminKey, { token: ENV_TOKEN }, "Admin iPhone");
  adminSession = await signIn(adminKey);
});

afterEach(async () => {
  await app.close();
  db.close();
});

// ───── helpers ─────

function post(url: string, body: unknown = {}) {
  return app.inject({
    method: "POST",
    url,
    headers: { "content-type": "application/json", origin: ORIGIN },
    payload: JSON.stringify(body),
  });
}

async function register(auth: SoftAuthenticator, creds: { token?: string; session?: string }, label: string) {
  const opts = await post("/enroll/options", { ...creds, label });
  if (opts.statusCode !== 200) return opts;
  return post("/enroll/verify", { response: auth.register(opts.json()) });
}

async function signIn(auth: SoftAuthenticator): Promise<string> {
  const ao = await post("/enroll/unlock-options");
  const res = await post("/enroll/unlock", { response: auth.assert(ao.json()) });
  expect(res.statusCode).toBe(200);
  return res.json().session;
}

function code(secret: string, at = clock) {
  return hotp(secret, totpStep(at));
}

/** Admin creates a user; the user signs in with the setup code and registers a passkey. */
async function onboard(username: string, role: "admin" | "approver", devices: string[] = []) {
  const created = await post("/enroll/users/create", { session: adminSession, username, display_name: username.toUpperCase(), role, devices });
  expect(created.statusCode).toBe(200);
  const { secret } = created.json().setup;
  const signin = await post("/enroll/totp", { username, code: code(secret) });
  expect(signin.statusCode).toBe(200);
  const key = new SoftAuthenticator(RP_ID, ORIGIN);
  const reg = await register(key, { session: signin.json().session }, `${username} phone`);
  expect(reg.statusCode).toBe(200);
  clock += 30_000; // next TOTP step, so tests can use fresh codes
  return { key, secret, id: userId(username) };
}

function userId(username: string): string {
  return (db.prepare("SELECT id FROM users WHERE username = ?").get(username) as { id: string }).id;
}

function newRequest(deviceId: string) {
  const r = createRequest(db, clock, deviceId, { windows_user: "PC\\kid", reason: "Install a game launcher", requested_minutes: 15, agent_nonce: "e".repeat(32) }, "10.0.0.5");
  if (!r.ok) throw new Error(r.error);
  return r.request.id;
}

async function approve(id: string, auth: SoftAuthenticator) {
  const opts = await post(`/r/${id}/options`, { decision: "approved", minutes: 15 });
  if (opts.statusCode !== 200) return { opts, res: undefined };
  return { opts, res: await post(`/r/${id}/verify`, { decision: "approved", minutes: 15, response: auth.assert(opts.json()) }) };
}

function events(name: string) {
  return (db.prepare("SELECT detail FROM audit_log WHERE event = ? ORDER BY id").all(name) as { detail: string }[]).map(
    (r) => JSON.parse(r.detail ?? "{}"),
  );
}

// ───── TOTP ─────

describe("TOTP", () => {
  it("matches the RFC 6238 SHA-1 test vectors", () => {
    const secret = base32Encode(Buffer.from("12345678901234567890"));
    expect(base32Decode(secret).toString()).toBe("12345678901234567890");
    // RFC 6238 Appendix B (8-digit values; we use the last 6)
    expect(hotp(secret, totpStep(59_000))).toBe("287082");
    expect(hotp(secret, totpStep(1111111109_000))).toBe("081804");
    expect(hotp(secret, totpStep(1234567890_000))).toBe("005924");
    expect(hotp(secret, totpStep(20000000000_000))).toBe("353130");
  });
});

// ───── first admin ─────

describe("first admin", () => {
  it("makes the first enrolled passkey the admin's, with admin rights", async () => {
    const u = db.prepare("SELECT username, role, status FROM users").all();
    expect(u).toEqual([{ username: "admin", role: "admin", status: "active" }]);
    const view = (await post("/enroll/list", { session: adminSession })).json();
    expect(view.me).toMatchObject({ username: "admin", role: "admin" });
    expect(view.admin.invite_only).toBe(true);
    expect(view.admin.devices.map((d: { name: string }) => d.name)).toEqual(["Mum's PC", "Dad's PC"]);
  });

  it("takes over the passkeys of an existing single-approver database on upgrade", async () => {
    // Simulate the old schema state: a passkey with no user, then reopen.
    const file = `/tmp/fe-upgrade-${process.pid}-${Date.now()}.db`;
    const old = openDb(file);
    old.prepare("DELETE FROM users").run();
    old.prepare("INSERT INTO passkeys (credential_id, public_key, counter, transports, label, created_at) VALUES ('c1', x'00', 0, '[]', 'Old', 1)").run();
    old.close();
    const again = openDb(file);
    const row = again.prepare("SELECT u.username, u.role FROM passkeys p JOIN users u ON u.id = p.user_id").get();
    expect(row).toEqual({ username: "admin", role: "admin" });
    again.close();
  });
});

// ───── onboarding ─────

describe("onboarding with a setup code", () => {
  it("creates a user whose setup code works once, for one passkey, then is deleted", async () => {
    const created = await post("/enroll/users/create", { session: adminSession, username: "Mum", display_name: "Mum", devices: [mumPc.id] });
    expect(created.statusCode).toBe(200);
    const setup = created.json().setup;
    expect(setup.username).toBe("mum");
    expect(setup.uri).toMatch(/^otpauth:\/\/totp\/Family%20Elevate%3Amum\?secret=[A-Z2-7]+&issuer=Family%20Elevate/);
    expect(setup.qr.size).toBeGreaterThan(20);
    expect(setup.expires_at).toBe(clock + 24 * 60 * 60 * 1000);

    const signin = await post("/enroll/totp", { username: "MUM", code: code(setup.secret) });
    expect(signin.statusCode).toBe(200);
    const setupSession = signin.json().session;

    // A setup session can't do anything but register a passkey.
    expect((await post("/enroll/list", { session: setupSession })).statusCode).toBe(403);
    expect((await post("/enroll/users/create", { session: setupSession, username: "x1", display_name: "x" })).statusCode).toBe(403);

    const key = new SoftAuthenticator(RP_ID, ORIGIN);
    const reg = await register(key, { session: setupSession }, "Mum iPhone");
    expect(reg.statusCode).toBe(200);
    expect(reg.json().setup_done).toBe(true);

    const row = db.prepare("SELECT totp_secret, setup_expires_at FROM users WHERE username = 'mum'").get();
    expect(row).toEqual({ totp_secret: null, setup_expires_at: null });
    expect((await register(new SoftAuthenticator(RP_ID, ORIGIN), { session: setupSession }, "Second")).statusCode).toBe(401);
    clock += 30_000;
    expect((await post("/enroll/totp", { username: "mum", code: code(setup.secret) })).statusCode).toBe(401);

    // Mum signs in with her passkey and sees only her own things.
    const mumView = (await post("/enroll/list", { session: await signIn(key) })).json();
    expect(mumView.me).toMatchObject({ username: "mum", role: "approver", devices: "Mum's PC" });
    expect(mumView.passkeys.map((p: { label: string }) => p.label)).toEqual(["Mum iPhone"]);
    expect(mumView.admin).toBeUndefined();
  });

  it("refuses a reused code, an expired setup, and answers the same for unknown users", async () => {
    const created = await post("/enroll/users/create", { session: adminSession, username: "dad", display_name: "Dad" });
    const { secret } = created.json().setup;
    const c = code(secret);
    expect((await post("/enroll/totp", { username: "dad", code: c })).statusCode).toBe(200);
    const reused = await post("/enroll/totp", { username: "dad", code: c });
    expect(reused.statusCode).toBe(401);
    expect(reused.json().error).toBe("code_invalid");
    const unknown = await post("/enroll/totp", { username: "nobody", code: "123456" });
    expect(unknown.json().error).toBe("code_invalid");
    expect((await post("/enroll/totp", { username: "../x", code: "123456" })).json().error).toBe("code_invalid");

    clock += 24 * 60 * 60 * 1000;
    expect((await post("/enroll/totp", { username: "dad", code: code(secret) })).json().error).toBe("code_invalid");
  });

  it("locks the setup code for 15 minutes after 5 wrong codes", async () => {
    const { secret } = (await post("/enroll/users/create", { session: adminSession, username: "dad", display_name: "Dad" })).json().setup;
    const wrong = code(secret) === "000000" ? "111111" : "000000";
    for (let i = 0; i < 4; i++) expect((await post("/enroll/totp", { username: "dad", code: wrong })).statusCode).toBe(401);
    expect((await post("/enroll/totp", { username: "dad", code: wrong })).statusCode).toBe(429);
    expect((await post("/enroll/totp", { username: "dad", code: code(secret) })).statusCode).toBe(429);
    clock += 15 * 60 * 1000;
    expect((await post("/enroll/totp", { username: "dad", code: code(secret) })).statusCode).toBe(200);
    expect(events("user.totp_failed").some((e) => e.locked === true)).toBe(true);
  });

  it("gives a new setup code on reset, optionally removing the user's passkeys", async () => {
    const mum = await onboard("mum", "approver", [mumPc.id]);
    const keep = await post("/enroll/users/reset", { session: adminSession, id: mum.id });
    expect(keep.statusCode).toBe(200);
    expect(keep.json().setup.secret).not.toBe(mum.secret);
    expect(db.prepare("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?").get(mum.id)).toEqual({ n: 1 });

    const mumSession = await signIn(mum.key);
    const wipe = await post("/enroll/users/reset", { session: adminSession, id: mum.id, remove_passkeys: true });
    expect(wipe.statusCode).toBe(200);
    expect(db.prepare("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?").get(mum.id)).toEqual({ n: 0 });
    expect((await post("/enroll/list", { session: mumSession })).statusCode).toBe(401);
  });
});

// ───── invite only ─────

describe("invite only", () => {
  it("is on by default and refuses account requests", async () => {
    const page = await app.inject({ method: "GET", url: "/enroll" });
    expect(page.body).not.toContain('id="request"');
    const res = await post("/enroll/request", { username: "stranger", display_name: "Stranger" });
    expect(res.statusCode).toBe(403);
    expect(res.json().error).toBe("invite_only");
  });

  it("when off, lets people request a pending account that can't approve until activated", async () => {
    expect((await post("/enroll/settings", { session: adminSession, invite_only: false })).statusCode).toBe(200);
    expect((await app.inject({ method: "GET", url: "/enroll" })).body).toContain('id="request"');

    const req = await post("/enroll/request", { username: "gran", display_name: "Gran" });
    expect(req.statusCode).toBe(200);
    const signin = await post("/enroll/totp", { username: "gran", code: code(req.json().secret) });
    const key = new SoftAuthenticator(RP_ID, ORIGIN);
    expect((await register(key, { session: signin.json().session }, "Gran iPad")).statusCode).toBe(200);

    const granView = (await post("/enroll/list", { session: await signIn(key) })).json();
    expect(granView.me.status).toBe("pending");

    // Pending: even if assigned a PC, can't approve and isn't pinned on it.
    const gran = userId("gran");
    await post("/enroll/users/update", { session: adminSession, id: gran, devices: [mumPc.id] });
    const id = newRequest(mumPc.id);
    const opts = await post(`/r/${id}/options`, { decision: "approved", minutes: 15 });
    expect(opts.json().allowCredentials.map((c: { id: string }) => c.id)).toEqual([adminKey.id]);
    expect((await post(`/r/${id}/verify`, { decision: "approved", minutes: 15, response: key.assert(opts.json()) })).statusCode).toBe(403);

    // Activated: now she can.
    await post("/enroll/users/update", { session: adminSession, id: gran, status: "active" });
    const { res } = await approve(newRequest(mumPc.id), key);
    expect(res!.statusCode).toBe(200);
  });

  it("limits pending requests", async () => {
    await post("/enroll/settings", { session: adminSession, invite_only: false });
    for (let i = 0; i < 5; i++) expect((await post("/enroll/request", { username: `p${i}x`, display_name: "P" })).statusCode).toBe(200);
    expect((await post("/enroll/request", { username: "p9x", display_name: "P" })).statusCode).toBe(429);
  });
});

// ───── approvals per PC ─────

describe("who can approve", () => {
  it("lets an approver decide only for their assigned PCs; admins decide for all", async () => {
    const mum = await onboard("mum", "approver", [mumPc.id]);

    const onMum = await approve(newRequest(mumPc.id), mum.key);
    expect(onMum.res!.statusCode).toBe(200);
    const decided = db.prepare("SELECT decided_by FROM requests WHERE device_id = ?").get(mumPc.id);
    expect(decided).toEqual({ decided_by: "MUM" });
    expect(events("request.decided")[0]).toMatchObject({ user: "mum" });

    // Dad's PC: Mum's passkey isn't offered, and a forced assertion is refused.
    const dadReq = newRequest(dadPc.id);
    const opts = await post(`/r/${dadReq}/options`, { decision: "approved", minutes: 15 });
    expect(opts.json().allowCredentials.map((c: { id: string }) => c.id)).toEqual([adminKey.id]);
    const forced = await post(`/r/${dadReq}/verify`, { decision: "approved", minutes: 15, response: mum.key.assert(opts.json()) });
    expect(forced.statusCode).toBe(403);
    expect(forced.json().error).toBe("not_allowed");

    expect((await approve(dadReq, adminKey)).res!.statusCode).toBe(200);
  });

  it("pins each PC's approvers and every admin in that PC's bundle", async () => {
    const mum = await onboard("mum", "approver", [mumPc.id]);
    const view = (await post("/enroll/list", { session: adminSession })).json();
    const bundle = (name: string) =>
      decodeBundle(view.admin.devices.find((d: { name: string }) => d.name === name).bundle).keys.map((k) => k.id).sort();
    expect(bundle("Mum's PC")).toEqual([adminKey.id, mum.key.id].sort());
    expect(bundle("Dad's PC")).toEqual([adminKey.id]);
    expect(decodeBundle(view.admin.new_pc.bundle).keys.map((k) => k.id)).toEqual([adminKey.id]);
  });

  it("refuses requests when a PC has no approvers at all", async () => {
    await onboard("second", "admin");
    // Disable every admin but leave the passkeys: nobody may approve.
    db.prepare("UPDATE users SET status = 'disabled'").run();
    const res = await post(`/r/${newRequest(mumPc.id)}/options`, { decision: "approved", minutes: 15 });
    expect(res.statusCode).toBe(409);
    expect(res.json().error).toBe("no_approvers");
  });
});

// ───── admin rules ─────

describe("admin rules", () => {
  it("keeps admin pages to admins", async () => {
    const mum = await onboard("mum", "approver", [mumPc.id]);
    const s = await signIn(mum.key);
    for (const path of ["/enroll/users/create", "/enroll/users/update", "/enroll/users/reset", "/enroll/users/delete", "/enroll/settings"]) {
      expect((await post(path, { session: s, id: userId("admin"), username: "zz", display_name: "z", invite_only: false })).statusCode).toBe(403);
    }
    // ...and an approver can't touch anyone else's passkeys.
    expect((await post("/enroll/remove", { session: s, id: adminKey.id })).statusCode).toBe(404);
    expect((await post("/enroll/rename", { session: s, id: adminKey.id, label: "x" })).statusCode).toBe(404);
  });

  it("never leaves the system without an active admin", async () => {
    const me = userId("admin");
    for (const body of [{ role: "approver" }, { status: "disabled" }, { status: "pending" }]) {
      const r = await post("/enroll/users/update", { session: adminSession, id: me, ...body });
      expect(r.statusCode).toBe(409);
      expect(r.json().error).toBe("last_admin");
    }
    expect((await post("/enroll/users/delete", { session: adminSession, id: me })).json().error).toBe("last_admin");
    expect((await post("/enroll/users/reset", { session: adminSession, id: me, remove_passkeys: true })).json().error).toBe("last_admin");
    expect((await post("/enroll/remove", { session: adminSession, id: adminKey.id })).json().error).toBe("last_passkey");

    // With a second admin, the first can step down (and loses admin pages at once).
    await onboard("second", "admin");
    const down = await post("/enroll/users/update", { session: adminSession, id: me, role: "approver" });
    expect(down.statusCode).toBe(200);
    expect(down.json().admin).toBeUndefined();
    expect((await post("/enroll/settings", { session: adminSession, invite_only: false })).statusCode).toBe(403);
  });

  it("ends a disabled user's sessions, and deletes users with their passkeys", async () => {
    const mum = await onboard("mum", "approver", [mumPc.id]);
    const s = await signIn(mum.key);
    await post("/enroll/users/update", { session: adminSession, id: mum.id, status: "disabled" });
    expect((await post("/enroll/list", { session: s })).statusCode).toBe(401);
    const ao = await post("/enroll/unlock-options");
    expect(ao.json().allowCredentials.map((c: { id: string }) => c.id)).toEqual([adminKey.id]);

    expect((await post("/enroll/users/delete", { session: adminSession, id: mum.id })).statusCode).toBe(200);
    expect(db.prepare("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?").get(mum.id)).toEqual({ n: 0 });
    expect(events("user.deleted")[0]).toMatchObject({ username: "mum", passkeys_removed: 1 });
  });

  it("validates usernames, roles and PCs", async () => {
    const bad = [
      { username: "a", display_name: "A" },
      { username: "has space", display_name: "A" },
      { username: "okname", display_name: "" },
      { username: "okname", display_name: "A", role: "root" },
      { username: "okname", display_name: "A", devices: ["dev_nope"] },
    ];
    for (const b of bad) expect((await post("/enroll/users/create", { session: adminSession, ...b })).statusCode).toBe(400);
    await post("/enroll/users/create", { session: adminSession, username: "okname", display_name: "A" });
    expect((await post("/enroll/users/create", { session: adminSession, username: "OKNAME", display_name: "B" })).statusCode).toBe(409);
  });

  it("gives each user their own WebAuthn user handle and excludes only their own passkeys", async () => {
    const created = await post("/enroll/users/create", { session: adminSession, username: "mum", display_name: "Mum" });
    const signin = await post("/enroll/totp", { username: "mum", code: code(created.json().setup.secret) });
    const opts = (await post("/enroll/options", { session: signin.json().session, label: "x" })).json();
    const adminOpts = (await post("/enroll/options", { session: adminSession, label: "y" })).json();
    expect(opts.user.id).not.toBe(adminOpts.user.id);
    expect(opts.user.name).toBe("mum");
    expect(opts.excludeCredentials).toEqual([]);
    expect(adminOpts.excludeCredentials.map((c: { id: string }) => c.id)).toEqual([adminKey.id]);
  });
});

// ───── PCs from the admin page ─────

describe("adding PCs from the admin page", () => {
  it("creates a PC with approvers and returns a one-time install code, never a secret", async () => {
    const mum = await onboard("mum", "approver");
    const res = await post("/enroll/devices/create", { session: adminSession, name: "Mum's laptop", approvers: [mum.id] });
    expect(res.statusCode).toBe(200);
    const { device: d, install } = res.json();
    expect(d.id).toMatch(/^dev_/);
    expect(JSON.stringify(res.json())).not.toMatch(/[0-9a-f]{64}/);
    expect(install.code).toMatch(/^([A-Z2-9]{5}-){3}[A-Z2-9]{5}$/);
    expect(install.expires_at).toBe(clock + 24 * 3600_000);
    expect(install.command).toBe(
      `& ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing '${ORIGIN}/agent/setup.ps1'))) -ServerUrl '${ORIGIN}' -Code '${install.code}'`,
    );
    expect(install.file_name).toBe("FamilyElevate-Install-Mums-laptop.cmd");
    expect(install.cmd_file).toContain("\r\n");
    expect(install.cmd_file).toContain(install.command);
    expect(install.cmd_file).toContain("rem Family Elevate installer for: Mums laptop");

    const view = (await post("/enroll/list", { session: adminSession })).json();
    const listed = view.admin.devices.find((x: { id: string }) => x.id === d.id);
    expect(listed.approvers).toEqual(["Admin", "MUM"]);
    expect(listed.install_expires_at).toBe(install.expires_at);
    expect(listed.installed_at).toBeNull();
    expect(JSON.stringify(view)).not.toContain(install.code);
    expect(events("device.added").find((e) => e.via === "web")).toMatchObject({ name: "Mum's laptop", via: "web", approvers: 1, by: "admin" });
  });

  it("validates names and approvers, and is admin only", async () => {
    expect((await post("/enroll/devices/create", { session: adminSession, name: "" })).statusCode).toBe(400);
    expect((await post("/enroll/devices/create", { session: adminSession, name: "X", approvers: [userId("admin")] })).statusCode).toBe(400);
    expect((await post("/enroll/devices/create", { session: adminSession, name: "X", approvers: ["usr_nope"] })).statusCode).toBe(400);
    const mum = await onboard("mum", "approver");
    const s = await signIn(mum.key);
    expect((await post("/enroll/devices/create", { session: s, name: "Sneaky" })).statusCode).toBe(403);
    expect((await post("/enroll/devices/revoke", { session: s, id: mumPc.id })).statusCode).toBe(403);
  });

  it("revokes a PC so its requests can't be decided", async () => {
    const id = newRequest(mumPc.id);
    const res = await post("/enroll/devices/revoke", { session: adminSession, id: mumPc.id });
    expect(res.statusCode).toBe(200);
    expect(res.json().admin.devices.map((d: { name: string }) => d.name)).toEqual(["Dad's PC"]);
    expect((await post(`/r/${id}/options`, { decision: "approved", minutes: 15 })).statusCode).toBe(409);
    expect((await post("/enroll/devices/revoke", { session: adminSession, id: mumPc.id })).statusCode).toBe(404);
  });
});

describe("CLI recovery", () => {
  it("lets a locked-out admin back in with a reset-user setup code", async () => {
    const { cliResetUser } = await import("../src/users.js");
    const setup = cliResetUser(db, "admin", true, clock);
    expect(db.prepare("SELECT COUNT(*) AS n FROM passkeys").get()).toEqual({ n: 0 });
    expect((await app.inject({ method: "GET", url: "/enroll" })).body).toContain('id="totp"');
    const signin = await post("/enroll/totp", { username: "admin", code: code(setup.secret) });
    const key = new SoftAuthenticator(RP_ID, ORIGIN);
    expect((await register(key, { session: signin.json().session }, "New phone")).statusCode).toBe(200);
    const view = (await post("/enroll/list", { session: await signIn(key) })).json();
    expect(view.me.role).toBe("admin");
  });
});

// ───── installing a PC with a one-time code ─────

describe("installing a PC with an install code", () => {
  async function newPc(name = "Gran's PC", approvers: string[] = []) {
    const res = await post("/enroll/devices/create", { session: adminSession, name, approvers });
    return res.json() as { device: { id: string; fingerprint: string }; install: { code: string; expires_at: number } };
  }
  const claim = (code: unknown) => app.inject({ method: "POST", url: "/agent/claim", payload: { code } });
  function signedGet(id: string, secret: string) {
    const url = "/api/requests/xxxxxxxxxxxxxxxxxxxxxx";
    const ts = String(Math.floor(clock / 1000));
    return app.inject({
      method: "GET",
      url,
      headers: { "x-device-id": id, "x-timestamp": ts, "x-signature": hmacHex(secret, stringToSign("GET", url, ts, sha256Hex(""))) },
    });
  }

  it("serves the generic setup script publicly", async () => {
    const res = await app.inject({ method: "GET", url: "/agent/setup.ps1" });
    expect(res.statusCode).toBe(200);
    expect(res.headers["content-type"]).toBe("text/plain; charset=utf-8");
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.body).toContain("/agent/claim");
  });

  it("trades the code once for a fresh secret, the PC's bundle and the agent files", async () => {
    const mum = await onboard("mum", "approver");
    const { device, install } = await newPc("Mum's laptop", [mum.id]);
    const res = await claim(install.code.toLowerCase().replace(/-/g, " "));
    expect(res.statusCode).toBe(200);
    const r = res.json();
    expect(r).toMatchObject({ server_url: ORIGIN, device_id: device.id, device_name: "Mum's laptop", fingerprint: device.fingerprint });
    expect(r.device_secret).toMatch(/^[0-9a-f]{64}$/);
    expect(decodeBundle(r.passkeys).keys.map((k) => k.id).sort()).toEqual([adminKey.id, mum.key.id].sort());
    expect(r.files.map((f: { name: string }) => f.name)).toEqual([...AGENT_FILES]);
    for (const f of r.files) expect(sha256Hex(Buffer.from(f.data, "base64"))).toBe(f.sha256);

    // The PC signs with the new secret.
    expect((await signedGet(device.id, r.device_secret)).statusCode).toBe(404);
    // Once only.
    expect((await claim(install.code)).statusCode).toBe(401);
    const view = (await post("/enroll/list", { session: adminSession })).json();
    const listed = view.admin.devices.find((x: { id: string }) => x.id === device.id);
    expect(listed.installed_at).toBe(Math.floor(clock / 1000));
    expect(listed.install_expires_at).toBeNull();
    expect(events("device.installed")[0]).toMatchObject({ code_by: "admin" });
    expect(JSON.stringify(db.prepare("SELECT * FROM audit_log").all())).not.toContain(r.device_secret);
  });

  it("refuses wrong, expired, replaced and revoked-PC codes with one answer", async () => {
    for (const bad of [undefined, 42, "", "nope", "AAAAA-AAAAA-AAAAA-AAAA0", "AAAAA-AAAAA-AAAAA-AAAAA"]) {
      const res = await claim(bad);
      expect(res.statusCode).toBe(401);
      expect(res.json()).toEqual({ error: "code_invalid" });
    }
    const a = await newPc("PC one");
    clock += 24 * 3600_000;
    expect((await claim(a.install.code)).statusCode).toBe(401);
    adminSession = await signIn(adminKey);

    const b = await newPc("PC two");
    const again = (await post("/enroll/devices/install-code", { session: adminSession, id: b.device.id })).json();
    expect((await claim(b.install.code)).statusCode).toBe(401);
    const c = await newPc("PC three");
    await post("/enroll/devices/revoke", { session: adminSession, id: c.device.id });
    expect((await claim(c.install.code)).statusCode).toBe(401);
    expect(events("device.install_failed").map((e) => e.reason)).toEqual(
      expect.arrayContaining(["malformed", "unknown", "expired", "revoked"]),
    );
    // The replacement still works.
    expect((await claim(again.install.code)).statusCode).toBe(200);
  });

  it("reinstalling replaces the old secret", async () => {
    const pc = (await post("/enroll/devices/install-code", { session: adminSession, id: mumPc.id })).json();
    expect(pc.device.name).toBe("Mum's PC");
    const r = (await claim(pc.install.code)).json();
    expect((await signedGet(mumPc.id, mumPc.secret)).statusCode).toBe(401);
    expect((await signedGet(mumPc.id, r.device_secret)).statusCode).toBe(404);
  });

  it("only admins make install codes", async () => {
    const mum = await onboard("mum", "approver");
    const s = await signIn(mum.key);
    expect((await post("/enroll/devices/install-code", { session: s, id: mumPc.id })).statusCode).toBe(403);
    expect((await post("/enroll/devices/install-code", { session: adminSession, id: "dev_nope" })).statusCode).toBe(404);
  });

  it("normalizes codes and builds a safe installer file", () => {
    expect(normalizeCode("abcde-fghjk mnpqr-stvwx")).toBe("ABCDEFGHJKMNPQRSTVWXYZ".slice(0, 0) + "ABCDEFGHJKMNPQRSTVWX");
    expect(normalizeCode("ABCDE-FGHJK-MNPQR-STVW")).toBeUndefined();
    const f = installerCmd(ORIGIN, "AAAAA-BBBBB-CCCCC-DDDDD", 'Bob & "Co" %PATH%\r\nrem x', clock);
    expect(f).toContain("rem Family Elevate installer for: Bob  Co PATHrem x");
    expect(f.split("\r\n").every((l) => !/[&|<>]/.test(l) || l.startsWith('"%PS%"') || l.includes(">nul"))).toBe(true);
  });
});

// ───── pending requests on the account page ─────

describe("pending requests on the account page", () => {
  const list = async (session: string) => (await post("/enroll/list", { session })).json().requests as { id: string; device: string }[];

  it("lists undecided requests each user may decide, and drops decided and expired ones", async () => {
    const mum = await onboard("mum", "approver", [mumPc.id]);
    const mumSession = await signIn(mum.key);
    const a = newRequest(mumPc.id);
    const b = newRequest(dadPc.id);

    const adminList = await list(adminSession);
    expect(adminList.map((r) => r.id).sort()).toEqual([a, b].sort());
    expect(adminList.find((r) => r.id === a)).toMatchObject({ device: "Mum's PC", windows_user: "PC\\kid", reason: "Install a game launcher", minutes: 15 });
    expect((await list(mumSession)).map((r) => r.id)).toEqual([a]);

    // The unlock response carries the list too.
    const ao = await post("/enroll/unlock-options");
    const unlocked = (await post("/enroll/unlock", { response: adminKey.assert(ao.json()) })).json();
    expect(unlocked.requests).toHaveLength(2);

    expect((await approve(a, adminKey)).res?.statusCode).toBe(200);
    expect((await list(adminSession)).map((r) => r.id)).toEqual([b]);
    expect(await list(mumSession)).toEqual([]);

    clock += 11 * 60_000;
    const fresh = await signIn(adminKey);
    expect(await list(fresh)).toEqual([]);
  });

  it("shows nothing to pending users or for revoked PCs", async () => {
    newRequest(mumPc.id);
    const mum = await onboard("mum", "approver", [mumPc.id]);
    const upd = await post("/enroll/users/update", { session: adminSession, id: mum.id, display_name: "MUM", role: "approver", status: "pending", devices: [mumPc.id] });
    expect(upd.statusCode).toBe(200);
    expect(await list(await signIn(mum.key))).toEqual([]);

    await post("/enroll/devices/revoke", { session: adminSession, id: mumPc.id });
    expect(await list(adminSession)).toEqual([]);
  });
});
