import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { decisionString, hmacHex, sha256Hex, stringToSign } from "../src/crypto.js";
import { openDb, type DB } from "../src/db.js";
import { addDevice, revokeDevice } from "../src/devices.js";
import { createRequest } from "../src/requests.js";
import { createEnrollToken, listPasskeys, removePasskey } from "../src/webauthn.js";
import { SoftAuthenticator } from "./softAuthenticator.js";

const RP_ID = "elevate.example.test";
const ORIGIN = `https://${RP_ID}`;
const ENV_TOKEN = "env-token-0123456789abcdefghijklmnopqrstuvwxyz";
const T0 = Date.UTC(2026, 11, 8, 12, 0, 0);

let db: DB;
let app: FastifyInstance;
let clock: number;
let devA: { id: string; secret: string };
let devB: { id: string; secret: string };
let phone: SoftAuthenticator;

beforeEach(async () => {
  db = openDb(":memory:");
  clock = T0;
  app = buildApp({ db, nowMs: () => clock, webauthn: { rpID: RP_ID, origin: ORIGIN, enrollToken: ENV_TOKEN } });
  await app.ready();
  devA = addDevice(db, "Mum's PC", clock);
  devB = addDevice(db, "Dad's PC", clock);
  phone = new SoftAuthenticator(RP_ID, ORIGIN);
});

afterEach(async () => {
  await app.close();
  db.close();
});

// ───── helpers ─────

function post(url: string, body: unknown = {}, origin: string | null = ORIGIN) {
  return app.inject({
    method: "POST",
    url,
    headers: { "content-type": "application/json", ...(origin ? { origin } : {}) },
    payload: JSON.stringify(body),
  });
}

async function enroll(auth: SoftAuthenticator, creds: { token?: string; session?: string }, label = "iPhone") {
  const opts = await post("/enroll/options", { ...creds, label });
  if (opts.statusCode !== 200) return opts;
  return post("/enroll/verify", { response: auth.register(opts.json()) });
}

function newRequest(deviceId = devA.id, minutes = 30) {
  const r = createRequest(db, clock, deviceId, { windows_user: "PC\\alice", reason: "Install printer driver", requested_minutes: minutes, agent_nonce: "e".repeat(32) }, "10.0.0.5");
  if (!r.ok) throw new Error(r.error);
  return r.request.id;
}

async function getOptions(id: string, decision: string, minutes: number) {
  return post(`/r/${id}/options`, { decision, minutes });
}

async function decide(id: string, decision: "approved" | "denied", minutes: number, auth = phone) {
  const opts = await getOptions(id, decision, minutes);
  expect(opts.statusCode).toBe(200);
  const response = auth.assert(opts.json());
  return { res: await post(`/r/${id}/verify`, { decision, minutes, response }), response };
}

function deviceGet(id: string, device = devA) {
  const url = `/api/requests/${id}`;
  const ts = String(Math.floor(clock / 1000));
  return app.inject({
    method: "GET",
    url,
    headers: {
      "x-device-id": device.id,
      "x-timestamp": ts,
      "x-signature": hmacHex(device.secret, stringToSign("GET", url, ts, sha256Hex(""))),
    },
  });
}

/** Unlock the passkeys page with an existing passkey; returns the whole response body. */
async function unlock(auth: SoftAuthenticator = phone) {
  const ao = await post("/enroll/unlock-options");
  const res = await post("/enroll/unlock", { response: auth.assert(ao.json()) });
  expect(res.statusCode).toBe(200);
  return res.json() as {
    session: string;
    expires_at: number;
    passkeys: { id: string; label: string; current: boolean; last_used_at: number | null }[];
    bundle: string;
    fingerprint: string;
  };
}

function status(id: string) {
  return (db.prepare("SELECT status FROM requests WHERE id = ?").get(id) as { status: string }).status;
}

function events(name: string) {
  return (db.prepare("SELECT detail FROM audit_log WHERE event = ? ORDER BY id").all(name) as { detail: string }[]).map(
    (r) => JSON.parse(r.detail ?? "{}"),
  );
}

// ───── enrollment ─────

describe("enrollment", () => {
  it("shows the token form while no passkey exists, with a strict CSP", async () => {
    const res = await app.inject({ method: "GET", url: "/enroll" });
    expect(res.statusCode).toBe(200);
    expect(res.body).toContain('id="token"');
    expect(res.body).toContain("Enrollment token");
    expect(res.headers["content-security-policy"]).toContain("script-src 'self'");
    expect(res.headers["content-security-policy"]).toContain("default-src 'none'");
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.headers["referrer-policy"]).toBe("no-referrer");
    expect(res.body).not.toMatch(/<script>(?!<\/script>)/); // no inline script
  });

  it("registers the first passkey with the env token, once", async () => {
    const res = await enroll(phone, { token: ENV_TOKEN });
    expect(res.statusCode).toBe(200);
    expect(listPasskeys(db)).toHaveLength(1);
    expect(events("passkey.added")[0]).toMatchObject({ label: "iPhone", via: "env" });

    // Even with every passkey removed, the same env token never works again.
    removePasskey(db, phone.id, clock);
    const again = await enroll(new SoftAuthenticator(RP_ID, ORIGIN), { token: ENV_TOKEN });
    expect(again.statusCode).toBe(403);
  });

  it("asks for registration with UV required, platform attachment and existing credentials excluded", async () => {
    await enroll(phone, { token: ENV_TOKEN });
    const { session } = await unlock();
    const opts = (await post("/enroll/options", { session, label: "Mac" })).json();
    expect(opts.authenticatorSelection).toMatchObject({
      userVerification: "required",
      authenticatorAttachment: "platform",
      residentKey: "preferred",
    });
    expect(opts.excludeCredentials.map((c: { id: string }) => c.id)).toEqual([phone.id]);
    expect(opts.rp.id).toBe(RP_ID);
  });

  it("rejects a wrong token and audits it", async () => {
    const res = await enroll(phone, { token: "x".repeat(40) });
    expect(res.statusCode).toBe(403);
    expect(listPasskeys(db)).toHaveLength(0);
    expect(events("enroll.rejected")[0]).toMatchObject({ reason: "token_invalid" });
  });

  it("accepts a CLI token once, and only within 30 minutes", async () => {
    const { token } = createEnrollToken(db, clock);
    clock += 31 * 60 * 1000;
    expect((await enroll(phone, { token })).statusCode).toBe(403);

    const fresh = createEnrollToken(db, clock).token;
    expect((await enroll(phone, { token: fresh })).statusCode).toBe(200);
    removePasskey(db, phone.id, clock);
    expect((await enroll(new SoftAuthenticator(RP_ID, ORIGIN), { token: fresh })).statusCode).toBe(403);
  });

  it("refuses any token once a passkey exists", async () => {
    await enroll(phone, { token: ENV_TOKEN });
    const { token } = createEnrollToken(db, clock);
    const res = await enroll(new SoftAuthenticator(RP_ID, ORIGIN), { token }, "Mac");
    expect(res.statusCode).toBe(403);
    expect(res.json().error).toBe("passkey_required");
    expect(listPasskeys(db)).toHaveLength(1);
  });

  it("adds a second passkey from an unlocked session", async () => {
    await enroll(phone, { token: ENV_TOKEN });
    const { session } = await unlock();
    expect((await enroll(new SoftAuthenticator(RP_ID, ORIGIN), { session }, "Mac")).statusCode).toBe(200);
    expect(listPasskeys(db).map((p) => p.label)).toEqual(["iPhone", "Mac"]);
    expect(events("passkeys.unlocked")[0]).toMatchObject({ by: "iPhone" });
    expect(events("passkey.added")[1]).toMatchObject({ label: "Mac", via: "passkey", user: "admin" });
  });

  it("refuses a registration without user verification (Face ID / Touch ID)", async () => {
    const noUv = new SoftAuthenticator(RP_ID, ORIGIN, { uv: false });
    const res = await enroll(noUv, { token: ENV_TOKEN });
    expect(res.statusCode).toBe(400);
    expect(listPasskeys(db)).toHaveLength(0);
  });

  it("refuses a registration made for another origin", async () => {
    const opts = await post("/enroll/options", { token: ENV_TOKEN, label: "x" });
    const res = await post("/enroll/verify", { response: phone.register(opts.json(), { origin: "https://evil.test" }) });
    expect(res.statusCode).toBe(400);
    expect(listPasskeys(db)).toHaveLength(0);
  });

  it("refuses cross-site posts by Origin header", async () => {
    expect((await post("/enroll/options", { token: ENV_TOKEN, label: "x" }, "https://evil.test")).statusCode).toBe(403);
  });
});

// ───── passkeys page ─────

describe("passkeys page", () => {
  beforeEach(async () => {
    await enroll(phone, { token: ENV_TOKEN });
  });

  it("shows only an Unlock button until a passkey confirms, with no inline script", async () => {
    const res = await app.inject({ method: "GET", url: "/enroll" });
    expect(res.body).toContain('id="unlock"');
    expect(res.body).toContain("Sign in with passkey");
    expect(res.body).not.toContain('id="token"');
    expect(res.body).not.toContain("iPhone"); // labels only after unlocking
    expect(res.body).not.toMatch(/<script>(?!<\/script>)/);
    expect(res.headers["cache-control"]).toBe("no-store");
  });

  it("unlocks with a verified passkey and lists passkeys with the PC bundle", async () => {
    const u = await unlock();
    expect(u.session).toMatch(/^[0-9a-f]{64}$/);
    expect(u.expires_at).toBe(clock + 5 * 60 * 1000);
    expect(u.passkeys).toEqual([expect.objectContaining({ id: phone.id, label: "iPhone", current: true, last_used_at: clock / 1000 })]);
    const admin = (u as unknown as { admin: { new_pc: { bundle: string; fingerprint: string } } }).admin;
    expect(admin.new_pc.bundle).toMatch(/^FEPK1\./);
    expect(admin.new_pc.fingerprint).toMatch(/^[0-9a-f]{16}$/);
    // The token is stored hashed only.
    const stored = db.prepare("SELECT token_hash FROM manage_sessions").all() as { token_hash: string }[];
    expect(stored.map((r) => r.token_hash)).not.toContain(u.session);
  });

  it("refuses to unlock without user verification, with an unknown passkey or a reused challenge", async () => {
    const noUv = new SoftAuthenticator(RP_ID, ORIGIN, { uv: false }).impersonate(phone.id);
    let ao = await post("/enroll/unlock-options");
    expect((await post("/enroll/unlock", { response: noUv.assert(ao.json()) })).statusCode).toBe(400);

    ao = await post("/enroll/unlock-options");
    const stranger = new SoftAuthenticator(RP_ID, ORIGIN);
    expect((await post("/enroll/unlock", { response: stranger.assert(ao.json()) })).statusCode).toBe(400);

    ao = await post("/enroll/unlock-options");
    const resp = phone.assert(ao.json());
    expect((await post("/enroll/unlock", { response: resp })).statusCode).toBe(200);
    expect((await post("/enroll/unlock", { response: resp })).statusCode).toBe(400);
  });

  it("refuses every action without a valid session", async () => {
    for (const body of [{}, { session: "0".repeat(64) }, { session: 42 }]) {
      expect((await post("/enroll/list", body)).statusCode).toBe(401);
      expect((await post("/enroll/rename", { ...body, id: phone.id, label: "x" })).statusCode).toBe(401);
      expect((await post("/enroll/remove", { ...body, id: phone.id })).statusCode).toBe(401);
      // No session and no token: told a passkey is needed.
      expect((await post("/enroll/options", { ...body, label: "x" })).statusCode).toBe("session" in body ? 401 : 403);
    }
    expect(listPasskeys(db)).toHaveLength(1);
  });

  it("ends the session after 5 minutes", async () => {
    const { session } = await unlock();
    clock += 5 * 60 * 1000 - 1;
    expect((await post("/enroll/list", { session })).statusCode).toBe(200);
    clock += 1;
    expect((await post("/enroll/list", { session })).statusCode).toBe(401);
    expect((await post("/enroll/options", { session, label: "Late" })).statusCode).toBe(401);
  });

  it("refuses a registration whose session expired between options and verify", async () => {
    const { session } = await unlock();
    const opts = await post("/enroll/options", { session, label: "Slow" });
    clock += 5 * 60 * 1000;
    const res = await post("/enroll/verify", { response: new SoftAuthenticator(RP_ID, ORIGIN).register(opts.json()) });
    expect(res.statusCode).toBe(400); // the 2-minute challenge has gone too
    expect(listPasskeys(db)).toHaveLength(1);
  });

  it("renames a passkey and rejects bad names", async () => {
    const { session } = await unlock();
    const res = await post("/enroll/rename", { session, id: phone.id, label: "  Apple Passwords " });
    expect(res.statusCode).toBe(200);
    expect(res.json().passkeys[0].label).toBe("Apple Passwords");
    expect(events("passkey.renamed")[0]).toMatchObject({ from: "iPhone", to: "Apple Passwords", by: "admin" });
    for (const label of ["", "x".repeat(51), "a\u0007b", 5]) {
      expect((await post("/enroll/rename", { session, id: phone.id, label })).statusCode).toBe(400);
    }
    expect((await post("/enroll/rename", { session, id: "nope", label: "x" })).statusCode).toBe(404);
  });

  it("removes another passkey, but never the last one", async () => {
    const { session } = await unlock();
    const mac = new SoftAuthenticator(RP_ID, ORIGIN);
    await enroll(mac, { session }, "Mac");

    const res = await post("/enroll/remove", { session, id: mac.id });
    expect(res.statusCode).toBe(200);
    expect(res.json().passkeys.map((p: { label: string }) => p.label)).toEqual(["iPhone"]);
    expect(events("passkey.removed")[0]).toMatchObject({ label: "Mac", via: "web", by: "admin" });

    const last = await post("/enroll/remove", { session, id: phone.id });
    expect(last.statusCode).toBe(409);
    expect(last.json().error).toBe("last_passkey");
    expect(listPasskeys(db)).toHaveLength(1);
  });

  it("ends the session when the passkey that opened it is removed", async () => {
    const mac = new SoftAuthenticator(RP_ID, ORIGIN);
    await enroll(mac, { session: (await unlock()).session }, "Mac");
    const viaMac = await unlock(mac);
    const fromPhone = await unlock();

    // Removing the phone from the Mac's session leaves the phone's own session dead.
    expect((await post("/enroll/remove", { session: viaMac.session, id: phone.id })).statusCode).toBe(200);
    expect((await post("/enroll/list", { session: fromPhone.session })).statusCode).toBe(401);
    expect((await post("/enroll/options", { session: fromPhone.session, label: "x" })).statusCode).toBe(401);

    // Removing the passkey you unlocked with ends your own session.
    const third = new SoftAuthenticator(RP_ID, ORIGIN);
    await enroll(third, { session: viaMac.session }, "Key");
    const r = await post("/enroll/remove", { session: viaMac.session, id: mac.id });
    expect(r.json()).toEqual({ ended: true });
    expect((await post("/enroll/list", { session: viaMac.session })).statusCode).toBe(401);
  });

  it("CLI removal also ends that passkey's sessions", async () => {
    const mac = new SoftAuthenticator(RP_ID, ORIGIN);
    await enroll(mac, { session: (await unlock()).session }, "Mac");
    const { session } = await unlock(mac);
    removePasskey(db, mac.id, clock);
    expect((await post("/enroll/list", { session })).statusCode).toBe(401);
  });

  it("refuses cross-site posts to the passkey actions", async () => {
    const { session } = await unlock();
    expect((await post("/enroll/remove", { session, id: phone.id }, "https://evil.test")).statusCode).toBe(403);
    expect((await post("/enroll/unlock-options", {}, "https://evil.test")).statusCode).toBe(403);
  });
});

// ───── approval ─────

describe("approval", () => {
  beforeEach(async () => {
    expect((await enroll(phone, { token: ENV_TOKEN })).statusCode).toBe(200);
  });

  it("approves with a verified passkey; the device gets a decision signed with its secret", async () => {
    const id = newRequest();
    const { res } = await decide(id, "approved", 15);
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ status: "approved", minutes: 15 });

    const view = (await deviceGet(id)).json();
    expect(view.status).toBe("approved");
    const d = view.decision;
    const expected = hmacHex(
      devA.secret,
      decisionString({ request_id: id, device_id: devA.id, decision: "approved", minutes: 15, nonce: d.nonce, decided_at: d.decided_at }),
    );
    expect(d.sig).toBe(expected);
    expect(d.decided_at).toBe(Math.floor(clock / 1000));
    expect(events("request.decided")[0]).toMatchObject({ decision: "approved", minutes: 15, passkey: "iPhone" });
  });

  it("denies with minutes 0", async () => {
    const id = newRequest();
    const { res } = await decide(id, "denied", 0);
    expect(res.json()).toEqual({ status: "denied", minutes: 0 });
    expect((await deviceGet(id)).json().decision).toMatchObject({ decision: "denied", minutes: 0 });
  });

  it("puts the decision inside the challenge the passkey signs", async () => {
    const id = newRequest();
    const a = (await getOptions(id, "approved", 15)).json();
    const d = (await getOptions(id, "denied", 0)).json();
    const a60 = (await getOptions(id, "approved", 60)).json();
    expect(new Set([a.challenge, d.challenge, a60.challenge]).size).toBe(3);
    expect(a.userVerification).toBe("required");
    expect(a.rpId).toBe(RP_ID);
  });

  it("rejects a replayed assertion", async () => {
    const id = newRequest();
    const { response } = await decide(id, "denied", 0);
    expect(status(id)).toBe("denied");

    const again = await post(`/r/${id}/verify`, { decision: "denied", minutes: 0, response });
    expect(again.statusCode).toBe(400);
    expect(again.json().error).toBe("challenge_invalid");

    // Nor can it be used on a different, still-pending request.
    const id2 = newRequest();
    const other = await post(`/r/${id2}/verify`, { decision: "denied", minutes: 0, response });
    expect(other.statusCode).toBe(400);
    expect(status(id2)).toBe("pending");
  });

  it("rejects an approve assertion submitted as a deny (and vice versa)", async () => {
    const id = newRequest();
    const approveResp = phone.assert((await getOptions(id, "approved", 15)).json());
    const swapped = await post(`/r/${id}/verify`, { decision: "denied", minutes: 0, response: approveResp });
    expect(swapped.statusCode).toBe(400);
    expect(swapped.json().error).toBe("challenge_mismatch");
    expect(status(id)).toBe("pending");

    const denyResp = phone.assert((await getOptions(id, "denied", 0)).json());
    const swapped2 = await post(`/r/${id}/verify`, { decision: "approved", minutes: 15, response: denyResp });
    expect(swapped2.statusCode).toBe(400);
    expect(status(id)).toBe("pending");
    expect(events("assertion.failed").map((e) => e.reason)).toEqual(["challenge_mismatch", "challenge_mismatch"]);
  });

  it("rejects an assertion for 15 minutes submitted as 60", async () => {
    const id = newRequest();
    const resp = phone.assert((await getOptions(id, "approved", 15)).json());
    const res = await post(`/r/${id}/verify`, { decision: "approved", minutes: 60, response: resp });
    expect(res.statusCode).toBe(400);
    expect(status(id)).toBe("pending");
  });

  it("rejects an assertion for one request used on another", async () => {
    const a = newRequest();
    const b = newRequest();
    const resp = phone.assert((await getOptions(a, "approved", 15)).json());
    const res = await post(`/r/${b}/verify`, { decision: "approved", minutes: 15, response: resp });
    expect(res.statusCode).toBe(400);
    expect(res.json().error).toBe("challenge_mismatch");
    expect([status(a), status(b)]).toEqual(["pending", "pending"]);
  });

  it("refuses to decide an expired request, even with a challenge issued before expiry", async () => {
    const id = newRequest();
    clock += 9 * 60 * 1000;
    const resp = phone.assert((await getOptions(id, "approved", 15)).json());
    clock += 61 * 1000; // request now 10:01 old; challenge only 61 s old
    const res = await post(`/r/${id}/verify`, { decision: "approved", minutes: 15, response: resp });
    expect(res.statusCode).toBe(409);
    expect(res.json().error).toBe("request_expired");
    expect(status(id)).toBe("expired");
    expect((await getOptions(id, "approved", 15)).statusCode).toBe(409);
  });

  it("rejects a challenge older than 2 minutes", async () => {
    const id = newRequest();
    const resp = phone.assert((await getOptions(id, "approved", 15)).json());
    clock += 121 * 1000;
    const res = await post(`/r/${id}/verify`, { decision: "approved", minutes: 15, response: resp });
    expect(res.json().error).toBe("challenge_invalid");
    expect(status(id)).toBe("pending");
  });

  it("refuses a second decision on a decided request", async () => {
    const id = newRequest();
    await decide(id, "approved", 15);
    expect((await getOptions(id, "denied", 0)).json().error).toBe("request_approved");
  });

  it("keeps decisions per device: another device can't read it, and its secret doesn't validate the signature", async () => {
    const id = newRequest(devA.id);
    await decide(id, "approved", 15);
    expect((await deviceGet(id, devB)).statusCode).toBe(404);
    const d = (await deviceGet(id, devA)).json().decision;
    const asB = hmacHex(
      devB.secret,
      decisionString({ request_id: id, device_id: devB.id, decision: "approved", minutes: 15, nonce: d.nonce, decided_at: d.decided_at }),
    );
    expect(d.sig).not.toBe(asB);
  });

  it("refuses to decide for a revoked device", async () => {
    const id = newRequest(devA.id);
    revokeDevice(db, devA.id, clock);
    expect((await getOptions(id, "approved", 15)).json().error).toBe("device_revoked");
  });

  it("refuses an assertion without user verification", async () => {
    const id = newRequest();
    const opts = (await getOptions(id, "approved", 15)).json();
    // Same key pair as the registered phone, but UV flag cleared.
    phone.opts.uv = false;
    const res = await post(`/r/${id}/verify`, { decision: "approved", minutes: 15, response: phone.assert(opts) });
    expect(res.statusCode).toBe(400);
    expect(status(id)).toBe("pending");
  });

  it("refuses an unregistered passkey and a wrong origin", async () => {
    const id = newRequest();
    const stranger = new SoftAuthenticator(RP_ID, ORIGIN);
    const r1 = await post(`/r/${id}/verify`, { decision: "approved", minutes: 15, response: stranger.assert((await getOptions(id, "approved", 15)).json()) });
    expect(r1.json().error).toBe("unknown_credential");
    const r2 = await post(`/r/${id}/verify`, {
      decision: "approved",
      minutes: 15,
      response: phone.assert((await getOptions(id, "approved", 15)).json(), { origin: "https://evil.test" }),
    });
    expect(r2.statusCode).toBe(400);
    expect(status(id)).toBe("pending");
  });

  it("rejects a counter that goes backwards", async () => {
    const counting = new SoftAuthenticator(RP_ID, ORIGIN, { countUp: true });
    const { session } = await unlock();
    await enroll(counting, { session }, "Key");

    const id = newRequest();
    const first = await decide(id, "denied", 0, counting); // counter 1
    expect(first.res.statusCode).toBe(200);
    counting.counter = 0; // next assert sends 1 again: not greater than stored 1
    const id2 = newRequest();
    const second = await decide(id2, "denied", 0, counting);
    expect(second.res.statusCode).toBe(400);
    expect(status(id2)).toBe("pending");
  });

  it("validates minutes and decision values", async () => {
    const id = newRequest();
    expect((await getOptions(id, "approved", 61)).json().error).toBe("invalid_minutes");
    expect((await getOptions(id, "approved", 0)).json().error).toBe("invalid_minutes");
    expect((await getOptions(id, "maybe", 15)).json().error).toBe("invalid_decision");
  });

  it("limits open challenges per request", async () => {
    const id = newRequest();
    for (let i = 0; i < 10; i++) expect((await getOptions(id, "denied", 0)).statusCode).toBe(200);
    expect((await getOptions(id, "denied", 0)).statusCode).toBe(429);
  });
});

// ───── page ─────

describe("approval page", () => {
  it("escapes request text and ships no inline script", async () => {
    const r = createRequest(db, clock, devA.id, {
      windows_user: 'PC\\<b>eve</b>',
      reason: '<script>alert(1)</script> "quoted"',
      requested_minutes: 20,
      agent_nonce: "f".repeat(32),
    }, "ip");
    if (!r.ok) throw new Error();
    const res = await app.inject({ method: "GET", url: `/r/${r.request.id}` });
    expect(res.statusCode).toBe(200);
    expect(res.body).not.toContain("<script>alert");
    expect(res.body).toContain("&lt;script&gt;alert(1)&lt;/script&gt; &quot;quoted&quot;");
    expect(res.body).toContain("&lt;b&gt;eve&lt;/b&gt;");
    expect(res.body).toContain('<option value="20" selected>');
    expect(res.headers["content-security-policy"]).toContain("frame-ancestors 'none'");
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.headers["referrer-policy"]).toBe("no-referrer");
  });

  it("is read-only once decided or expired", async () => {
    await enroll(phone, { token: ENV_TOKEN });
    const id = newRequest();
    await decide(id, "approved", 15);
    const decided = await app.inject({ method: "GET", url: `/r/${id}` });
    expect(decided.body).toContain("Approved for 15 minutes");
    expect(decided.body).not.toContain('id="decide"');

    const id2 = newRequest();
    clock += 11 * 60 * 1000;
    const expired = await app.inject({ method: "GET", url: `/r/${id2}` });
    expect(expired.body).toContain("Expired");
    expect(expired.body).not.toContain('id="decide"');
  });

  it("404s unknown requests", async () => {
    expect((await app.inject({ method: "GET", url: `/r/${"A".repeat(22)}` })).statusCode).toBe(404);
    expect((await app.inject({ method: "GET", url: "/r/../../etc" })).statusCode).toBe(404);
  });

  it("serves the static assets", async () => {
    for (const f of ["webauthn.js", "common.js", "approve.js", "enroll.js", "style.css"]) {
      expect((await app.inject({ method: "GET", url: `/static/${f}` })).statusCode).toBe(200);
    }
    expect((await app.inject({ method: "GET", url: "/static/constructor" })).statusCode).toBe(404);
  });
});
