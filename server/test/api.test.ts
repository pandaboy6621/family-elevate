import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { decisionString, hexEqual, hmacHex, sha256Hex, signDecision, stringToSign } from "../src/crypto.js";
import { openDb, type DB } from "../src/db.js";
import { addDevice, revokeDevice } from "../src/devices.js";

let db: DB;
let app: FastifyInstance;
let clock: number;
let devA: { id: string; secret: string };
let devB: { id: string; secret: string };

const T0 = Date.UTC(2026, 11, 8, 12, 0, 0);

beforeEach(async () => {
  db = openDb(":memory:");
  clock = T0;
  app = buildApp({ db, nowMs: () => clock, webauthn: { rpID: "elevate.example.test", origin: "https://elevate.example.test" } });
  await app.ready();
  devA = addDevice(db, "Mum's PC", clock);
  devB = addDevice(db, "Dad's PC", clock);
});

afterEach(async () => {
  await app.close();
  db.close();
});

interface SignOpts {
  method: "GET" | "POST";
  url: string;
  body?: unknown;
  device?: { id: string; secret: string };
  ts?: number; // unix seconds
  tamper?: (h: Record<string, string>) => void;
}

function signed({ method, url, body, device = devA, ts, tamper }: SignOpts) {
  const raw = body === undefined ? "" : JSON.stringify(body);
  const timestamp = String(ts ?? Math.floor(clock / 1000));
  const headers: Record<string, string> = {
    "x-device-id": device.id,
    "x-timestamp": timestamp,
    "x-signature": hmacHex(device.secret, stringToSign(method, url, timestamp, sha256Hex(raw))),
  };
  if (raw) headers["content-type"] = "application/json";
  tamper?.(headers);
  return app.inject({ method, url, headers, payload: raw || undefined });
}

const goodBody = { windows_user: "PC\\alice", reason: "Install printer driver", requested_minutes: 30, agent_nonce: "0123456789abcdef0123456789abcdef" };

function auditEvents(): { event: string; device_id: string | null; request_id: string | null; detail: string | null }[] {
  return db.prepare("SELECT event, device_id, request_id, detail FROM audit_log ORDER BY id").all() as never;
}

describe("crypto", () => {
  it("compares hex in constant-time helper and rejects malformed input", () => {
    const a = "a".repeat(64);
    expect(hexEqual(a, a)).toBe(true);
    expect(hexEqual(a, "b".repeat(64))).toBe(false);
    expect(hexEqual(a, "a".repeat(63))).toBe(false);
    expect(hexEqual("Z".repeat(64), "Z".repeat(64))).toBe(false);
  });

  it("matches a fixed HMAC vector (pinned for the PowerShell agent)", () => {
    const secret = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const sts = stringToSign("post", "/api/requests", "1796731200", sha256Hex('{"a":1}'));
    expect(sts).toBe(
      "POST\n/api/requests\n1796731200\n015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862",
    );
    expect(hmacHex(secret, sts)).toBe("07de1eb6d0711434e36ac1985fd8f99f33617c208949e0b45140657615631045");
  });

  it("builds a stable decision string", () => {
    const d = {
      request_id: "r",
      device_id: "dev_x",
      decision: "approved" as const,
      minutes: 15,
      nonce: "n",
      decided_at: 1,
    };
    expect(decisionString(d)).toBe("v1|r|dev_x|approved|15|n|1");
    expect(signDecision("00".repeat(32), d)).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("healthz", () => {
  it("is open and uncached", async () => {
    const res = await app.inject({ method: "GET", url: "/healthz" });
    expect(res.statusCode).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
  });
});

describe("device auth", () => {
  it("accepts a correctly signed request", async () => {
    const res = await signed({ method: "POST", url: "/api/requests", body: goodBody });
    expect(res.statusCode).toBe(201);
  });

  it.each([
    ["missing headers", (h: Record<string, string>) => delete h["x-signature"], "missing_headers"],
    ["bad signature", (h: Record<string, string>) => (h["x-signature"] = "0".repeat(64)), "bad_signature"],
    ["malformed signature", (h: Record<string, string>) => (h["x-signature"] = "nope"), "bad_signature"],
    ["unknown device", (h: Record<string, string>) => (h["x-device-id"] = "dev_" + "A".repeat(22)), "unknown_device"],
    ["malformed device id", (h: Record<string, string>) => (h["x-device-id"] = "../etc"), "malformed_device_id"],
  ])("rejects %s with a generic 401 and audits it", async (_name, tamper, reason) => {
    const res = await signed({ method: "POST", url: "/api/requests", body: goodBody, tamper });
    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual({ error: "unauthorized" });
    const fails = auditEvents().filter((e) => e.event === "device.auth_failed");
    expect(fails).toHaveLength(1);
    expect(JSON.parse(fails[0]!.detail!).reason).toBe(reason);
  });

  it("rejects a body changed after signing", async () => {
    const raw = JSON.stringify(goodBody);
    const ts = String(Math.floor(clock / 1000));
    const sig = hmacHex(devA.secret, stringToSign("POST", "/api/requests", ts, sha256Hex(raw)));
    const res = await app.inject({
      method: "POST",
      url: "/api/requests",
      headers: { "x-device-id": devA.id, "x-timestamp": ts, "x-signature": sig, "content-type": "application/json" },
      payload: JSON.stringify({ ...goodBody, requested_minutes: 60 }),
    });
    expect(res.statusCode).toBe(401);
  });

  it("rejects a signature made with another device's secret", async () => {
    const res = await signed({
      method: "POST",
      url: "/api/requests",
      body: goodBody,
      device: { id: devA.id, secret: devB.secret },
    });
    expect(res.statusCode).toBe(401);
  });

  it("rejects clock skew over 5 minutes either way, accepts within", async () => {
    const now = Math.floor(clock / 1000);
    expect((await signed({ method: "POST", url: "/api/requests", body: goodBody, ts: now - 301 })).statusCode).toBe(401);
    expect((await signed({ method: "POST", url: "/api/requests", body: goodBody, ts: now + 301 })).statusCode).toBe(401);
    expect((await signed({ method: "POST", url: "/api/requests", body: goodBody, ts: now - 299 })).statusCode).toBe(201);
    const reasons = auditEvents()
      .filter((e) => e.event === "device.auth_failed")
      .map((e) => JSON.parse(e.detail!).reason);
    expect(reasons).toEqual(["clock_skew", "clock_skew"]);
  });

  it("rejects a replayed POST inside the skew window", async () => {
    const raw = JSON.stringify(goodBody);
    const ts = String(Math.floor(clock / 1000));
    const headers = {
      "x-device-id": devA.id,
      "x-timestamp": ts,
      "x-signature": hmacHex(devA.secret, stringToSign("POST", "/api/requests", ts, sha256Hex(raw))),
      "content-type": "application/json",
    };
    const send = () => app.inject({ method: "POST", url: "/api/requests", headers, payload: raw });
    expect((await send()).statusCode).toBe(201);
    clock += 60 * 1000;
    expect((await send()).statusCode).toBe(401);
    const fails = auditEvents().filter((e) => e.event === "device.auth_failed");
    expect(JSON.parse(fails[0]!.detail!).reason).toBe("replayed_signature");
    expect(db.prepare("SELECT COUNT(*) AS n FROM requests").get()).toEqual({ n: 1 });
  });

  it("rejects a revoked device", async () => {
    revokeDevice(db, devA.id, clock);
    const res = await signed({ method: "POST", url: "/api/requests", body: goodBody });
    expect(res.statusCode).toBe(401);
    expect(auditEvents().map((e) => e.event)).toContain("device.revoked");
  });

  it("signs the path including the query string", async () => {
    const created = (await signed({ method: "POST", url: "/api/requests", body: goodBody })).json();
    const url = `/api/requests/${created.id}?x=1`;
    const ts = String(Math.floor(clock / 1000));
    const sigWithoutQuery = hmacHex(devA.secret, stringToSign("GET", `/api/requests/${created.id}`, ts, sha256Hex("")));
    const res = await app.inject({
      method: "GET",
      url,
      headers: { "x-device-id": devA.id, "x-timestamp": ts, "x-signature": sigWithoutQuery },
    });
    expect(res.statusCode).toBe(401);
    expect((await signed({ method: "GET", url })).statusCode).toBe(200);
  });
});

describe("POST /api/requests", () => {
  it("creates a pending request that expires in 10 minutes", async () => {
    const res = await signed({ method: "POST", url: "/api/requests", body: goodBody });
    const body = res.json();
    expect(body.id).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(body.status).toBe("pending");
    expect(body.requested_minutes).toBe(30);
    expect(body.expires_at - body.created_at).toBe(600);
    expect(body.decision).toBeUndefined();
    const created = auditEvents().find((e) => e.event === "request.created")!;
    expect(created.device_id).toBe(devA.id);
    expect(created.request_id).toBe(body.id);
  });

  it("caps duration at 60 minutes and audits the cap", async () => {
    const res = await signed({ method: "POST", url: "/api/requests", body: { ...goodBody, requested_minutes: 240 } });
    expect(res.json().requested_minutes).toBe(60);
    expect(auditEvents().map((e) => e.event)).toContain("request.duration_capped");
  });

  it.each([
    ["short reason", { ...goodBody, reason: "pls" }],
    ["short reason, not once", { ...goodBody, reason: "pls", once: false }],
    ["once not a boolean", { ...goodBody, once: "yes" }],
    ["zero minutes", { ...goodBody, requested_minutes: 0 }],
    ["fractional minutes", { ...goodBody, requested_minutes: 1.5 }],
    ["string minutes", { ...goodBody, requested_minutes: "30" }],
    ["extra field", { ...goodBody, device_id: "dev_other" }],
    ["control char in user", { ...goodBody, windows_user: "a\nb" }],
    ["missing user", { reason: goodBody.reason, requested_minutes: 15 }],
    ["missing agent nonce", { windows_user: "PC\\alice", reason: goodBody.reason, requested_minutes: 15 }],
    ["short agent nonce", { ...goodBody, agent_nonce: "abc" }],
    ["uppercase agent nonce", { ...goodBody, agent_nonce: "0123456789ABCDEF0123456789ABCDEF" }],
  ])("rejects %s with 400", async (_name, body) => {
    const res = await signed({ method: "POST", url: "/api/requests", body });
    expect(res.statusCode).toBe(400);
    expect(res.json()).toEqual({ error: "invalid_request" });
  });

  it("accepts a one-action request from the UAC tile with no reason", async () => {
    const res = await signed({ method: "POST", url: "/api/requests", body: { ...goodBody, reason: "  ", requested_minutes: 15, once: true } });
    expect(res.statusCode).toBe(201);
    const row = db.prepare("SELECT reason, requested_minutes, once FROM requests WHERE id = ?").get(res.json().id);
    expect(row).toEqual({ reason: "", requested_minutes: 1, once: 1 });
    const page = await app.inject({ method: "GET", url: `/r/${res.json().id}` });
    expect(page.body).toContain("One action");
    expect(page.body).toContain("(no reason given)");
    expect(page.body).toContain('type="hidden" id="minutes" name="minutes" value="1"');
    expect(page.body).not.toContain("<select");
  });

  it("rejects invalid JSON with 400 (after auth)", async () => {
    const raw = "{not json";
    const ts = String(Math.floor(clock / 1000));
    const res = await app.inject({
      method: "POST",
      url: "/api/requests",
      headers: {
        "x-device-id": devA.id,
        "x-timestamp": ts,
        "x-signature": hmacHex(devA.secret, stringToSign("POST", "/api/requests", ts, sha256Hex(raw))),
        "content-type": "application/json",
      },
      payload: raw,
    });
    expect(res.statusCode).toBe(400);
  });

  it("allows at most 3 pending requests per device", async () => {
    for (let i = 0; i < 3; i++) {
      expect((await signed({ method: "POST", url: "/api/requests", body: goodBody })).statusCode).toBe(201);
      clock += 1000; // identical body + same second = identical signature = replay
    }
    const res = await signed({ method: "POST", url: "/api/requests", body: goodBody });
    expect(res.statusCode).toBe(429);
    expect(res.json().error).toBe("too_many_pending");
    // Another device is unaffected.
    expect((await signed({ method: "POST", url: "/api/requests", body: goodBody, device: devB })).statusCode).toBe(201);
  });

  it("allows at most 10 requests per device per hour", async () => {
    for (let i = 0; i < 10; i++) {
      expect((await signed({ method: "POST", url: "/api/requests", body: goodBody })).statusCode).toBe(201);
      clock += 5.5 * 60 * 1000; // older ones expire, so the 3-pending cap never bites
    }
    // 10 created at t=0..49.5 min; now t=55, so all 10 fall inside the last hour.
    const res = await signed({ method: "POST", url: "/api/requests", body: goodBody });
    expect(res.statusCode).toBe(429);
    expect(res.json().error).toBe("too_many_requests");
    clock += 6 * 60 * 1000; // first one now older than an hour
    expect((await signed({ method: "POST", url: "/api/requests", body: goodBody })).statusCode).toBe(201);
  });
});

describe("GET /api/requests/:id", () => {
  async function create(device = devA) {
    return (await signed({ method: "POST", url: "/api/requests", body: goodBody, device })).json();
  }

  it("returns the device's own request", async () => {
    const r = await create();
    const res = await signed({ method: "GET", url: `/api/requests/${r.id}` });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ id: r.id, status: "pending" });
  });

  it("hides another device's request behind the same 404 as an unknown id", async () => {
    const r = await create(devA);
    const other = await signed({ method: "GET", url: `/api/requests/${r.id}`, device: devB });
    const unknown = await signed({ method: "GET", url: `/api/requests/${"A".repeat(22)}`, device: devB });
    expect(other.statusCode).toBe(404);
    expect(other.body).toBe(unknown.body);
  });

  it("404s malformed ids", async () => {
    expect((await signed({ method: "GET", url: "/api/requests/short" })).statusCode).toBe(404);
  });

  it("reports expired after 10 minutes and audits the expiry once", async () => {
    const r = await create();
    clock += 10 * 60 * 1000;
    const res = await signed({ method: "GET", url: `/api/requests/${r.id}` });
    expect(res.json().status).toBe("expired");
    await signed({ method: "GET", url: `/api/requests/${r.id}` });
    expect(auditEvents().filter((e) => e.event === "request.expired")).toHaveLength(1);
  });

  it("includes the signed decision once decided, verifiable with the device secret", async () => {
    const r = await create();
    // Step 2 will write decisions through WebAuthn; simulate the stored result here.
    const d = {
      request_id: r.id,
      device_id: devA.id,
      decision: "approved" as const,
      minutes: 15,
      nonce: "ab".repeat(16),
      decided_at: Math.floor(clock / 1000),
    };
    db.prepare(
      "UPDATE requests SET status='approved', decided_at=?, decided_minutes=?, decision_nonce=?, decision_sig=? WHERE id=?",
    ).run(d.decided_at, d.minutes, d.nonce, signDecision(devA.secret, d), r.id);

    const body = (await signed({ method: "GET", url: `/api/requests/${r.id}` })).json();
    expect(body.status).toBe("approved");
    expect(body.decision).toMatchObject({ decision: "approved", minutes: 15, nonce: d.nonce });
    expect(body.decision.sig).toBe(signDecision(devA.secret, d));
    expect(body.decision.sig).not.toBe(signDecision(devB.secret, d));
    expect(body.decision.sig).not.toBe(signDecision(devA.secret, { ...d, decision: "denied" as never }));
  });
});

describe("audit log", () => {
  it("is append-only", async () => {
    await signed({ method: "POST", url: "/api/requests", body: goodBody });
    expect(() => db.prepare("UPDATE audit_log SET event='x'").run()).toThrow(/append-only/);
    expect(() => db.prepare("DELETE FROM audit_log").run()).toThrow(/append-only/);
  });

  it("never stores device secrets or signatures", async () => {
    await signed({ method: "POST", url: "/api/requests", body: goodBody });
    await signed({ method: "POST", url: "/api/requests", body: goodBody, tamper: (h) => (h["x-signature"] = "f".repeat(64)) });
    const dump = JSON.stringify(db.prepare("SELECT * FROM audit_log").all());
    expect(dump).not.toContain(devA.secret);
    expect(dump).not.toContain("f".repeat(64));
  });
});
