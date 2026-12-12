import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { hmacHex, newNonce, sha256Hex, signDecision, stringToSign } from "../src/crypto.js";
import { openDb, type DB, type DeviceRow, type RequestRow } from "../src/db.js";
import { addDevice } from "../src/devices.js";
import { buildNtfyMessage, NtfyNotifier, ntfyConfigFromEnv, ntfySafe } from "../src/ntfy.js";
import { checkOverdueReports, DECISION_PICKUP_SECONDS, REPORT_GRACE_SECONDS } from "../src/reports.js";
import { createRequest, expireStale } from "../src/requests.js";
import { SoftAuthenticator } from "./softAuthenticator.js";

const RP_ID = "elevate.example.test";
const ORIGIN = `https://${RP_ID}`;
const NTFY = "https://ntfy.example.test";
const TOKEN = "tk_SECRETntfytoken0123456789abcd";
const ENV_TOKEN = "env-token-0123456789abcdefghijklmnopqrstuvwxyz";
const T0 = Date.UTC(2026, 11, 9, 9, 0, 0);

interface Call {
  url: string;
  headers: Record<string, string>;
  body: any; // eslint-disable-line @typescript-eslint/no-explicit-any
}

describe("ntfy config", () => {
  it("is off when NTFY_URL is unset", () => {
    expect(ntfyConfigFromEnv({})).toEqual({});
  });

  it("defaults the topic and strips a trailing slash", () => {
    expect(ntfyConfigFromEnv({ NTFY_URL: "https://ntfy.local.example.net/", NTFY_TOKEN: TOKEN })).toEqual({
      config: { url: "https://ntfy.local.example.net", topic: "elevate", token: TOKEN },
    });
  });

  it("keeps a sub-path and a custom topic; token optional", () => {
    expect(ntfyConfigFromEnv({ NTFY_URL: "https://example.net/ntfy", NTFY_TOPIC: "family_elevate-1" })).toEqual({
      config: { url: "https://example.net/ntfy", topic: "family_elevate-1" },
    });
  });

  it("allows http only for localhost", () => {
    expect(ntfyConfigFromEnv({ NTFY_URL: "http://localhost:8080" }).config?.url).toBe("http://localhost:8080");
    expect(ntfyConfigFromEnv({ NTFY_URL: "http://ntfy.lan" }).error).toMatch(/https/);
  });

  it.each([
    [{ NTFY_URL: "not a url" }, /valid URL/],
    [{ NTFY_URL: "ftp://ntfy.example.net" }, /https/],
    [{ NTFY_URL: "https://user:pw@ntfy.example.net" }, /user name/],
    [{ NTFY_URL: "https://ntfy.example.net/?auth=x" }, /query/],
    [{ NTFY_URL: NTFY, NTFY_TOPIC: "bad topic" }, /NTFY_TOPIC/],
    [{ NTFY_URL: NTFY, NTFY_TOPIC: "a/b" }, /NTFY_TOPIC/],
    [{ NTFY_URL: NTFY, NTFY_TOKEN: "tk_abc\r\nX-Evil: 1" }, /NTFY_TOKEN/],
    [{ NTFY_TOKEN: TOKEN }, /NTFY_URL is not/],
  ])("rejects %j", (env, msg) => {
    const r = ntfyConfigFromEnv(env);
    expect(r.config).toBeUndefined();
    expect(r.error).toMatch(msg);
  });

  it("never echoes the token or URL credentials in errors", () => {
    const bad = ntfyConfigFromEnv({ NTFY_URL: NTFY, NTFY_TOKEN: "tk_SECRET with space" });
    expect(bad.error).not.toContain("SECRET");
    const creds = ntfyConfigFromEnv({ NTFY_URL: "https://u:SECRETpw@ntfy.example.net" });
    expect(creds.error).not.toContain("SECRET");
  });
});

describe("ntfySafe", () => {
  it("strips control and bidi-override characters and normalises line breaks", () => {
    expect(ntfySafe("a\u0000b\u001bc\r\nd\u202Ee\u2066f", 100)).toBe("abc\ndef");
  });
  it("flattens titles to one line", () => {
    expect(ntfySafe("one\ntwo\r\nthree", 100, true)).toBe("one two three");
  });
  it("caps the length in characters, keeping surrogate pairs whole", () => {
    expect(ntfySafe("a".repeat(5000), 100)).toHaveLength(100);
    const s = ntfySafe("😀".repeat(10), 5);
    expect([...s]).toHaveLength(5);
    expect(s.endsWith("…")).toBe(true);
  });
});

describe("message builder", () => {
  const device = { id: "d1", name: "Mum's laptop" } as DeviceRow;
  const base = {
    id: "abcDEF_-123",
    device_id: "d1",
    windows_user: "LAPTOP\\mum",
    reason: "Install the printer driver",
    requested_minutes: 30,
    created_at: 1000,
    expires_at: 1600,
    status: "pending",
    once: 0,
    decided_at: null,
    decided_minutes: null,
    decided_by: null,
    report: null,
    reported_at: null,
    overdue_at: null,
  } as unknown as RequestRow;

  it("pending: urgent, one view action to the approval page, no http action", () => {
    const m = buildNtfyMessage(base, device, ORIGIN, 1000);
    expect(m.title).toBe("Mum's laptop wants admin for 30 min");
    expect(m.priority).toBe(5);
    expect(m.tags).toEqual(["lock"]);
    expect(m.click).toBe(`${ORIGIN}/r/abcDEF_-123`);
    expect(m.actions).toEqual([{ action: "view", label: "Approve / Deny", url: `${ORIGIN}/r/abcDEF_-123` }]);
    expect(m.sequence_id).toBe("r-abcDEF_-123");
    expect(m.message).toContain("User: LAPTOP\\mum");
    expect(m.message).toContain("Asked for: 30 min");
    expect(m.message).toContain("Reason: Install the printer driver");
    expect(m.message).toContain("Expires in 10 min");
  });

  it("one-action requests say so", () => {
    const m = buildNtfyMessage({ ...base, once: 1 }, device, ORIGIN, 1000);
    expect(m.title).toBe("Mum's laptop wants to run one program as admin");
    expect(m.message).toContain("one action");
  });

  it("outcomes reuse the sequence id at default priority, without action buttons", () => {
    for (const [status, tag] of [
      ["approved", "white_check_mark"],
      ["denied", "x"],
      ["expired", "hourglass"],
    ] as const) {
      const m = buildNtfyMessage({ ...base, status, decided_at: 1100, decided_minutes: 15, decided_by: "Dad" }, device, ORIGIN);
      expect(m.sequence_id).toBe("r-abcDEF_-123");
      expect(m.priority).toBe(3);
      expect(m.tags).toEqual([tag]);
      expect(m.actions).toBeUndefined();
    }
  });

  it("keeps user text plain, one-line in the title, and the message under ntfy's 4096-byte limit", () => {
    const m = buildNtfyMessage(
      { ...base, reason: "😀".repeat(3000) + "\u0007", windows_user: "x\ny" },
      { ...device, name: "PC\r\nSpoof\u202Eevil" },
      ORIGIN,
      1000,
    );
    expect(m.title).toBe("PC Spoofevil wants admin for 30 min");
    expect(m.message).toContain("User: x y");
    expect(m.message).not.toContain("\u0007");
    expect(Buffer.byteLength(m.message)).toBeLessThan(4096);
  });
});

describe("NtfyNotifier", () => {
  let db: DB;
  let app: FastifyInstance;
  let clock: number;
  let dev: { id: string; secret: string };
  let calls: Call[];
  let responder: (c: Call, n: number) => Response | Promise<Response>;
  let notifier: NtfyNotifier;
  let logs: string[];

  beforeEach(async () => {
    db = openDb(":memory:");
    clock = T0;
    calls = [];
    logs = [];
    let n = 0;
    responder = () => new Response("{}", { status: 200 });
    const fakeFetch = (async (url: string, init: RequestInit) => {
      const c = { url, headers: init.headers as Record<string, string>, body: JSON.parse(String(init.body)) };
      calls.push(c);
      return responder(c, n++);
    }) as unknown as typeof fetch;
    const log = {
      warn: (o: object, m?: string) => void logs.push(JSON.stringify(o) + (m ?? "")),
      error: (o: object, m?: string) => void logs.push(JSON.stringify(o) + (m ?? "")),
    };
    notifier = new NtfyNotifier({
      db,
      config: { url: NTFY, topic: "elevate", token: TOKEN },
      origin: ORIGIN,
      log,
      fetch: fakeFetch,
      nowMs: () => clock,
      retryWaitMs: 1,
    }).start();
    app = buildApp({ db, nowMs: () => clock, webauthn: { rpID: RP_ID, origin: ORIGIN, enrollToken: ENV_TOKEN } });
    await app.ready();
    dev = addDevice(db, "Mum's laptop", clock);
  });

  afterEach(async () => {
    notifier.stop();
    await app.close();
    db.close();
  });

  function newRequest(reason = "Install the printer driver") {
    const r = createRequest(db, clock, dev.id, { windows_user: "LAPTOP\\mum", reason, requested_minutes: 30, agent_nonce: "a".repeat(32) }, "ip");
    if (!r.ok) throw new Error(r.error);
    return r.request.id;
  }

  function post(url: string, body?: unknown) {
    return app.inject({ method: "POST", url, headers: { "content-type": "application/json", origin: ORIGIN }, payload: JSON.stringify(body ?? {}) });
  }

  async function enrollPhone() {
    const phone = new SoftAuthenticator(RP_ID, ORIGIN);
    notifier.stop();
    const o = await post("/enroll/options", { token: ENV_TOKEN, label: "iPhone" });
    await post("/enroll/verify", { response: phone.register(o.json()) });
    notifier.start();
    return phone;
  }

  async function decide(phone: SoftAuthenticator, id: string, decision: "approved" | "denied", minutes: number) {
    const o = await post(`/r/${id}/options`, { decision, minutes });
    return post(`/r/${id}/verify`, { decision, minutes, response: phone.assert(o.json()) });
  }

  /** Approved as if by the approval page (the passkey flow is covered above). */
  function approved(minutes = 5): string {
    const id = newRequest();
    const decided_at = Math.floor(clock / 1000);
    const d = { request_id: id, device_id: dev.id, decision: "approved" as const, minutes, nonce: newNonce(), decided_at };
    db.prepare("UPDATE requests SET status='approved', decided_at=?, decided_minutes=?, decision_nonce=?, decision_sig=? WHERE id=?").run(
      decided_at, minutes, d.nonce, signDecision(dev.secret, d), id,
    );
    return id;
  }

  function report(id: string, body: unknown) {
    const url = `/api/requests/${id}/report`;
    const raw = JSON.stringify(body);
    const ts = String(Math.floor(clock / 1000));
    return app.inject({
      method: "POST",
      url,
      headers: {
        "content-type": "application/json",
        "x-device-id": dev.id,
        "x-timestamp": ts,
        "x-signature": hmacHex(dev.secret, stringToSign("POST", url, ts, sha256Hex(raw))),
      },
      payload: raw,
    });
  }
  const clean = { outcome: "removed", baseline: "ok", closed_processes: [], changes: [], changes_total: 0 };

  it("publishes a pending request as JSON to the server root with the bearer token", async () => {
    const id = newRequest();
    await notifier.idle();
    expect(calls).toHaveLength(1);
    const c = calls[0]!;
    expect(c.url).toBe(`${NTFY}/`);
    expect(c.headers.authorization).toBe(`Bearer ${TOKEN}`);
    expect(c.body).toMatchObject({
      topic: "elevate",
      priority: 5,
      tags: ["lock"],
      click: `${ORIGIN}/r/${id}`,
      sequence_id: `r-${id}`,
      actions: [{ action: "view", label: "Approve / Deny", url: `${ORIGIN}/r/${id}` }],
    });
    expect(c.body.actions.every((a: { action: string }) => a.action === "view")).toBe(true);
    const sent = JSON.stringify(c.body);
    expect(sent).not.toContain(TOKEN);
    expect(sent).not.toContain(dev.secret);
  });

  it("replaces the pending notification with the outcome (same sequence id)", async () => {
    const phone = await enrollPhone();
    const id = newRequest();
    await notifier.idle();
    expect((await decide(phone, id, "approved", 15)).statusCode).toBe(200);
    await notifier.idle();
    expect(calls).toHaveLength(2);
    expect(calls[1]!.body).toMatchObject({ sequence_id: `r-${id}`, priority: 3, title: "Approved for 15 min: Mum's laptop" });
    expect(calls[1]!.body.actions).toBeUndefined();
  });

  it("announces expiry once", async () => {
    const id = newRequest();
    await notifier.idle();
    clock += 10 * 60 * 1000;
    expireStale(db, clock);
    expireStale(db, clock);
    await notifier.idle();
    expect(calls).toHaveLength(2);
    expect(calls[1]!.body).toMatchObject({ sequence_id: `r-${id}`, title: "Expired: Mum's laptop", tags: ["hourglass"] });
  });

  it("alerts on an overdue removal, then replaces that alert when the report arrives late", async () => {
    const id = approved(5);
    await notifier.idle();
    calls.length = 0;
    clock += (5 * 60 + DECISION_PICKUP_SECONDS + REPORT_GRACE_SECONDS) * 1000;
    checkOverdueReports(db, clock);
    await notifier.idle();
    expect(calls).toHaveLength(1);
    expect(calls[0]!.body).toMatchObject({ priority: 4, sequence_id: `r-${id}-check`, tags: ["alarm_clock"] });
    expect(calls[0]!.body.title).toContain("Admin removal not confirmed");

    expect((await report(id, clean)).statusCode).toBe(200);
    await notifier.idle();
    expect(calls).toHaveLength(2);
    expect(calls[1]!.body).toMatchObject({ priority: 3, sequence_id: `r-${id}-check` });
    expect(calls[1]!.body.title).toContain("reported in late");
  });

  it("warns at high priority about changes made during the grant", async () => {
    const id = approved(5);
    await notifier.idle();
    calls.length = 0;
    await report(id, { ...clean, changes: [{ kind: "admin", change: "added", name: "evil\u202Euser" }], changes_total: 1 });
    await notifier.idle();
    expect(calls).toHaveLength(1);
    expect(calls[0]!.body).toMatchObject({ priority: 4, tags: ["warning"], sequence_id: `r-${id}-check` });
    expect(calls[0]!.body.message).toContain("admin added: eviluser");
  });

  it("on a clean report quietly refreshes the outcome notification", async () => {
    const id = approved(5);
    await notifier.idle();
    calls.length = 0;
    await report(id, clean);
    await notifier.idle();
    expect(calls).toHaveLength(1);
    expect(calls[0]!.body).toMatchObject({ priority: 2, sequence_id: `r-${id}` });
    expect(calls[0]!.body.message).toContain("Admin removed");
  });

  it("announces account changes at high priority, plain text", async () => {
    const phone = new SoftAuthenticator(RP_ID, ORIGIN);
    const o = await post("/enroll/options", { token: ENV_TOKEN, label: "*Phone* @everyone" });
    await post("/enroll/verify", { response: phone.register(o.json()) });
    await notifier.idle();
    expect(calls).toHaveLength(1);
    expect(calls[0]!.body).toMatchObject({ title: "Family Elevate accounts changed", priority: 4, click: `${ORIGIN}/enroll` });
    expect(calls[0]!.body.message).toContain("Passkey added: *Phone* @everyone (Admin), by env token");
    expect(calls[0]!.body.sequence_id).toBeUndefined();
  });

  it("retries once on 5xx, then audits without the token", async () => {
    responder = () => new Response("", { status: 502 });
    const id = newRequest();
    await notifier.idle();
    expect(calls).toHaveLength(2);
    const a = db.prepare("SELECT request_id, detail FROM audit_log WHERE event = 'notify.failed'").all() as { request_id: string; detail: string }[];
    expect(a).toHaveLength(1);
    expect(a[0]!.request_id).toBe(id);
    expect(JSON.parse(a[0]!.detail)).toMatchObject({ channel: "ntfy", status: 502 });
    expect(JSON.stringify(db.prepare("SELECT * FROM audit_log").all())).not.toContain(TOKEN);
    expect(logs.join("\n")).not.toContain(TOKEN);
  });

  it("retries after 429 and does not retry other 4xx", async () => {
    responder = (_c, n) => new Response("", { status: n === 0 ? 429 : 200 });
    newRequest();
    await notifier.idle();
    expect(calls).toHaveLength(2);

    calls.length = 0;
    responder = () => new Response("", { status: 403 });
    newRequest("another reason here");
    await notifier.idle();
    expect(calls).toHaveLength(1);
  });

  it("survives network errors without logging the token", async () => {
    responder = () => {
      throw new TypeError(`fetch failed Bearer ${TOKEN}`);
    };
    const id = newRequest();
    await notifier.idle();
    expect(calls).toHaveLength(2);
    expect((db.prepare("SELECT status FROM requests WHERE id = ?").get(id) as { status: string }).status).toBe("pending");
    expect(logs.join("\n")).not.toContain(TOKEN);
  });

  it("omits the Authorization header without a token", async () => {
    notifier.stop();
    const fakeFetch = (async (url: string, init: RequestInit) => {
      calls.push({ url, headers: init.headers as Record<string, string>, body: JSON.parse(String(init.body)) });
      return new Response("{}", { status: 200 });
    }) as unknown as typeof fetch;
    const n2 = new NtfyNotifier({ db, config: { url: NTFY, topic: "t" }, origin: ORIGIN, log: console, fetch: fakeFetch }).start();
    newRequest();
    await n2.idle();
    n2.stop();
    expect(calls).toHaveLength(1);
    expect(calls[0]!.headers.authorization).toBeUndefined();
    expect(calls[0]!.body.topic).toBe("t");
  });
});
