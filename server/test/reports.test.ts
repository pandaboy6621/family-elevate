import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { hmacHex, newNonce, sha256Hex, signDecision, stringToSign } from "../src/crypto.js";
import { openDb, type DB, type RequestRow } from "../src/db.js";
import { addDevice } from "../src/devices.js";
import { DiscordNotifier } from "../src/discord.js";
import { checkOverdueReports, REPORT_GRACE_SECONDS, DECISION_PICKUP_SECONDS, type GrantReport } from "../src/reports.js";
import { createRequest } from "../src/requests.js";

const ORIGIN = "https://elevate.example.test";
const WEBHOOK = "https://discord.com/api/webhooks/123456789012345678/SECRET-webhook-token_abc";
const T0 = Date.UTC(2026, 11, 9, 9, 0, 0);

let db: DB;
let app: FastifyInstance;
let clock: number;
let dev: { id: string; secret: string };
let other: { id: string; secret: string };
let calls: { method: string; url: string; body: any }[]; // eslint-disable-line @typescript-eslint/no-explicit-any
let notifier: DiscordNotifier;

beforeEach(async () => {
  db = openDb(":memory:");
  clock = T0;
  calls = [];
  let n = 0;
  const fakeFetch = (async (url: string, init: RequestInit) => {
    calls.push({ method: init.method!, url, body: JSON.parse(String(init.body)) });
    const id = String(9000 + n++);
    return new Response(JSON.stringify({ id }), { status: 200, headers: { "content-type": "application/json" } });
  }) as unknown as typeof fetch;
  const log = { warn: () => {}, error: () => {} };
  notifier = new DiscordNotifier({ db, webhookUrl: WEBHOOK, origin: ORIGIN, log, fetch: fakeFetch, nowMs: () => clock }).start();
  app = buildApp({ db, nowMs: () => clock, webauthn: { rpID: "elevate.example.test", origin: ORIGIN } });
  await app.ready();
  dev = addDevice(db, "Mum's laptop", clock);
  other = addDevice(db, "Dad's PC", clock);
});

afterEach(async () => {
  notifier.stop();
  await app.close();
  db.close();
});

function signedPost(url: string, body: unknown, device = dev) {
  const raw = JSON.stringify(body);
  const ts = String(Math.floor(clock / 1000));
  return app.inject({
    method: "POST",
    url,
    headers: {
      "content-type": "application/json",
      "x-device-id": device.id,
      "x-timestamp": ts,
      "x-signature": hmacHex(device.secret, stringToSign("POST", url, ts, sha256Hex(raw))),
    },
    payload: raw,
  });
}

/** A request decided as if by the approval page (the passkey flow is covered elsewhere). */
function decided(decision: "approved" | "denied" = "approved", minutes = 15): string {
  const r = createRequest(db, clock, dev.id, { windows_user: "LAPTOP\\mum", reason: "Install the printer driver", requested_minutes: minutes, agent_nonce: "c".repeat(32) }, "ip");
  if (!r.ok) throw new Error(r.error);
  const decided_at = Math.floor(clock / 1000);
  const d = { request_id: r.request.id, device_id: dev.id, decision, minutes: decision === "approved" ? minutes : 0, nonce: newNonce(), decided_at };
  db.prepare("UPDATE requests SET status=?, decided_at=?, decided_minutes=?, decision_nonce=?, decision_sig=? WHERE id=?").run(
    decision, decided_at, d.minutes, d.nonce, signDecision(dev.secret, d), r.request.id,
  );
  return r.request.id;
}

const row = (id: string) => db.prepare<[string], RequestRow>("SELECT * FROM requests WHERE id = ?").get(id)!;
const audits = (event: string) =>
  (db.prepare("SELECT request_id, detail FROM audit_log WHERE event = ? ORDER BY id").all(event) as { request_id: string; detail: string }[]).map(
    (a) => ({ ...a, detail: JSON.parse(a.detail) }),
  );

const clean: GrantReport = { outcome: "removed", detail: "time up", baseline: "ok", closed_processes: [], changes: [], changes_total: 0 };
const dirty: GrantReport = {
  outcome: "removed",
  detail: "time up",
  baseline: "ok",
  closed_processes: ["cmd (pid 4242)", "regedit (pid 5150)"],
  changes: [
    { kind: "admin", change: "added", name: "LAPTOP\\sneaky" },
    { kind: "user", change: "added", name: "sneaky" },
    { kind: "task", change: "added", name: "\\Updater **@everyone**" },
  ],
  changes_total: 3,
};

describe("grant report endpoint", () => {
  it("records a report once, audits it, and accepts a retry as a duplicate", async () => {
    const id = decided();
    clock += 15 * 60_000;
    const res = await signedPost(`/api/requests/${id}/report`, dirty);
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ ok: true });
    expect(row(id).reported_at).toBe(Math.floor(clock / 1000));
    const a = audits("elevation.report");
    expect(a).toHaveLength(1);
    expect(a[0]!.detail).toMatchObject({ outcome: "removed", changes_total: 3, late: false });
    expect(a[0]!.detail.closed_processes).toHaveLength(2);

    const again = await signedPost(`/api/requests/${id}/report`, { ...clean, detail: "retry" });
    expect(again.statusCode).toBe(200);
    expect(again.json()).toEqual({ ok: true, duplicate: true });
    expect(audits("elevation.report")).toHaveLength(1);
    expect(JSON.parse(row(id).report_json!).changes_total).toBe(3);
  });

  it("requires a valid device signature", async () => {
    const id = decided();
    const res = await app.inject({ method: "POST", url: `/api/requests/${id}/report`, headers: { "content-type": "application/json" }, payload: JSON.stringify(clean) });
    expect(res.statusCode).toBe(401);
  });

  it("refuses another device's request and requests that weren't approved", async () => {
    const id = decided();
    expect((await signedPost(`/api/requests/${id}/report`, clean, other)).statusCode).toBe(404);
    const denied = decided("denied");
    expect((await signedPost(`/api/requests/${denied}/report`, clean)).statusCode).toBe(409);
    expect((await signedPost(`/api/requests/AAAAAAAAAAAAAAAAAAAAAA/report`, clean)).statusCode).toBe(404);
  });

  it.each([
    ["unknown outcome", { ...clean, outcome: "fine" }],
    ["unknown change kind", { ...clean, changes: [{ kind: "registry", change: "added", name: "x" }], changes_total: 1 }],
    ["too many changes", { ...clean, changes: Array.from({ length: 51 }, () => ({ kind: "task", change: "added", name: "t" })), changes_total: 51 }],
    ["control characters", { ...clean, closed_processes: ["evil\u0007"] }],
    ["extra fields", { ...clean, admin: true }],
    ["bad session entry", { ...clean, admin_capable_sessions: [{ session_id: -1, process_count: 1, processes: [] }] }],
    ["too many sessions", { ...clean, admin_capable_sessions: Array.from({ length: 11 }, () => ({ session_id: 1, process_count: 1, processes: [] })) }],
  ])("rejects a malformed report: %s", async (_name, body) => {
    const id = decided();
    expect((await signedPost(`/api/requests/${id}/report`, body)).statusCode).toBe(400);
    expect(row(id).reported_at).toBeNull();
  });
});

describe("overdue reports", () => {
  const due = (minutes: number) => (minutes * 60 + DECISION_PICKUP_SECONDS + REPORT_GRACE_SECONDS) * 1000;

  it("flags an approved grant with no report once the grace period has passed, once", () => {
    const id = decided("approved", 15);
    clock += due(15) - 1000;
    expect(checkOverdueReports(db, clock)).toEqual([]);
    clock += 1000;
    expect(checkOverdueReports(db, clock)).toEqual([id]);
    expect(checkOverdueReports(db, clock + 60_000)).toEqual([]);
    expect(audits("elevation.report_overdue")).toHaveLength(1);
    expect(row(id).overdue_at).toBe(Math.floor(clock / 1000));
  });

  it("ignores reported, denied and expired requests", async () => {
    const reported = decided();
    expect((await signedPost(`/api/requests/${reported}/report`, clean)).statusCode).toBe(200);
    decided("denied");
    createRequest(db, clock, dev.id, { windows_user: "LAPTOP\\mum", reason: "Never decided at all", requested_minutes: 5, agent_nonce: "d".repeat(32) }, "ip");
    clock += due(60);
    expect(checkOverdueReports(db, clock)).toEqual([]);
  });

  it("marks a report that arrives after the alert as late", async () => {
    const id = decided("approved", 5);
    clock += due(5);
    checkOverdueReports(db, clock);
    clock += 3600_000;
    expect((await signedPost(`/api/requests/${id}/report`, clean)).statusCode).toBe(200);
    expect(audits("elevation.report")[0]!.detail.late).toBe(true);
  });
});

describe("Discord", () => {
  const posts = () => calls.filter((c) => c.method === "POST");
  const patches = () => calls.filter((c) => c.method === "PATCH");
  /** Decided request whose original Discord post has gone out; calls cleared. */
  async function ready(minutes = 15) {
    const id = decided("approved", minutes);
    await notifier.idle();
    calls.length = 0;
    return id;
  }

  it("on a clean report only edits the original message to show admin was removed", async () => {
    const id = await ready();
    await signedPost(`/api/requests/${id}/report`, clean);
    await notifier.idle();
    expect(posts()).toHaveLength(0);
    expect(patches()).toHaveLength(1);
    expect(patches()[0]!.url).toMatch(/\/messages\/\d+$/);
    expect(JSON.stringify(patches()[0]!.body)).toContain("Admin removed");
  });

  it("posts a separate alert listing changes and closed programs, safely escaped", async () => {
    const id = await ready();
    await signedPost(`/api/requests/${id}/report`, dirty);
    await notifier.idle();
    expect(posts()).toHaveLength(1);
    const msg = posts()[0]!.body;
    const text = JSON.stringify(msg);
    expect(msg.content).toContain("Check");
    expect(text).toContain("New administrator");
    expect(text).toContain("New local account");
    expect(text).toContain("Closed 2 program(s)");
    expect(msg.allowed_mentions).toEqual({ parse: [] });
    expect(text).not.toContain("**@everyone**");
    expect(text).not.toContain("SECRET-webhook-token");
    expect(text).not.toContain(dev.secret);
  });

  it("alerts when a sign-in from during the grant can still approve admin prompts", async () => {
    const id = await ready();
    const res = await signedPost(`/api/requests/${id}/report`, {
      ...clean,
      admin_capable_sessions: [{ session_id: 1, process_count: 23, processes: ["explorer", "**@here**"] }],
    });
    expect(res.statusCode).toBe(200);
    await notifier.idle();
    expect(posts()).toHaveLength(1);
    const msg = posts()[0]!.body;
    const text = JSON.stringify(msg);
    expect(msg.content).toContain("can still approve admin prompts until they sign out");
    expect(text).toContain("session 1 (explorer");
    expect(text).not.toContain("Nothing changed");
    expect(text).not.toContain("**@here**");
    expect(msg.embeds[0].color).not.toBe(0x2e9e5b);
  });

  it("posts an alert when there is no baseline", async () => {
    const id = await ready();
    await signedPost(`/api/requests/${id}/report`, { ...clean, baseline: "missing" });
    await notifier.idle();
    expect(JSON.stringify(posts().at(-1)!.body)).toContain("No snapshot from before the grant");
  });

  it("does not alert for a grant the agent refused (stale approval)", async () => {
    const id = await ready();
    await signedPost(`/api/requests/${id}/report`, { ...clean, outcome: "not_granted", detail: "decision_too_old" });
    await notifier.idle();
    expect(posts()).toHaveLength(0);
    expect(JSON.stringify(patches()[0]!.body)).toContain("Not granted");
  });

  it("alerts when a grant goes unreported, then says so when the report finally arrives", async () => {
    const id = await ready(5);
    clock += (5 * 60 + DECISION_PICKUP_SECONDS + REPORT_GRACE_SECONDS) * 1000;
    checkOverdueReports(db, clock);
    await notifier.idle();
    expect(posts()).toHaveLength(1);
    expect(posts()[0]!.body.content).toContain("No check-in");
    expect(JSON.stringify(patches()[0]!.body)).toContain("not reported");

    await signedPost(`/api/requests/${id}/report`, clean);
    await notifier.idle();
    expect(posts()).toHaveLength(2);
    expect(posts()[1]!.body.content).toContain("reported in late");
  });
});
