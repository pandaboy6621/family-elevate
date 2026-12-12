import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { openDb, type DB } from "../src/db.js";
import { addDevice } from "../src/devices.js";
import { DiscordNotifier, discordSafe, isDiscordWebhookUrl } from "../src/discord.js";
import { createRequest, expireStale } from "../src/requests.js";
import { SoftAuthenticator } from "./softAuthenticator.js";

const RP_ID = "elevate.example.test";
const ORIGIN = `https://${RP_ID}`;
const WEBHOOK = "https://discord.com/api/webhooks/123456789012345678/SECRET-webhook-token_abc";
const ENV_TOKEN = "env-token-0123456789abcdefghijklmnopqrstuvwxyz";
const T0 = Date.UTC(2026, 11, 9, 9, 0, 0);

interface Call {
  method: string;
  url: string;
  body: any; // eslint-disable-line @typescript-eslint/no-explicit-any
}

let db: DB;
let app: FastifyInstance;
let clock: number;
let dev: { id: string; secret: string };
let calls: Call[];
let responder: (c: Call, n: number) => Response | Promise<Response>;
let notifier: DiscordNotifier;
let logs: string[];

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

beforeEach(async () => {
  db = openDb(":memory:");
  clock = T0;
  calls = [];
  logs = [];
  let n = 0;
  responder = (c, i) => (c.method === "POST" && c.url.endsWith("?wait=true") ? json(200, { id: String(9000 + i) }) : json(200, {}));
  const fakeFetch = (async (url: string, init: RequestInit) => {
    const c = { method: init.method!, url, body: JSON.parse(String(init.body)) };
    calls.push(c);
    return responder(c, n++);
  }) as unknown as typeof fetch;
  const log = {
    warn: (o: object, m?: string) => void logs.push(JSON.stringify(o) + (m ?? "")),
    error: (o: object, m?: string) => void logs.push(JSON.stringify(o) + (m ?? "")),
  };
  notifier = new DiscordNotifier({ db, webhookUrl: WEBHOOK, origin: ORIGIN, log, fetch: fakeFetch, nowMs: () => clock, maxRetryWaitMs: 5 }).start();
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

function post(url: string, body: unknown) {
  return app.inject({ method: "POST", url, headers: { "content-type": "application/json", origin: ORIGIN }, payload: JSON.stringify(body) });
}

async function enrollPhone() {
  const phone = new SoftAuthenticator(RP_ID, ORIGIN);
  // The passkey alert has its own test; keep these about request messages.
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

const messageId = (id: string) =>
  (db.prepare("SELECT discord_message_id AS m FROM requests WHERE id = ?").get(id) as { m: string | null }).m;

describe("webhook URL check", () => {
  it.each([
    [WEBHOOK, true],
    ["https://discordapp.com/api/webhooks/1/abc", true],
    ["https://ptb.discord.com/api/v10/webhooks/1/abc", true],
    ["http://discord.com/api/webhooks/1/abc", false],
    ["https://discord.com.evil.test/api/webhooks/1/abc", false],
    ["https://evil.test/?u=https://discord.com/api/webhooks/1/abc", false],
  ])("%s → %s", (url, ok) => expect(isDiscordWebhookUrl(url)).toBe(ok));

  it("refuses to construct with a non-webhook URL", () => {
    expect(() => new DiscordNotifier({ db, webhookUrl: "https://example.com/hook", origin: ORIGIN, log: console })).toThrow();
  });
});

describe("new request", () => {
  it("posts once with wait=true, links to the approval page, and stores the message id", async () => {
    const id = newRequest();
    await notifier.idle();
    expect(calls).toHaveLength(1);
    const c = calls[0]!;
    expect(c.method).toBe("POST");
    expect(c.url).toBe(`${WEBHOOK}?wait=true`);
    expect(c.body.content).toContain(`<${ORIGIN}/r/${id}>`);
    expect(c.body.allowed_mentions).toEqual({ parse: [] });
    const e = c.body.embeds[0];
    expect(e.url).toBe(`${ORIGIN}/r/${id}`);
    expect(e.title).toBe("Mum's laptop wants admin for 30 min");
    expect(e.description).toContain("Install the printer driver");
    expect(e.fields).toEqual(
      expect.arrayContaining([
        { name: "User", value: "LAPTOP\\\\mum", inline: true },
        { name: "Asked for", value: "30 min", inline: true },
        { name: "Expires", value: `<t:${Math.floor(T0 / 1000) + 600}:R>`, inline: true },
      ]),
    );
    expect(messageId(id)).toBe("9000");
  });

  it("carries no device secret, signature or webhook token in the message", async () => {
    newRequest();
    await notifier.idle();
    const sent = JSON.stringify(calls[0]!.body);
    expect(sent).not.toContain(dev.secret);
    expect(sent).not.toContain("SECRET-webhook-token");
  });

  it("neutralises markdown, links and mentions in the reason", async () => {
    newRequest("@everyone [click](https://evil.test) **now** <@123>");
    await notifier.idle();
    const d: string = calls[0]!.body.embeds[0].description;
    expect(d).not.toContain("@everyone");
    expect(d).toContain("@\u200beveryone");
    expect(d).toContain("\\[click\\]\\(https\\:");
    expect(d).toContain("\\*\\*now\\*\\*");
    expect(d).toContain("\\<@\u200b123\\>");
  });

  it("truncates very long text", () => {
    expect(discordSafe("a".repeat(5000), 100)).toHaveLength(100);
  });
});

describe("outcome edits", () => {
  it("edits the original message on approval", async () => {
    const phone = await enrollPhone();
    const id = newRequest();
    await notifier.idle();
    expect((await decide(phone, id, "approved", 15)).statusCode).toBe(200);
    await notifier.idle();

    expect(calls).toHaveLength(2);
    const edit = calls[1]!;
    expect(edit.method).toBe("PATCH");
    expect(edit.url).toBe(`${WEBHOOK}/messages/9000`);
    expect(edit.body.content).toContain("✅ Approved");
    expect(edit.body.content).toContain("15 min");
    expect(edit.body.embeds[0].color).toBe(0x2e9e5b);
    expect(edit.body.allowed_mentions).toEqual({ parse: [] });
  });

  it("edits on denial", async () => {
    const phone = await enrollPhone();
    const id = newRequest();
    await notifier.idle();
    await decide(phone, id, "denied", 0);
    await notifier.idle();
    expect(calls[1]!.body.content).toContain("❌ Denied");
    expect(calls[1]!.body.embeds[0].color).toBe(0xd83c3e);
  });

  it("edits on expiry, once", async () => {
    const id = newRequest();
    await notifier.idle();
    clock += 10 * 60 * 1000;
    expireStale(db, clock);
    expireStale(db, clock);
    await notifier.idle();
    expect(calls.map((c) => c.method)).toEqual(["POST", "PATCH"]);
    expect(calls[1]!.body.content).toContain("⌛ Expired");
    expect(messageId(id)).toBe("9000");
  });

  it("never edits before the original post has returned", async () => {
    const phone = await enrollPhone();
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    responder = async (c) => {
      if (c.method === "POST") {
        await gate;
        return json(200, { id: "777" });
      }
      return json(200, {});
    };
    const id = newRequest();
    // Decide while Discord is still answering the post.
    await decide(phone, id, "denied", 0);
    release();
    await notifier.idle();
    expect(calls.map((c) => `${c.method} ${c.url.replace(WEBHOOK, "")}`)).toEqual(["POST ?wait=true", "PATCH /messages/777"]);
  });

  it("posts the outcome as a new message if the original is gone", async () => {
    const phone = await enrollPhone();
    responder = (c) =>
      c.method === "PATCH" ? json(404, { message: "Unknown Message" }) : json(200, { id: "555" });
    const id = newRequest();
    await notifier.idle();
    await decide(phone, id, "denied", 0);
    await notifier.idle();
    expect(calls.map((c) => c.method)).toEqual(["POST", "PATCH", "POST"]);
    expect(calls[2]!.url).toBe(WEBHOOK);
    expect(calls[2]!.body.content).toContain("❌ Denied");
  });
});

describe("failures", () => {
  it("retries once after a 429, honouring retry_after", async () => {
    responder = (_c, n) => (n === 0 ? json(429, { retry_after: 0.001 }) : json(200, { id: "42" }));
    const id = newRequest();
    await notifier.idle();
    expect(calls).toHaveLength(2);
    expect(messageId(id)).toBe("42");
  });

  it("retries once on 5xx, then gives up, audits, and never logs the token", async () => {
    responder = () => json(502, {});
    const id = newRequest();
    await notifier.idle();
    expect(calls).toHaveLength(2);
    expect(messageId(id)).toBeNull();
    const a = db.prepare("SELECT request_id, detail FROM audit_log WHERE event = 'notify.failed'").all() as {
      request_id: string;
      detail: string;
    }[];
    expect(a).toHaveLength(1);
    expect(a[0]!.request_id).toBe(id);
    expect(JSON.parse(a[0]!.detail)).toMatchObject({ channel: "discord", status: 502 });
    expect(logs.join("\n")).not.toContain("SECRET-webhook-token");
    expect(JSON.stringify(db.prepare("SELECT * FROM audit_log").all())).not.toContain("SECRET-webhook-token");
  });

  it("does not retry other 4xx", async () => {
    responder = () => json(401, {});
    newRequest();
    await notifier.idle();
    expect(calls).toHaveLength(1);
  });

  it("survives network errors without affecting the request", async () => {
    responder = () => {
      throw new TypeError("fetch failed https://discord.com/api/webhooks/123456789012345678/SECRET-webhook-token_abc");
    };
    const id = newRequest();
    await notifier.idle();
    expect(calls).toHaveLength(2);
    expect((db.prepare("SELECT status FROM requests WHERE id = ?").get(id) as { status: string }).status).toBe("pending");
    expect(logs.join("\n")).not.toContain("SECRET-webhook-token");
  });

  it("ignores events from another database", async () => {
    const other = openDb(":memory:");
    const d2 = addDevice(other, "Other", clock);
    createRequest(other, clock, d2.id, { windows_user: "x", reason: "another database here", requested_minutes: 5, agent_nonce: "b".repeat(32) }, "ip");
    await notifier.idle();
    expect(calls).toHaveLength(0);
    other.close();
  });
});

describe("account alerts", () => {
  it("announces passkey changes, escaped and without mentions or tokens", async () => {
    const phone = new SoftAuthenticator(RP_ID, ORIGIN);
    const o = await post("/enroll/options", { token: ENV_TOKEN, label: "@everyone *Phone*" });
    await post("/enroll/verify", { response: phone.register(o.json()) });
    await notifier.idle();
    expect(calls).toHaveLength(1);
    expect(calls[0]!.method).toBe("POST");
    expect(calls[0]!.body.content).toContain("Passkey added:");
    expect(calls[0]!.body.content).toContain("env token");
    expect(calls[0]!.body.content).not.toContain("@everyone");
    expect(calls[0]!.body.content).toContain("\\*Phone\\*");
    expect(calls[0]!.body.allowed_mentions).toEqual({ parse: [] });
    expect(calls[0]!.body.embeds[0].description).toContain("update them with the new bundles");
    expect(calls[0]!.body.embeds[0].url).toBe(`${ORIGIN}/enroll`);

    const ao = await post("/enroll/unlock-options");
    const { session } = (await post("/enroll/unlock", { response: phone.assert(ao.json()) })).json();
    const mac = new SoftAuthenticator(RP_ID, ORIGIN);
    const ro = await post("/enroll/options", { session, label: "Mac" });
    await post("/enroll/verify", { response: mac.register(ro.json()) });
    await post("/enroll/rename", { session, id: mac.id, label: "Bitwarden" });
    await post("/enroll/remove", { session, id: mac.id });
    const created = await post("/enroll/users/create", { session, username: "mum", display_name: "Mum", devices: [dev.id] });
    expect(created.statusCode).toBe(200);
    await notifier.idle();

    const texts = calls.map((c) => c.body.content as string);
    expect(texts[1]).toContain("Passkey added:** Mac");
    expect(texts[2]).toContain("Passkey renamed:** Bitwarden");
    expect(texts[2]).toContain("was Mac");
    expect(texts[3]).toContain("Passkey removed:** Bitwarden");
    expect(texts[4]).toContain("User created:** Mum");
    // No session tokens or TOTP secrets in anything sent to Discord.
    const sent = JSON.stringify(calls);
    expect(sent).not.toContain(session);
    expect(sent).not.toContain(created.json().setup.secret);
  });
});
