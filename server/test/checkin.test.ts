import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { AGENT_FILES, loadAgent, MANIFEST_FILE, SIGNATURE_FILE } from "../src/agent.js";
import { buildApp } from "../src/app.js";
import { hmacHex, sha256Hex, stringToSign } from "../src/crypto.js";
import { openDb, type DB, type DeviceRow } from "../src/db.js";
import { addDevice, revokeDevice } from "../src/devices.js";

const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });

function agentDir(version?: string): string {
  const dir = mkdtempSync(join(tmpdir(), "fe-agent-"));
  mkdirSync(join(dir, "credprov", "bin"), { recursive: true });
  const names = [...AGENT_FILES, "FamilyElevateCP.dll"];
  for (const f of [...names, "setup.ps1"]) writeFileSync(join(dir, f), `# ${f}\n`);
  if (version) {
    const files = names.map((name) => ({ name, sha256: createHash("sha256").update(`# ${name}\n`).digest("hex") }));
    const m = Buffer.from(JSON.stringify({ version, files }));
    writeFileSync(join(dir, "credprov", "bin", MANIFEST_FILE), m);
    writeFileSync(join(dir, "credprov", "bin", SIGNATURE_FILE), sign("sha256", m, privateKey).toString("base64url"));
  }
  return dir;
}

let db: DB;
let app: FastifyInstance;
let dev: { id: string; secret: string };
const clock = Date.UTC(2026, 11, 27, 12, 0, 0);

async function start(version?: string) {
  app = buildApp({ db, nowMs: () => clock, agent: loadAgent(agentDir(version)), webauthn: { rpID: "e.test", origin: "https://e.test" } });
  await app.ready();
}
beforeEach(() => {
  db = openDb(":memory:");
  dev = addDevice(db, "Mum's PC", clock);
});
afterEach(async () => {
  await app.close();
  db.close();
});

function call(method: "GET" | "POST", url: string, body?: unknown, d = dev) {
  const raw = body === undefined ? "" : JSON.stringify(body);
  const ts = String(clock / 1000);
  const headers: Record<string, string> = {
    "x-device-id": d.id,
    "x-timestamp": ts,
    "x-signature": hmacHex(d.secret, stringToSign(method, url, ts, sha256Hex(raw))),
  };
  if (raw) headers["content-type"] = "application/json";
  return app.inject({ method, url, headers, payload: raw || undefined });
}
const events = () => (db.prepare("SELECT event FROM audit_log").all() as { event: string }[]).map((r) => r.event);

describe("agent check-in", () => {
  it("records the PC's version and offers a newer signed release, with files that match it", async () => {
    await start("1.2.0");
    const r = await call("POST", "/api/checkin", { agent_version: "0.0.0", unattended: true });
    expect(r.statusCode).toBe(200);
    const u = r.json().update;
    const manifest = Buffer.from(u.manifest, "base64");
    expect(u.version).toBe("1.2.0");
    expect(verify("sha256", manifest, publicKey, Buffer.from(u.signature, "base64url"))).toBe(true);
    for (const f of JSON.parse(manifest.toString()).files) {
      const got = (await call("GET", `/api/agent/files/${f.name}`)).json();
      expect(createHash("sha256").update(Buffer.from(got.data, "base64")).digest("hex")).toBe(f.sha256);
    }
    const row = db.prepare("SELECT * FROM devices WHERE id = ?").get(dev.id) as DeviceRow;
    expect(row).toMatchObject({ agent_version: "0.0.0", unattended: 1, last_seen_at: clock / 1000 });
    expect(events()).toEqual(expect.arrayContaining(["device.agent_version", "device.unattended"]));
  });

  it("offers nothing when the PC is up to date or the build isn't a signed release", async () => {
    await start("1.2.0");
    expect((await call("POST", "/api/checkin", { agent_version: "1.2.0", unattended: false })).json()).toEqual({ update: null });
    await app.close();
    await start();
    expect((await call("POST", "/api/checkin", { agent_version: "1.1.0", unattended: false })).json()).toEqual({ update: null });
  });

  it("doesn't offer a manifest that no longer matches the files", () => {
    const dir = agentDir("1.2.0");
    writeFileSync(join(dir, "Agent.ps1"), "# changed after signing\n");
    expect(loadAgent(dir).update).toBeNull();
    return start();
  });

  it("needs a registered PC", async () => {
    await start("1.2.0");
    revokeDevice(db, dev.id, clock);
    expect((await call("POST", "/api/checkin", { agent_version: "1.0.0", unattended: false })).statusCode).toBe(401);
    expect((await call("GET", "/api/agent/files/Agent.ps1")).statusCode).toBe(401);
    expect((await app.inject({ method: "GET", url: "/api/agent/files/Agent.ps1" })).statusCode).toBe(401);
  });

  it("rejects bad versions and unknown files", async () => {
    await start("1.2.0");
    expect((await call("POST", "/api/checkin", { agent_version: "1.2", unattended: false })).statusCode).toBe(400);
    expect((await call("GET", "/api/agent/files/nope.ps1")).statusCode).toBe(404);
  });
});

describe("cancelling a request", () => {
  const body = { windows_user: "PC\\alice", reason: "", requested_minutes: 1, once: true, agent_nonce: "0123456789abcdef0123456789abcdef" };
  it("lets a PC withdraw only its own pending request", async () => {
    await start();
    const other = addDevice(db, "Dad's PC", clock);
    const id = (await call("POST", "/api/requests", body)).json().id;
    expect((await call("POST", `/api/requests/${id}/cancel`, {}, other)).statusCode).toBe(404);
    expect((await call("POST", `/api/requests/${id}/cancel`, {})).statusCode).toBe(200);
    expect((await call("GET", `/api/requests/${id}`)).json().status).toBe("expired");
    expect(events()).toContain("request.cancelled");
  });
});
