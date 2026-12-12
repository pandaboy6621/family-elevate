// CI-only helper for the Windows integration test. Never used in production.
//
// Stands in for the admin's phone through the real web flow (enroll at /enroll, approve at /r/<id>)
// with a software passkey saved in a file, and simulates a COMPROMISED SERVER by writing
// decisions straight into the database: valid HMAC (the server has every device secret) but a
// passkey assertion that is forged, replayed or for different terms. The agent must refuse those.
//
//   tsx scripts/ci-tool.ts setup-passkey <keyfile>            enroll (needs server ENROLL_TOKEN)
//   tsx scripts/ci-tool.ts approve <requestId> <minutes> <keyfile>
//   tsx scripts/ci-tool.ts deny <requestId> <keyfile>
//   tsx scripts/ci-tool.ts forge <requestId> <minutes> <offsetSec> valid|unpinned|minutes|replay:<oldId> <keyfile>
//   tsx scripts/ci-tool.ts latest <deviceId>
//   tsx scripts/ci-tool.ts report <requestId>
//   tsx scripts/ci-tool.ts install-code <deviceId> <cmdfile>   new install code; writes the .cmd installer
// Env: DB_PATH, ELEVATE_URL (default http://127.0.0.1:3000), ORIGIN, ENROLL_TOKEN.
import { readFileSync, writeFileSync } from "node:fs";
import { newInstallCode } from "../src/agent.js";
import { newNonce, signDecision } from "../src/crypto.js";
import { openDb, type DeviceRow, type RequestRow } from "../src/db.js";
import { approvalChallenge, type StoredAssertion } from "../src/webauthn.js";
import { SoftAuthenticator } from "../test/softAuthenticator.js";

const URL_BASE = process.env.ELEVATE_URL ?? "http://127.0.0.1:3000";
const ORIGIN = process.env.ORIGIN ?? "http://localhost:3000";
const RP_ID = new URL(ORIGIN).hostname;
const [cmd, ...args] = process.argv.slice(2);

const load = (file: string) => SoftAuthenticator.fromJSON(JSON.parse(readFileSync(file, "utf8")));
const save = (file: string, a: SoftAuthenticator) => writeFileSync(file, JSON.stringify(a.toJSON()));

async function post(path: string, body: unknown) {
  const res = await fetch(URL_BASE + path, {
    method: "POST",
    headers: { "content-type": "application/json", origin: ORIGIN },
    body: JSON.stringify(body),
  });
  const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status} ${JSON.stringify(json)}`);
  return json;
}

async function decideViaWeb(id: string, decision: "approved" | "denied", minutes: number, keyfile: string) {
  const phone = load(keyfile);
  const opts = await post(`/r/${id}/options`, { decision, minutes });
  const out = await post(`/r/${id}/verify`, { decision, minutes, response: phone.assert(opts as { challenge: string }) });
  save(keyfile, phone);
  return out;
}

async function main() {
  switch (cmd) {
    case "setup-passkey": {
      const [keyfile] = args;
      const phone = new SoftAuthenticator(RP_ID, ORIGIN);
      const opts = await post("/enroll/options", { token: process.env.ENROLL_TOKEN, label: "CI phone" });
      await post("/enroll/verify", { response: phone.register(opts as { challenge: string }) });
      save(keyfile!, phone);
      return { credential_id: phone.id };
    }
    case "approve":
      return decideViaWeb(args[0]!, "approved", Number(args[1]), args[2]!);
    case "deny":
      return decideViaWeb(args[0]!, "denied", 0, args[1]!);
    case "forge": {
      const [id, minutesArg, offsetArg, mode, keyfile] = args as [string, string, string, string, string];
      const db = openDb(process.env.DB_PATH ?? "./data/elevate.db");
      try {
        const r = db.prepare<[string], RequestRow>("SELECT * FROM requests WHERE id = ?").get(id);
        if (!r || r.status !== "pending") throw new Error(`request ${id} not pending`);
        const dev = db.prepare<[string], DeviceRow>("SELECT * FROM devices WHERE id = ?").get(r.device_id)!;
        const minutes = Number(minutesArg);
        let nonce = newNonce();
        const phone = load(keyfile);
        let assertion: StoredAssertion;
        const signWith = (a: SoftAuthenticator, signedMinutes: number) => {
          const resp = a.assert({ challenge: approvalChallenge(id, dev.id, r.agent_nonce ?? "", "approved", signedMinutes, nonce) });
          return {
            credential_id: phone.id,
            authenticator_data: resp.response.authenticatorData,
            client_data_json: resp.response.clientDataJSON,
            signature: resp.response.signature,
          };
        };
        if (mode === "valid") assertion = signWith(phone, minutes);
        else if (mode === "unpinned") assertion = signWith(new SoftAuthenticator(RP_ID, ORIGIN).impersonate(phone.id), minutes);
        else if (mode === "minutes") assertion = signWith(phone, 1); // admin approved 1 min; server says otherwise
        else if (mode.startsWith("replay:")) {
          const old = db.prepare<[string], RequestRow>("SELECT * FROM requests WHERE id = ?").get(mode.slice(7));
          if (!old?.assertion_json || !old.decision_nonce) throw new Error("nothing to replay");
          assertion = JSON.parse(old.assertion_json);
          nonce = old.decision_nonce;
        } else throw new Error(`unknown mode ${mode}`);
        const decided_at = Math.floor(Date.now() / 1000) + Number(offsetArg);
        const d = { request_id: id, device_id: dev.id, decision: "approved", minutes, nonce, decided_at } as const;
        db.prepare(
          "UPDATE requests SET status='approved', decided_at=?, decided_minutes=?, decision_nonce=?, decision_sig=?, assertion_json=? WHERE id=?",
        ).run(decided_at, minutes, nonce, signDecision(dev.hmac_secret, d), JSON.stringify(assertion), id);
        return { id, mode, minutes, decided_at };
      } finally {
        db.close();
      }
    }
    case "install-code": {
      const db = openDb(process.env.DB_PATH!);
      const d = db.prepare<[string], DeviceRow>("SELECT * FROM devices WHERE id = ?").get(args[0]!);
      if (!d) throw new Error(`no device ${args[0]}`);
      const c = newInstallCode(db, Date.now(), d, "ci", undefined, ORIGIN);
      db.close();
      writeFileSync(args[1]!, c.cmd_file);
      return { code: c.code, command: c.command };
    }
    case "latest":
    case "report": {
      const db = openDb(process.env.DB_PATH ?? "./data/elevate.db");
      try {
        if (cmd === "report") {
          const r = db.prepare<[string], RequestRow>("SELECT * FROM requests WHERE id = ?").get(args[0]!);
          return r?.report_json ? JSON.parse(r.report_json) : null;
        }
        const r = db
          .prepare<[string], RequestRow>("SELECT * FROM requests WHERE device_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1")
          .get(args[0]!);
        return r ? { id: r.id, status: r.status, windows_user: r.windows_user, reason: r.reason, minutes: r.requested_minutes, once: r.once === 1 } : null;
      } finally {
        db.close();
      }
    }
    default:
      throw new Error("usage: see the comment at the top of scripts/ci-tool.ts");
  }
}

main().then(
  (out) => console.log(JSON.stringify(out ?? null)),
  (e: unknown) => {
    console.error(e instanceof Error ? e.message : e);
    process.exit(1);
  },
);
