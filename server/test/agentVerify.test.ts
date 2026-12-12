import { createHash, createPublicKey, verify } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { isoCBOR } from "@simplewebauthn/server/helpers";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { hmacHex, sha256Hex, stringToSign } from "../src/crypto.js";
import { openDb, type DB, type PasskeyRow } from "../src/db.js";
import { addDevice } from "../src/devices.js";
import { bundleFingerprint, decodeBundle, encodeBundle, exportBundle, pinnedKey, type PasskeyBundle } from "../src/passkeyBundle.js";
import { createRequest } from "../src/requests.js";
import { approvalChallenge } from "../src/webauthn.js";
import { SoftAuthenticator } from "./softAuthenticator.js";

/**
 * The Windows agent checks approvals itself, with only (a) the passkey bundle pinned at install,
 * (b) its own pending request (incl. the agent nonce it chose) and (c) what GET /api/requests/:id
 * returns. This is a TypeScript twin of Test-FEAssertion, run against the real approval flow.
 */

const RP_ID = "elevate.example.test";
const ORIGIN = `https://${RP_ID}`;
const ENV_TOKEN = "env-token-0123456789abcdefghijklmnopqrstuvwxyz";
const AGENT_NONCE = "0123456789abcdef0123456789abcdef";

let db: DB;
let app: FastifyInstance;
let clock: number;
let dev: { id: string; secret: string };
let phone: SoftAuthenticator;

beforeEach(async () => {
  db = openDb(":memory:");
  clock = Date.UTC(2026, 11, 10, 12, 0, 0);
  app = buildApp({ db, nowMs: () => clock, webauthn: { rpID: RP_ID, origin: ORIGIN, enrollToken: ENV_TOKEN } });
  await app.ready();
  dev = addDevice(db, "Mum's PC", clock);
  phone = new SoftAuthenticator(RP_ID, ORIGIN);
  const opts = await post("/enroll/options", { token: ENV_TOKEN, label: "iPhone" });
  expect((await post("/enroll/verify", { response: phone.register(opts.json()) })).statusCode).toBe(200);
});

afterEach(async () => {
  await app.close();
  db.close();
});

function post(url: string, body: unknown) {
  return app.inject({ method: "POST", url, headers: { "content-type": "application/json", origin: ORIGIN }, payload: JSON.stringify(body) });
}

function newRequest(nonce = AGENT_NONCE) {
  const r = createRequest(db, clock, dev.id, { windows_user: "PC\\alice", reason: "Install printer driver", requested_minutes: 30, agent_nonce: nonce }, "ip");
  if (!r.ok) throw new Error(r.error);
  return r.request.id;
}

async function approve(id: string, minutes: number, decision: "approved" | "denied" = "approved") {
  const opts = await post(`/r/${id}/options`, { decision, minutes });
  expect(opts.statusCode).toBe(200);
  expect((await post(`/r/${id}/verify`, { decision, minutes, response: phone.assert(opts.json()) })).statusCode).toBe(200);
}

async function deviceView(id: string) {
  const url = `/api/requests/${id}`;
  const ts = String(Math.floor(clock / 1000));
  const res = await app.inject({
    method: "GET",
    url,
    headers: { "x-device-id": dev.id, "x-timestamp": ts, "x-signature": hmacHex(dev.secret, stringToSign("GET", url, ts, sha256Hex(""))) },
  });
  return res.json();
}

type View = { id: string; decision: { decision: "approved" | "denied"; minutes: number; nonce: string; assertion: Record<string, string> } };

/** Twin of the agent's Test-FEAssertion. Returns "ok" or the reason. */
function agentVerify(view: View, pending: { requestId: string; deviceId: string; agentNonce: string }, bundle: PasskeyBundle): string {
  const d = view.decision;
  const a = d.assertion;
  if (!a) return "no_assertion";
  const key = bundle.keys.find((k) => k.id === a.credential_id);
  if (!key) return "unknown_passkey";
  const cdjBytes = Buffer.from(a.client_data_json!, "base64url");
  const cdj = JSON.parse(cdjBytes.toString("utf8"));
  if (cdj.type !== "webauthn.get") return "bad_type";
  const expected = approvalChallenge(pending.requestId, pending.deviceId, pending.agentNonce, d.decision, d.minutes, d.nonce);
  if (cdj.challenge !== expected) return "challenge_mismatch";
  if (cdj.origin !== bundle.origin || cdj.crossOrigin === true) return "bad_origin";
  const ad = Buffer.from(a.authenticator_data!, "base64url");
  if (ad.length < 37) return "bad_authenticator_data";
  if (!ad.subarray(0, 32).equals(createHash("sha256").update(bundle.rp_id).digest())) return "bad_rp";
  if ((ad[32]! & 0x05) !== 0x05) return "no_user_verification";
  const pub = createPublicKey({ key: { kty: "EC", crv: "P-256", x: key.x, y: key.y }, format: "jwk" });
  const signed = Buffer.concat([ad, createHash("sha256").update(cdjBytes).digest()]);
  if (!verify("sha256", signed, pub, Buffer.from(a.signature!, "base64url"))) return "bad_assertion_signature";
  return "ok";
}

describe("approvals the agent can check without trusting the server", () => {
  it("the device view carries the passkey assertion, which verifies against the pinned bundle", async () => {
    const id = newRequest();
    await approve(id, 15);
    const view = await deviceView(id);
    const bundle = decodeBundle(encodeBundle(exportBundle(db, RP_ID, ORIGIN)));
    expect(view.decision.assertion.credential_id).toBe(phone.id);
    expect(agentVerify(view, { requestId: id, deviceId: dev.id, agentNonce: AGENT_NONCE }, bundle)).toBe("ok");
  });

  it("refuses anything a compromised server could change", async () => {
    const id = newRequest();
    await approve(id, 5);
    const view: View = await deviceView(id);
    const bundle = exportBundle(db, RP_ID, ORIGIN);
    const pending = { requestId: id, deviceId: dev.id, agentNonce: AGENT_NONCE };
    const tweak = (f: (v: View) => void) => {
      const v = structuredClone(view);
      f(v);
      return agentVerify(v, pending, bundle);
    };
    expect(tweak((v) => (v.decision.minutes = 60))).toBe("challenge_mismatch");
    expect(tweak((v) => (v.decision.nonce = "f".repeat(32)))).toBe("challenge_mismatch");
    expect(agentVerify(view, { ...pending, agentNonce: "f".repeat(32) }, bundle)).toBe("challenge_mismatch");
    expect(agentVerify(view, { ...pending, deviceId: "dev_other" }, bundle)).toBe("challenge_mismatch");
    expect(agentVerify(view, { ...pending, requestId: "AAAAAAAAAAAAAAAAAAAAAA" }, bundle)).toBe("challenge_mismatch");
    expect(agentVerify(view, pending, { ...bundle, keys: [] })).toBe("unknown_passkey");
    expect(agentVerify(view, pending, { ...bundle, origin: "https://evil.example" })).toBe("bad_origin");
    expect(agentVerify(view, pending, { ...bundle, rp_id: "evil.example" })).toBe("bad_rp");
    // A key the PC never pinned, presented under the pinned key's id.
    const forger = new SoftAuthenticator(RP_ID, ORIGIN);
    const forged = forger.assert({ challenge: approvalChallenge(id, dev.id, AGENT_NONCE, "approved", 60, view.decision.nonce) });
    expect(
      tweak((v) => {
        v.decision.minutes = 60;
        v.decision.assertion = { ...v.decision.assertion, ...{ authenticator_data: forged.response.authenticatorData, client_data_json: forged.response.clientDataJSON, signature: forged.response.signature } };
      }),
    ).toBe("bad_assertion_signature");
  });

  it("an approval for one request can't be replayed onto another", async () => {
    const first = newRequest("1".repeat(32));
    await approve(first, 15);
    const old = await deviceView(first);
    const second = newRequest("2".repeat(32));
    const bundle = exportBundle(db, RP_ID, ORIGIN);
    // A malicious server reuses the old assertion and even the old request id.
    const replay = { ...old, id: second };
    expect(agentVerify(replay, { requestId: second, deviceId: dev.id, agentNonce: "2".repeat(32) }, bundle)).toBe("challenge_mismatch");
    expect(agentVerify(old, { requestId: first, deviceId: dev.id, agentNonce: "2".repeat(32) }, bundle)).toBe("challenge_mismatch");
  });

  it("a denial is also passkey-signed, and can't be presented as an approval", async () => {
    const id = newRequest();
    await approve(id, 0, "denied");
    const view: View = await deviceView(id);
    expect(view.decision.decision).toBe("denied");
    const bundle = exportBundle(db, RP_ID, ORIGIN);
    const pending = { requestId: id, deviceId: dev.id, agentNonce: AGENT_NONCE };
    expect(agentVerify(view, pending, bundle)).toBe("ok");
    const flipped = structuredClone(view);
    flipped.decision.decision = "approved";
    flipped.decision.minutes = 60;
    expect(agentVerify(flipped, pending, bundle)).toBe("challenge_mismatch");
  });
});

describe("approval challenge", () => {
  it("matches a fixed vector (pinned for the PowerShell agent)", () => {
    expect(
      approvalChallenge("AAAAAAAAAAAAAAAAAAAAAA", "dev_BBBBBBBBBBBBBBBBBBBBBB", "0123456789abcdef0123456789abcdef", "approved", 15, "fedcba9876543210fedcba9876543210"),
    ).toBe("6XwEW9J5jnR0_cK0PUNYRfy4H9BN0cCZDn5f1Y4uGzQ");
  });
});

describe("passkey bundle", () => {
  it("round-trips and has a stable fingerprint", () => {
    const b = exportBundle(db, RP_ID, ORIGIN);
    expect(b.keys).toHaveLength(1);
    expect(b.keys[0]!.label).toBe("iPhone");
    const s = encodeBundle(b);
    expect(s).toMatch(/^FEPK1\.[A-Za-z0-9_-]+$/);
    expect(decodeBundle(s)).toEqual(b);
    expect(bundleFingerprint(decodeBundle(s))).toBe(bundleFingerprint(b));
    expect(bundleFingerprint({ ...b, origin: "https://other.example" })).not.toBe(bundleFingerprint(b));
  });

  it("refuses keys the agent can't verify (non-ES256)", () => {
    const rsa = isoCBOR.encode(new Map<number, number | Uint8Array>([[1, 3], [3, -257], [-1, new Uint8Array(256)], [-2, new Uint8Array([1, 0, 1])]]));
    const row = { credential_id: "x", public_key: Buffer.from(rsa), counter: 0, transports: null, label: "Windows Hello", created_at: 0 } as PasskeyRow;
    expect(() => pinnedKey(row)).toThrow(/not an ES256/);
  });

  it("registration offers ES256 only", async () => {
    const res = await post("/enroll/unlock-options", {});
    // A passkey exists, so new ones need an existing passkey; check the registration options instead.
    expect(res.statusCode).toBe(200);
    const auth = phone.assert(res.json());
    const unlocked = await post("/enroll/unlock", { response: auth });
    expect(unlocked.statusCode).toBe(200);
    const opts = await post("/enroll/options", { session: unlocked.json().session, label: "Mac" });
    expect(opts.statusCode).toBe(200);
    expect(opts.json().pubKeyCredParams).toEqual([{ type: "public-key", alg: -7 }]);
  });
});
