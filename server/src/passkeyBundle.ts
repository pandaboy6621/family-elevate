import { createHash } from "node:crypto";
import { isoCBOR } from "@simplewebauthn/server/helpers";
import type { DB, PasskeyRow } from "./db.js";

/**
 * The passkeys a PC trusts, pinned into its config at install. The agent checks every approval's
 * passkey signature against these keys itself, so approvals can't be forged by anyone holding
 * the server or its database.
 *
 * Format: "FEPK1." + base64url(JSON { rp_id, origin, keys: [{ id, label, x, y }] }), with x/y the
 * P-256 public key coordinates (base64url). One line, safe to paste into PowerShell.
 */
export interface PinnedKey {
  id: string;
  label: string;
  x: string;
  y: string;
}

export interface PasskeyBundle {
  rp_id: string;
  origin: string;
  keys: PinnedKey[];
}

export function pinnedKey(pk: PasskeyRow): PinnedKey {
  const cose = isoCBOR.decodeFirst<Map<number, unknown>>(new Uint8Array(pk.public_key));
  const kty = cose.get(1);
  const alg = cose.get(3);
  const crv = cose.get(-1);
  const x = cose.get(-2);
  const y = cose.get(-3);
  if (kty !== 2 || alg !== -7 || crv !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) {
    throw new Error(`passkey "${pk.label}" is not an ES256 (P-256) key; the Windows agent can't verify it`);
  }
  return { id: pk.credential_id, label: pk.label, x: Buffer.from(x).toString("base64url"), y: Buffer.from(y).toString("base64url") };
}

export function encodeBundle(b: PasskeyBundle): string {
  return "FEPK1." + Buffer.from(JSON.stringify(b), "utf8").toString("base64url");
}

export function decodeBundle(s: string): PasskeyBundle {
  if (!s.startsWith("FEPK1.")) throw new Error("not a passkey bundle");
  return JSON.parse(Buffer.from(s.slice(6), "base64url").toString("utf8")) as PasskeyBundle;
}

/** Short fingerprint to compare what a PC has pinned with what the server would export. */
export function bundleFingerprint(b: PasskeyBundle): string {
  const ids = b.keys.map((k) => `${k.id}:${k.x}:${k.y}`).sort().join(",");
  return createHash("sha256").update(`${b.rp_id}|${b.origin}|${ids}`).digest("hex").slice(0, 16);
}

/** Bundle of the given passkeys, or of every registered passkey when given the database. */
export function exportBundle(source: DB | PasskeyRow[], rpID: string, origin: string): PasskeyBundle {
  const rows = Array.isArray(source)
    ? source
    : source.prepare<[], PasskeyRow>("SELECT * FROM passkeys ORDER BY created_at").all();
  return { rp_id: rpID, origin, keys: rows.map(pinnedKey) };
}
