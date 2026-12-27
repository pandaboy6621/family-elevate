import { createHash, randomInt } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { audit } from "./audit.js";
import { newDeviceSecret } from "./crypto.js";
import type { DB, DeviceRow } from "./db.js";
import { emitAccount } from "./events.js";
import { FlowError } from "./flow.js";
import { bundleFingerprint, encodeBundle, exportBundle } from "./passkeyBundle.js";
import { bundlePasskeys } from "./users.js";

/**
 * Installing a PC without copying the repository: the admin makes a one-time install code on the
 * account page; the PC runs /agent/setup.ps1 with it, which trades the code (POST /agent/claim)
 * for a fresh device secret, the PC's passkey bundle and the agent files, then runs install.ps1.
 * The secret is created at claim time and only ever travels to the PC.
 */

export const INSTALL_CODE_TTL_MS = 24 * 60 * 60 * 1000;
// No 0/O, 1/I/L, U: easy to read out and type. 30 symbols x 20 = 98 bits.
const ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789";
const CODE_LEN = 20;

/** Every file install.ps1 needs next to it. setup.ps1 is served on its own. */
export const AGENT_FILES = [
  "install.ps1",
  "FamilyElevate.Common.psm1",
  "FamilyElevate.User.psm1",
  "Agent.ps1",
  "Notifier.ps1",
  "RequestAdmin.ps1",
  "RequestAdmin.vbs",
  "uninstall.ps1",
  "update-passkeys.ps1",
  "set-uac-account.ps1",
  "unattended-mode.ps1",
  "update-key.json",
] as const;

/** Sent when present: the UAC prompt tile, built by CI on Windows (windows/credprov/bin in a checkout). */
export const OPTIONAL_AGENT_FILES = ["FamilyElevateCP.dll"] as const;

/** The release's signed file list (scripts/sign-agent.ts). Only in images built from a release tag. */
export const MANIFEST_FILE = "agent-manifest.json";
export const SIGNATURE_FILE = "agent-manifest.sig";

export interface AgentUpdate {
  version: string;
  manifest: string; // base64, the exact signed bytes
  signature: string; // base64url, ECDSA P-256 / SHA-256 (DER)
}

export interface AgentFile {
  name: string;
  sha256: string;
  data: string; // base64
}

export interface AgentBundle {
  setup: Buffer;
  files: AgentFile[];
  /** What PCs may update themselves to, or null when this build isn't a signed release. */
  update: AgentUpdate | null;
}

/** The Windows agent: /app/agent in the image, ../windows in the repository. */
const warnedMissing = new Set<string>();

export function loadAgent(dir = process.env.AGENT_DIR): AgentBundle {
  const candidates = dir
    ? [dir]
    : [fileURLToPath(new URL("../agent/", import.meta.url)), fileURLToPath(new URL("../../windows/", import.meta.url))];
  const root = candidates.find((d) => existsSync(`${d}/install.ps1`) && existsSync(`${d}/setup.ps1`));
  if (!root) throw new Error(`Windows agent files not found (looked in ${candidates.join(", ")}); set AGENT_DIR`);
  const file = (name: string, path: string) => {
    const body = readFileSync(path);
    return { name, sha256: createHash("sha256").update(body).digest("hex"), data: body.toString("base64") };
  };
  const files = AGENT_FILES.map((name) => file(name, `${root}/${name}`));
  for (const name of OPTIONAL_AGENT_FILES) {
    const path = findBuilt(root, name);
    if (path) files.push(file(name, path));
    else if (!warnedMissing.has(name)) {
      warnedMissing.add(name);
      console.warn(`${name} not found next to the agent files: PCs set up now get no UAC prompt tile`);
    }
  }
  const update = loadUpdate(root, files);
  // Installed with the rest, so the PC knows which version it has.
  if (update) for (const name of [MANIFEST_FILE, SIGNATURE_FILE]) files.push(file(name, findBuilt(root, name)!));
  return { setup: readFileSync(`${root}/setup.ps1`), files, update };
}

/** Build output: next to the scripts in the image, in credprov/bin in a checkout. */
function findBuilt(root: string, name: string): string | undefined {
  return [`${root}/${name}`, `${root}/credprov/bin/${name}`].find((p) => existsSync(p));
}

function loadUpdate(root: string, files: AgentFile[]): AgentUpdate | null {
  const m = findBuilt(root, MANIFEST_FILE);
  const s = findBuilt(root, SIGNATURE_FILE);
  if (!m || !s) return null;
  const raw = readFileSync(m);
  const list = (fs: { name: string; sha256: string }[]) => fs.map((f) => `${f.name}:${f.sha256}`).sort().join();
  const parsed = JSON.parse(raw.toString("utf8")) as { version: string; files: { name: string; sha256: string }[] };
  if (list(parsed.files) !== list(files)) {
    console.warn("The signed agent manifest doesn't match the agent files: PCs won't be offered this update");
    return null;
  }
  return { version: parsed.version, manifest: raw.toString("base64"), signature: readFileSync(s, "utf8").trim() };
}

function hashCode(code: string): string {
  return createHash("sha256").update(code).digest("hex");
}

/** Uppercase, separators dropped; undefined unless it's a well-formed code. */
export function normalizeCode(v: unknown): string | undefined {
  if (typeof v !== "string" || v.length > 64) return undefined;
  const c = v.toUpperCase().replace(/[\s-]/g, "");
  if (c.length !== CODE_LEN) return undefined;
  for (const ch of c) if (!ALPHABET.includes(ch)) return undefined;
  return c;
}

function newCode(): string {
  let c = "";
  for (let i = 0; i < CODE_LEN; i++) c += ALPHABET[randomInt(ALPHABET.length)];
  return c;
}

function formatCode(c: string): string {
  return c.match(/.{5}/g)!.join("-");
}

/** Names that are safe on a `rem` line and in a file name. */
function cmdSafe(name: string): string {
  return name.replace(/[^A-Za-z0-9 ._-]/g, "").trim().slice(0, 60) || "PC";
}

/** The admin PowerShell one-liner. */
export function manualCommand(origin: string, code: string): string {
  return `& ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing '${origin}/agent/setup.ps1'))) -ServerUrl '${origin}' -Code '${code}'`;
}

/** A double-click installer: asks for administrator rights, then runs setup.ps1 with the code. */
export function installerCmd(origin: string, code: string, deviceName: string, expiresAtMs: number): string {
  const until = new Date(expiresAtMs).toISOString().replace("T", " ").slice(0, 16);
  const ps = "%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
  const ps64 = "%SystemRoot%\\Sysnative\\WindowsPowerShell\\v1.0\\powershell.exe";
  const lines = [
    "@echo off",
    `rem Family Elevate installer for: ${cmdSafe(deviceName)}`,
    `rem One-time install code, valid until ${until} UTC. Delete this file after use.`,
    "setlocal",
    "net session >nul 2>&1",
    "if errorlevel 1 goto elevate",
    `set "PS=${ps}"`,
    // A 32-bit cmd.exe would start 32-bit PowerShell; the agent needs 64-bit.
    `if exist "${ps64}" set "PS=${ps64}"`,
    `"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; ${manualCommand(origin, code)}"`,
    "echo.",
    "pause",
    "exit /b",
    ":elevate",
    "echo Asking for administrator permission...",
    'set "FE_SELF=%~f0"',
    'powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath $env:FE_SELF"',
    "exit /b",
    "",
  ];
  return lines.join("\r\n");
}

export function installerFileName(deviceName: string): string {
  return `FamilyElevate-Install-${cmdSafe(deviceName).replace(/[ .]+/g, "-")}.cmd`;
}

/** A new install code for a PC. Any earlier unused code for it stops working. */
export function newInstallCode(db: DB, nowMs: number, device: DeviceRow, by: string, ip?: string, origin = "") {
  const code = formatCode(newCode());
  const expires_at = nowMs + INSTALL_CODE_TTL_MS;
  db.transaction(() => {
    db.prepare("DELETE FROM install_codes WHERE device_id = ? AND used_at IS NULL").run(device.id);
    db.prepare("INSERT INTO install_codes (code_hash, device_id, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?)").run(
      hashCode(normalizeCode(code)!),
      device.id,
      by,
      nowMs,
      expires_at,
    );
  })();
  audit(db, nowMs, { event: "device.install_code", deviceId: device.id, ip, detail: { by, expires_at } });
  return {
    code,
    expires_at,
    command: manualCommand(origin, code),
    cmd_file: installerCmd(origin, code, device.name, expires_at),
    file_name: installerFileName(device.name),
  };
}

/** When a PC's current install code runs out, if it has an unused one. */
export function pendingInstallExpiry(db: DB, nowMs: number, deviceId: string): number | null {
  const r = db
    .prepare<[string, number], { e: number }>("SELECT MAX(expires_at) AS e FROM install_codes WHERE device_id = ? AND used_at IS NULL AND expires_at > ?")
    .get(deviceId, nowMs);
  return r?.e ?? null;
}

interface ClaimRow {
  code_hash: string;
  device_id: string;
  created_by: string;
  expires_at: number;
  used_at: number | null;
}

/** The PC trades its code for a fresh secret, its passkey bundle and the agent files. */
export function claimInstall(
  db: DB,
  cfg: { rpID: string; origin: string },
  agent: AgentBundle,
  nowMs: number,
  body: { code?: unknown },
  ip?: string,
) {
  const code = normalizeCode(body.code);
  const row = code
    ? db.prepare<[string], ClaimRow>("SELECT * FROM install_codes WHERE code_hash = ?").get(hashCode(code))
    : undefined;
  const device = row ? db.prepare<[string], DeviceRow>("SELECT * FROM devices WHERE id = ?").get(row.device_id) : undefined;
  const reason = !code ? "malformed" : !row || !device ? "unknown" : row.used_at ? "used" : row.expires_at <= nowMs ? "expired" : device.revoked ? "revoked" : "";
  if (reason) {
    audit(db, nowMs, { event: "device.install_failed", deviceId: device?.id ?? null, ip, detail: { reason } });
    // One answer for every case, so a guess learns nothing.
    throw new FlowError(401, "code_invalid");
  }
  const keys = bundlePasskeys(db, device!.id);
  if (keys.length === 0) throw new FlowError(409, "no_approvers");
  const bundle = exportBundle(keys, cfg.rpID, cfg.origin);

  const secret = newDeviceSecret();
  const claimed = db.transaction(() => {
    const used = db.prepare("UPDATE install_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL").run(nowMs, row!.code_hash).changes;
    if (used !== 1) return false;
    db.prepare("UPDATE devices SET hmac_secret = ?, installed_at = ? WHERE id = ?").run(secret, Math.floor(nowMs / 1000), device!.id);
    return true;
  })();
  if (!claimed) throw new FlowError(401, "code_invalid");

  audit(db, nowMs, { event: "device.installed", deviceId: device!.id, ip, detail: { code_by: row!.created_by } });
  emitAccount({ db, action: "device_installed", subject: device!.name, by: `install code from ${row!.created_by}`, pcsAffected: false });
  return {
    server_url: cfg.origin,
    device_id: device!.id,
    device_name: device!.name,
    device_secret: secret,
    passkeys: encodeBundle(bundle),
    fingerprint: bundleFingerprint(bundle),
    files: agent.files,
  };
}
