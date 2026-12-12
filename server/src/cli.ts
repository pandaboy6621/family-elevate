import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { newInstallCode } from "./agent.js";
import { openDb, type DeviceRow } from "./db.js";
import { addDevice, revokeDevice } from "./devices.js";
import { bundleFingerprint, encodeBundle, exportBundle } from "./passkeyBundle.js";
import { createEnrollToken, listPasskeys, passkeyCount, removePasskey } from "./webauthn.js";
import { bundlePasskeys, cliListUsers, cliResetUser } from "./users.js";

const USAGE = `Usage: npm run cli -- <command> [args]

  add-device <name>       Register a family PC. Prints its id and secret ONCE.
  install-code <device-id>
                          Print a one-time install code (valid 24 h) and the PowerShell
                          command that installs the agent on that PC without the repository.
  revoke-device <id>      Revoke a device; its requests are refused from then on.
  list-devices            List devices (never prints secrets).
  list-passkeys           List registered passkeys.
  remove-passkey <id>     Remove a passkey (full credential id or a unique prefix).
  export-passkeys [device-id]
                          Print the passkey bundle to pin on a PC: its approvers' and every
                          admin's passkeys (install.ps1 -Passkeys, or update-passkeys.ps1).
                          Without a device id: the admins' only, for a new PC.
  list-users              List users, roles, status, PCs and passkey counts.
  reset-user <username> [--remove-passkeys]
                          Print a new setup code (valid 24 h) for a user, e.g. an admin who
                          lost every passkey. Sign in with it under "First time?" at /enroll.
  enroll-token            Print a one-time token (valid 30 min) for /enroll. Only works
                          while no passkey is registered: remove lost ones first.
  audit [count]           Show the newest audit log entries (default 50), oldest first.
  audit --request <id>    Show every audit entry for one request.
`;

function main(argv: string[]): number {
  const [cmd, ...args] = argv;
  const dbPath = process.env.DB_PATH ?? "./data/elevate.db";
  mkdirSync(dirname(dbPath), { recursive: true });
  const db = openDb(dbPath);
  try {
    switch (cmd) {
      case "add-device": {
        const name = args.join(" ").trim();
        if (!name) return usage();
        const { id, secret } = addDevice(db, name);
        console.log(`Device added: ${name}`);
        console.log(`  DeviceId:     ${id}`);
        console.log(`  DeviceSecret: ${secret}`);
        console.log("The secret is shown once. Pass both to install.ps1 on that PC.");
        return 0;
      }
      case "install-code": {
        if (!args[0]) return usage();
        const origin = process.env.ORIGIN;
        if (!origin) {
          console.error("ORIGIN must be set (it is inside the container).");
          return 1;
        }
        const d = db.prepare<[string], DeviceRow>("SELECT * FROM devices WHERE id = ? AND revoked = 0").get(args[0]);
        if (!d) {
          console.error(`No active device ${args[0]}`);
          return 1;
        }
        const c = newInstallCode(db, Date.now(), d, "cli", undefined, origin);
        console.log(`Install code for ${d.name}: ${c.code}  (one use, until ${new Date(c.expires_at).toISOString()})`);
        console.log("On the PC, in Windows PowerShell as an administrator:");
        console.log(`  ${c.command}`);
        console.log("Using it gives the PC a new device secret; an earlier install of this PC stops working.");
        return 0;
      }
      case "revoke-device": {
        if (!args[0]) return usage();
        if (revokeDevice(db, args[0])) {
          console.log(`Revoked ${args[0]}`);
          return 0;
        }
        console.error(`No active device ${args[0]}`);
        return 1;
      }
      case "list-devices": {
        const rows = db
          .prepare<[], Omit<DeviceRow, "hmac_secret">>(
            "SELECT id, name, created_at, revoked FROM devices ORDER BY created_at",
          )
          .all();
        for (const r of rows) {
          const when = new Date(r.created_at * 1000).toISOString();
          console.log(`${r.id}  ${r.revoked ? "REVOKED" : "active "}  ${when}  ${r.name}`);
        }
        if (rows.length === 0) console.log("(no devices)");
        return 0;
      }
      case "list-passkeys": {
        const rows = listPasskeys(db);
        for (const p of rows) {
          console.log(`${p.credential_id}  ${new Date(p.created_at * 1000).toISOString()}  ${p.label}`);
        }
        if (rows.length === 0) console.log("(no passkeys)");
        return 0;
      }
      case "remove-passkey": {
        if (!args[0]) return usage();
        try {
          const pk = removePasskey(db, args[0]);
          console.log(`Removed passkey "${pk.label}". ${passkeyCount(db)} remaining.`);
          return 0;
        } catch (e) {
          console.error((e as Error).message);
          return 1;
        }
      }
      case "export-passkeys": {
        const rpID = process.env.RP_ID;
        const origin = process.env.ORIGIN;
        if (!rpID || !origin) {
          console.error("RP_ID and ORIGIN must be set (they are inside the container).");
          return 1;
        }
        const deviceId = args[0];
        if (deviceId && !db.prepare("SELECT 1 FROM devices WHERE id = ? AND revoked = 0").get(deviceId)) {
          console.error(`No active device ${deviceId} (see list-devices).`);
          return 1;
        }
        const bundle = exportBundle(bundlePasskeys(db, deviceId), rpID, origin);
        if (bundle.keys.length === 0) {
          console.error("No passkeys registered yet: enroll one at /enroll first.");
          return 1;
        }
        // Bundle alone on stdout, details on stderr, so it can be captured cleanly.
        console.error(`${bundle.keys.length} passkey(s): ${bundle.keys.map((k) => k.label).join(", ")}`);
        console.error(`Fingerprint: ${bundleFingerprint(bundle)}  (install.ps1 prints the same)`);
        console.log(encodeBundle(bundle));
        return 0;
      }
      case "list-users": {
        for (const u of cliListUsers(db)) {
          const pcs = u.role === "admin" ? "every PC" : u.devices || "no PCs";
          console.log(`${u.username.padEnd(16)} ${u.role.padEnd(8)} ${u.status.padEnd(8)} ${String(u.passkeys).padStart(2)} passkey(s)  ${pcs}  (${u.display_name})`);
        }
        return 0;
      }
      case "reset-user": {
        if (!args[0]) return usage();
        try {
          const s = cliResetUser(db, args[0], args.includes("--remove-passkeys"));
          console.log(`Setup code for ${s.username} (valid until ${new Date(s.expires_at).toISOString()}).`);
          console.log("Add it to an authenticator app with this key or URI, then use \"First time?\" at /enroll:");
          console.log(`  Key: ${s.secret}`);
          console.log(`  URI: ${s.uri}`);
          return 0;
        } catch (e) {
          console.error((e as Error).message);
          return 1;
        }
      }
      case "enroll-token": {
        const n = passkeyCount(db);
        if (n > 0) {
          console.error(
            `${n} passkey(s) are registered, so a token won't be accepted. Add a passkey at /enroll ` +
              "using an existing one, or remove lost passkeys with remove-passkey first.",
          );
          return 1;
        }
        const { token, expiresAt } = createEnrollToken(db);
        console.log(`Enrollment token (one use, expires ${new Date(expiresAt).toISOString()}):`);
        console.log(`  ${token}`);
        return 0;
      }
      case "audit": {
        type Row = { ts: number; event: string; device_id: string | null; request_id: string | null; ip: string | null; detail: string | null };
        let rows: Row[];
        if (args[0] === "--request") {
          if (!args[1]) return usage();
          rows = db.prepare<[string], Row>("SELECT * FROM audit_log WHERE request_id = ? ORDER BY id").all(args[1]);
        } else {
          const n = args[0] === undefined ? 50 : Number(args[0]);
          if (!Number.isInteger(n) || n < 1) return usage();
          rows = db.prepare<[number], Row>("SELECT * FROM (SELECT * FROM audit_log ORDER BY id DESC LIMIT ?) ORDER BY id").all(n);
        }
        const names = new Map(
          db.prepare<[], { id: string; name: string }>("SELECT id, name FROM devices").all().map((d) => [d.id, d.name]),
        );
        for (const r of rows) {
          const parts = [new Date(r.ts).toISOString().replace("T", " ").slice(0, 19) + "Z", r.event.padEnd(24)];
          if (r.device_id) parts.push(`[${names.get(r.device_id) ?? r.device_id}]`);
          if (r.request_id) parts.push(`req=${r.request_id}`);
          if (r.ip) parts.push(`ip=${r.ip}`);
          if (r.detail && r.detail !== "{}" && r.detail !== "null") parts.push(r.detail);
          console.log(parts.join("  "));
        }
        if (rows.length === 0) console.log("(no audit entries)");
        return 0;
      }
      default:
        return usage();
    }
  } finally {
    db.close();
  }
}

function usage(): number {
  console.error(USAGE);
  return 2;
}

process.exitCode = main(process.argv.slice(2));
