import { audit } from "./audit.js";
import { newDeviceId, newDeviceSecret } from "./crypto.js";
import type { DB } from "./db.js";

export function addDevice(db: DB, name: string, nowMs = Date.now(), via: "cli" | "web" = "cli") {
  const id = newDeviceId();
  const secret = newDeviceSecret();
  db.prepare("INSERT INTO devices (id, name, hmac_secret, created_at) VALUES (?, ?, ?, ?)").run(
    id,
    name,
    secret,
    Math.floor(nowMs / 1000),
  );
  // The web caller audits with more context (who, approvers).
  if (via === "cli") audit(db, nowMs, { event: "device.added", deviceId: id, detail: { name, via } });
  return { id, secret };
}

export function revokeDevice(db: DB, id: string, nowMs = Date.now(), via: "cli" | "web" = "cli", ip?: string, by?: string): boolean {
  const changed = db.prepare("UPDATE devices SET revoked = 1 WHERE id = ? AND revoked = 0").run(id).changes === 1;
  if (changed) audit(db, nowMs, { event: "device.revoked", deviceId: id, ip, detail: { via, ...(by ? { by } : {}) } });
  return changed;
}
