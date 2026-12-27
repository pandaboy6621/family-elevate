import type { AgentBundle } from "./agent.js";
import { audit } from "./audit.js";
import type { DB, DeviceRow } from "./db.js";

/**
 * Agent check-in: each PC reports its version about once an hour and hears about a newer agent.
 * The server only passes on the release's signed manifest. The PC checks the signature against
 * the update key pinned at install, so a compromised server can't push code to it.
 */
export const checkInSchema = {
  body: {
    type: "object",
    additionalProperties: false,
    required: ["agent_version", "unattended"],
    properties: {
      agent_version: { type: "string", pattern: "^[0-9]{1,5}\\.[0-9]{1,5}\\.[0-9]{1,5}$" },
      unattended: { type: "boolean" },
    },
  },
} as const;

export interface CheckIn {
  agent_version: string;
  unattended: boolean;
}

export function recordCheckIn(db: DB, nowMs: number, device: DeviceRow, body: CheckIn, agent: AgentBundle, ip?: string) {
  db.prepare("UPDATE devices SET last_seen_at = ?, agent_version = ?, unattended = ? WHERE id = ?").run(
    Math.floor(nowMs / 1000),
    body.agent_version,
    body.unattended ? 1 : 0,
    device.id,
  );
  // Hourly check-ins aren't audited; changes are.
  if (device.agent_version !== body.agent_version) {
    audit(db, nowMs, { event: "device.agent_version", deviceId: device.id, ip, detail: { from: device.agent_version, to: body.agent_version } });
  }
  if ((device.unattended === 1) !== body.unattended) {
    audit(db, nowMs, { event: "device.unattended", deviceId: device.id, ip, detail: { on: body.unattended } });
  }
  const u = agent.update;
  return { update: u && u.version !== body.agent_version ? u : null };
}
