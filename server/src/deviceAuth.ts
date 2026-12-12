import type { FastifyReply, FastifyRequest } from "fastify";
import { audit } from "./audit.js";
import { hexEqual, hmacHex, sha256Hex, stringToSign } from "./crypto.js";
import type { DB, DeviceRow } from "./db.js";

export const MAX_CLOCK_SKEW_SECONDS = 300;

const DEVICE_ID_RE = /^dev_[A-Za-z0-9_-]{22}$/;
const TIMESTAMP_RE = /^\d{1,12}$/;
// Used when the device is unknown, so unknown and known devices take the same work.
const DUMMY_SECRET = "0".repeat(64);

declare module "fastify" {
  interface FastifyRequest {
    rawBody?: string;
    device?: DeviceRow;
  }
}

export interface AuthDeps {
  db: DB;
  nowMs: () => number;
}

/**
 * preHandler that authenticates a device with HMAC headers. Every failure is
 * audited and answered with the same generic 401 so a caller learns nothing
 * about which check failed.
 */
export function deviceAuth({ db, nowMs }: AuthDeps) {
  const getDevice = db.prepare<[string], DeviceRow>("SELECT * FROM devices WHERE id = ?");
  const purgeSigs = db.prepare("DELETE FROM device_sigs WHERE seen_at < ?");
  const rememberSig = db.prepare("INSERT OR IGNORE INTO device_sigs (sig, seen_at) VALUES (?, ?)");

  return async function (req: FastifyRequest, reply: FastifyReply) {
    const fail = (reason: string, deviceId?: string) => {
      audit(db, nowMs(), {
        event: "device.auth_failed",
        deviceId: deviceId ?? null,
        ip: req.ip,
        detail: { reason, method: req.method, path: req.url },
      });
      return reply.code(401).send({ error: "unauthorized" });
    };

    const deviceId = header(req, "x-device-id");
    const ts = header(req, "x-timestamp");
    const sig = header(req, "x-signature")?.toLowerCase();

    if (!deviceId || !ts || !sig) return fail("missing_headers");
    if (!DEVICE_ID_RE.test(deviceId)) return fail("malformed_device_id");
    if (!TIMESTAMP_RE.test(ts)) return fail("malformed_timestamp", deviceId);

    const nowSec = Math.floor(nowMs() / 1000);
    if (Math.abs(nowSec - Number(ts)) > MAX_CLOCK_SKEW_SECONDS) {
      return fail("clock_skew", deviceId);
    }

    const device = getDevice.get(deviceId);
    const expected = hmacHex(
      device?.hmac_secret ?? DUMMY_SECRET,
      stringToSign(req.method, req.url, ts, sha256Hex(req.rawBody ?? "")),
    );
    const sigOk = hexEqual(sig, expected);

    if (!device) return fail("unknown_device", deviceId);
    if (device.revoked) return fail("revoked_device", deviceId);
    if (!sigOk) return fail("bad_signature", deviceId);

    // State-changing calls must be unique: an identical signature seen before is a replay.
    // (Polling GETs are harmless to repeat and are not tracked.)
    if (req.method !== "GET") {
      purgeSigs.run(nowMs() - 2 * MAX_CLOCK_SKEW_SECONDS * 1000);
      if (rememberSig.run(sig, nowMs()).changes === 0) return fail("replayed_signature", deviceId);
    }

    req.device = device;
  };
}

function header(req: FastifyRequest, name: string): string | undefined {
  const v = req.headers[name];
  return typeof v === "string" && v.length > 0 && v.length <= 256 ? v : undefined;
}
