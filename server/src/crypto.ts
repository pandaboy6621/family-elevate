import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * Device request signing (the Windows agent implements the same thing in PowerShell 5.1):
 *
 *   key           = hex-decode(device secret)            (32 bytes)
 *   string_to_sign = METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + hex(sha256(body))
 *   X-Signature   = lowercase hex(HMAC-SHA256(key, utf8(string_to_sign)))
 *
 * PATH is the request target exactly as sent (path plus any query string).
 * TIMESTAMP is unix seconds, sent in X-Timestamp. An empty body hashes as sha256("").
 */
export function stringToSign(method: string, path: string, timestamp: string, bodySha256Hex: string): string {
  return `${method.toUpperCase()}\n${path}\n${timestamp}\n${bodySha256Hex}`;
}

export function sha256Hex(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

export function hmacHex(secretHex: string, message: string): string {
  return createHmac("sha256", Buffer.from(secretHex, "hex")).update(message, "utf8").digest("hex");
}

const HEX64 = /^[0-9a-f]{64}$/;

/** Constant-time comparison of two 64-char lowercase hex strings. */
export function hexEqual(a: string, b: string): boolean {
  if (!HEX64.test(a) || !HEX64.test(b)) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

/** 128-bit random, URL-safe. */
export function newRequestId(): string {
  return randomBytes(16).toString("base64url");
}

export function newDeviceId(): string {
  return "dev_" + randomBytes(16).toString("base64url");
}

export function newDeviceSecret(): string {
  return randomBytes(32).toString("hex");
}

export function newNonce(): string {
  return randomBytes(16).toString("hex");
}

export interface Decision {
  request_id: string;
  device_id: string;
  decision: "approved" | "denied";
  minutes: number;
  nonce: string;
  decided_at: number; // unix seconds
}

/**
 * Canonical form of a decision for signing. Pipe-separated fixed field order so the
 * PowerShell agent can rebuild it without a JSON canonicaliser. No field can contain "|":
 * ids are base64url/hex, decision is an enum, the rest are integers.
 */
export function decisionString(d: Decision): string {
  return ["v1", d.request_id, d.device_id, d.decision, d.minutes, d.nonce, d.decided_at].join("|");
}

export function signDecision(secretHex: string, d: Decision): string {
  return hmacHex(secretHex, decisionString(d));
}
