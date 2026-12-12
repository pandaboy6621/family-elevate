import { createHash, timingSafeEqual } from "node:crypto";
import { audit } from "./audit.js";
import type { DB } from "./db.js";

/** An expected refusal: becomes { error: code } with this HTTP status. */
export class FlowError extends Error {
  constructor(
    public status: number,
    public code: string,
  ) {
    super(code);
  }
}

export const sha256hex = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

export function safeEq(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

/** 1–50 printable characters, trimmed. Used for passkey labels and display names. */
export function cleanLabel(label: unknown, code = "invalid_label"): string {
  if (typeof label !== "string") throw new FlowError(400, code);
  const l = label.trim();
  if (l.length < 1 || l.length > 50 || /[\u0000-\u001f\u007f]/.test(l)) throw new FlowError(400, code);
  return l;
}

/** Audit any refusal from the account pages, and keep verifier internals out of the reply. */
export async function withEnrollAudit<T>(db: DB, nowMs: number, ip: string, fn: () => Promise<T> | T): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    const err = e instanceof FlowError ? e : new FlowError(500, "internal_error");
    audit(db, nowMs, { event: "enroll.rejected", ip, detail: { reason: err.code } });
    throw new FlowError(err.status, err.code.split(":")[0]!);
  }
}
