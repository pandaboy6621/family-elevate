#!/usr/bin/env node
// Send a signed admin request exactly as the Windows agent will, then poll for the decision.
// Usage: ELEVATE_URL=https://elevate.example.com DEVICE_ID=dev_... DEVICE_SECRET=... \
//        node scripts/test-request.mjs ["reason"] [minutes]
// The secret is read from the environment so it never lands in shell history as an argument.
import { createHash, createHmac, randomBytes } from "node:crypto";

const base = (process.env.ELEVATE_URL ?? "").replace(/\/$/, "");
const id = process.env.DEVICE_ID;
const secret = process.env.DEVICE_SECRET;
if (!base || !id || !secret) {
  console.error("Set ELEVATE_URL, DEVICE_ID and DEVICE_SECRET.");
  process.exit(2);
}
const reason = process.argv[2] ?? "Test request from test-request.mjs";
const minutes = Number(process.argv[3] ?? 15);

async function call(method, path, body) {
  const raw = body === undefined ? "" : JSON.stringify(body);
  const ts = String(Math.floor(Date.now() / 1000));
  const sts = `${method}\n${path}\n${ts}\n${createHash("sha256").update(raw).digest("hex")}`;
  const res = await fetch(base + path, {
    method,
    headers: {
      "x-device-id": id,
      "x-timestamp": ts,
      "x-signature": createHmac("sha256", Buffer.from(secret, "hex")).update(sts).digest("hex"),
      ...(raw ? { "content-type": "application/json" } : {}),
    },
    body: raw || undefined,
  });
  return { status: res.status, json: await res.json().catch(() => ({})) };
}

const created = await call("POST", "/api/requests", { windows_user: "TEST\\test-request", reason, requested_minutes: minutes, agent_nonce: randomBytes(16).toString("hex") });
if (created.status !== 201) {
  console.error("Create failed:", created.status, created.json);
  process.exit(1);
}
const rid = created.json.id;
console.log(`Created ${rid}. Approval page: ${base}/r/${rid}`);
console.log("Waiting for a decision (Ctrl-C to stop)…");

for (;;) {
  await new Promise((r) => setTimeout(r, 4000));
  const r = await call("GET", `/api/requests/${rid}`);
  if (r.status !== 200) {
    console.error("Poll failed:", r.status, r.json);
    process.exit(1);
  }
  if (r.json.status === "pending") continue;
  console.log("Status:", r.json.status);
  const d = r.json.decision;
  if (d) {
    const str = ["v1", rid, id, d.decision, d.minutes, d.nonce, d.decided_at].join("|");
    const ok = createHmac("sha256", Buffer.from(secret, "hex")).update(str).digest("hex") === d.sig;
    console.log(`Decision: ${d.decision}, ${d.minutes} min, signature ${ok ? "VALID" : "INVALID"}`);
    process.exit(ok ? 0 : 1);
  }
  process.exit(0);
}
