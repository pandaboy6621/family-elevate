import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { buildApp } from "./app.js";
import { openDb } from "./db.js";
import { DiscordNotifier, isDiscordWebhookUrl } from "./discord.js";
import { NtfyNotifier, ntfyConfigFromEnv } from "./ntfy.js";
import { expireStale } from "./requests.js";
import { checkOverdueReports } from "./reports.js";

const dbPath = process.env.DB_PATH ?? "./data/elevate.db";
const port = Number(process.env.PORT ?? 3000);
const host = process.env.HOST ?? "0.0.0.0";
// e.g. TRUST_PROXY=172.18.0.0/16 (the Docker "proxy" network). Unset = trust no proxy headers.
const trustProxy = process.env.TRUST_PROXY ? process.env.TRUST_PROXY.split(",").map((s) => s.trim()) : false;

function required(name: string): string {
  const v = process.env[name];
  if (!v) {
    console.error(`${name} must be set`);
    process.exit(1);
  }
  return v;
}
const rpID = required("RP_ID");
const origin = required("ORIGIN");
if (origin !== `https://${rpID}` && !/^http:\/\/localhost(:\d+)?$/.test(origin)) {
  console.error(`ORIGIN must be https://${rpID} (or http://localhost for development)`);
  process.exit(1);
}
let enrollToken = process.env.ENROLL_TOKEN || undefined;
if (enrollToken && enrollToken.length < 32) {
  console.error("ENROLL_TOKEN is shorter than 32 characters; ignoring it. Use: openssl rand -base64 32");
  enrollToken = undefined;
}

mkdirSync(dirname(dbPath), { recursive: true });
const db = openDb(dbPath);

const app = buildApp({
  db,
  trustProxy,
  webauthn: { rpID, origin, enrollToken },
  logger: {
    level: process.env.LOG_LEVEL ?? "info",
    redact: ["req.headers.x-signature", "req.headers.cookie", "req.headers.authorization"],
  },
});

// Notification channels: Discord, ntfy, both or neither. Neither can approve anything.
const webhookUrl = process.env.DISCORD_WEBHOOK_URL?.trim();
const ntfy = ntfyConfigFromEnv(process.env);
if (webhookUrl && !isDiscordWebhookUrl(webhookUrl)) {
  // Don't print the value: it may be a real URL with a typo, token included.
  console.error("DISCORD_WEBHOOK_URL is not a Discord webhook URL (https://discord.com/api/webhooks/<id>/<token>)");
  process.exit(1);
}
if (ntfy.error) {
  console.error(ntfy.error);
  process.exit(1);
}
const notifiers: { stop(): void; idle(): Promise<void> }[] = [];
if (webhookUrl) notifiers.push(new DiscordNotifier({ db, webhookUrl, origin, log: app.log }).start());
if (ntfy.config) {
  notifiers.push(new NtfyNotifier({ db, config: ntfy.config, origin, log: app.log }).start());
  if (!ntfy.config.token) app.log.warn("NTFY_TOKEN not set: publishing to ntfy without authentication");
}
if (!notifiers.length) app.log.warn("Neither DISCORD_WEBHOOK_URL nor NTFY_URL is set: requests will not be announced");

const sweep = setInterval(() => {
  try {
    expireStale(db, Date.now());
    checkOverdueReports(db, Date.now());
  } catch (err) {
    app.log.error({ err: err instanceof Error ? err.message : "unknown" }, "sweep failed");
  }
}, 30_000);

async function shutdown() {
  clearInterval(sweep);
  await app.close();
  for (const n of notifiers) n.stop();
  await Promise.race([Promise.all(notifiers.map((n) => n.idle())), new Promise((r) => setTimeout(r, 5000))]);
  db.close();
  process.exit(0);
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

await app.listen({ port, host });
