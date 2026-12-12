import { audit } from "./audit.js";
import type { DB, DeviceRow, RequestRow } from "./db.js";
import { bus, type AccountEvent, type RequestEvent } from "./events.js";
import { parseReport } from "./reports.js";

/**
 * ntfy is a notification channel only, like Discord. Nothing here can approve anything: the one
 * action button is a "view" action that opens /r/<id>, where a passkey assertion is required.
 * Never add an "http" action: it would let a notification decide a request without a passkey.
 *
 * NTFY_TOKEN is a bearer credential. It is never logged, audited or echoed.
 *
 * ntfy can't edit a message, but a message published with the same sequence_id replaces the
 * earlier notification on the phone. Each request uses "r-<id>" for its pending/outcome
 * notification and "r-<id>-check" for the follow-up about removal (overdue, then report).
 */

export interface NtfyConfig {
  /** Server base URL without a trailing slash, e.g. https://ntfy.example.com */
  url: string;
  topic: string;
  token?: string;
}

/** Topic names ntfy accepts. */
const TOPIC_RE = /^[-_A-Za-z0-9]{1,64}$/;
/** Visible ASCII only: no spaces or line breaks that could inject headers. */
const TOKEN_RE = /^[\x21-\x7e]{1,256}$/;

/**
 * Reads NTFY_URL / NTFY_TOPIC / NTFY_TOKEN. Returns undefined config when ntfy isn't set up.
 * Error messages never include the token, nor the URL (it could carry credentials).
 */
export function ntfyConfigFromEnv(env: Record<string, string | undefined>): { config?: NtfyConfig; error?: string } {
  const rawUrl = env.NTFY_URL?.trim();
  const topic = env.NTFY_TOPIC?.trim() || "elevate";
  const token = env.NTFY_TOKEN?.trim() || undefined;
  if (!rawUrl) {
    if (token) return { error: "NTFY_TOKEN is set but NTFY_URL is not" };
    return {};
  }
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return { error: "NTFY_URL is not a valid URL (e.g. https://ntfy.example.com)" };
  }
  const local = u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  if (u.protocol !== "https:" && !local) return { error: "NTFY_URL must use https:// (http:// only for localhost)" };
  if (u.username || u.password) return { error: "NTFY_URL must not contain a user name or password: use NTFY_TOKEN" };
  if (u.search || u.hash) return { error: "NTFY_URL must be the server address only, without ?query or #fragment" };
  if (!TOPIC_RE.test(topic)) return { error: "NTFY_TOPIC may only contain letters, digits, - and _ (at most 64)" };
  if (token !== undefined && !TOKEN_RE.test(token)) return { error: "NTFY_TOKEN contains spaces or invalid characters" };
  const url = (u.origin + u.pathname).replace(/\/+$/, "");
  return { config: { url, topic, ...(token ? { token } : {}) } };
}

/**
 * Plain-text cleanup for user-supplied text (ntfy messages are sent without markdown): drop
 * control and bidi-override characters, normalise line breaks, and cap the length.
 * With oneLine, line breaks become spaces (titles).
 */
export function ntfySafe(text: string, max: number, oneLine = false): string {
  let s = text
    .replace(/\r\n?/g, "\n")
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, "");
  if (oneLine) s = s.replace(/[\n\t]+/g, " ");
  const chars = [...s];
  return chars.length > max ? chars.slice(0, max - 1).join("") + "…" : s;
}

/** ntfy turns messages over 4096 bytes into attachments; stay well under. */
const MAX_MESSAGE_BYTES = 3900;
function capBytes(s: string, max = MAX_MESSAGE_BYTES): string {
  if (Buffer.byteLength(s) <= max) return s;
  let out = "";
  let n = 0;
  for (const ch of s) {
    const b = Buffer.byteLength(ch);
    if (n + b > max - 3) break;
    out += ch;
    n += b;
  }
  return out + "…";
}

export interface NtfyViewAction {
  action: "view";
  label: string;
  url: string;
}

export interface NtfyMessage {
  title: string;
  message: string;
  priority: 1 | 2 | 3 | 4 | 5;
  tags: string[];
  click: string;
  sequence_id?: string;
  actions?: NtfyViewAction[];
}

const seq = (r: RequestRow) => `r-${r.id}`;
const checkSeq = (r: RequestRow) => `r-${r.id}-check`;

function minutesLeft(r: RequestRow, nowSec: number): string {
  const m = Math.max(1, Math.round((r.expires_at - nowSec) / 60));
  return `${m} min`;
}

/** The pending notification, and the outcome that replaces it (same sequence_id). */
export function buildNtfyMessage(r: RequestRow, device: DeviceRow, origin: string, nowSec = Math.floor(Date.now() / 1000)): NtfyMessage {
  const link = `${origin}/r/${r.id}`;
  const name = ntfySafe(device.name, 100, true);
  const user = ntfySafe(r.windows_user, 200, true);
  const once = r.once === 1;
  const reason = r.reason ? ntfySafe(r.reason, 1500) : "(none given)";
  const base = { click: link, sequence_id: seq(r) };

  switch (r.status) {
    case "pending":
      return {
        ...base,
        title: once ? `${name} wants to run one program as admin` : `${name} wants admin for ${r.requested_minutes} min`,
        message: capBytes(
          `User: ${user}\nAsked for: ${once ? "one action (admin prompt)" : `${r.requested_minutes} min`}\n` +
            `Reason: ${reason}\n\nExpires in ${minutesLeft(r, nowSec)}. Approve or deny with Face ID / Touch ID on the approval page.`,
        ),
        priority: 5,
        tags: ["lock"],
        actions: [{ action: "view", label: "Approve / Deny", url: link }],
      };
    case "approved": {
      const by = r.decided_by ? `, by ${ntfySafe(r.decided_by, 60, true)}` : "";
      const lines = [once ? `One admin action for ${user}${by}.` : `Admin for ${r.decided_minutes} min for ${user}${by}.`];
      const rep = parseReport(r);
      if (rep && r.reported_at) {
        if (rep.outcome === "one_action") lines.push("Handed to the PC.");
        else if (rep.outcome === "removed") lines.push("Admin removed.");
        else lines.push(`Not granted: ${ntfySafe(rep.detail || "agent refused it", 200)}`);
      } else if (r.overdue_at) {
        lines.push("Removal not reported yet.");
      }
      lines.push(`Reason: ${reason}`);
      return {
        ...base,
        title: once ? `Approved one action: ${name}` : `Approved for ${r.decided_minutes} min: ${name}`,
        message: capBytes(lines.join("\n")),
        priority: 3,
        tags: ["white_check_mark"],
      };
    }
    case "denied": {
      const by = r.decided_by ? ` by ${ntfySafe(r.decided_by, 60, true)}` : "";
      return {
        ...base,
        title: `Denied: ${name}`,
        message: capBytes(`Admin request from ${user} denied${by}.\nReason: ${reason}`),
        priority: 3,
        tags: ["x"],
      };
    }
    case "expired":
      return {
        ...base,
        title: `Expired: ${name}`,
        message: capBytes(`Admin request from ${user} was not decided in time.\nReason: ${reason}`),
        priority: 3,
        tags: ["hourglass"],
      };
  }
}

/**
 * Follow-up when a grant's report is worth a look (same conditions as the Discord alert).
 * Replaces an earlier overdue alert for the same request. Undefined when nothing to say.
 */
export function buildNtfyReportAlert(r: RequestRow, device: DeviceRow, origin: string): NtfyMessage | undefined {
  const rep = parseReport(r);
  if (!rep || rep.outcome !== "removed") return undefined;
  const late = Boolean(r.overdue_at);
  const changes = rep.changes_total > 0;
  const closed = rep.closed_processes.length > 0;
  const noBaseline = rep.baseline !== "ok";
  const lingering = rep.admin_capable_sessions ?? [];
  const stillAdmin = lingering.length > 0;
  if (!changes && !closed && !noBaseline && !late && !stillAdmin) return undefined;

  const name = ntfySafe(device.name, 100, true);
  const user = ntfySafe(r.windows_user, 200, true);
  const lines: string[] = [];
  if (stillAdmin) {
    const what = lingering
      .map((l) => `session ${l.session_id} (${l.processes.map((p) => ntfySafe(p, 40, true)).join(", ") || "no names"}${l.process_count > l.processes.length ? ", …" : ""})`)
      .join("; ");
    lines.push(
      `Can still approve admin prompts until signed out: ${user} signed in while they were an administrator, ` +
        `and that sign-in keeps admin rights until it ends (${what}). Ask them to sign out now, or sign them out remotely.`,
    );
  }
  if (changes) {
    lines.push(`Changed during the grant (${rep.changes_total}; can include Windows updates):`);
    for (const c of rep.changes.slice(0, 15)) lines.push(`• ${c.kind} ${c.change}: ${ntfySafe(c.name, 150, true)}`);
    const more = rep.changes_total - Math.min(15, rep.changes.length);
    if (more > 0) lines.push(`…and ${more} more (full list in the audit log)`);
  }
  if (closed) {
    const names = rep.closed_processes.slice(0, 10).map((p) => ntfySafe(p, 80, true));
    lines.push(`Closed ${rep.closed_processes.length} program(s) still running as administrator: ${names.join(", ")}`);
  }
  if (noBaseline) lines.push("No snapshot from before the grant: changes made during it are unknown.");
  if (!changes && !closed && !noBaseline && !stillAdmin) lines.push(`Reported in late: admin removed from ${user}. Nothing changed.`);

  const warn = changes || noBaseline || stillAdmin;
  const title = stillAdmin
    ? `${name}: ${user} can still approve admin prompts`
    : changes || noBaseline
      ? `Check ${name}: changes during the admin grant`
      : late
        ? `${name} reported in late: admin removed`
        : `${name}: admin removed, elevated programs closed`;
  return {
    title: ntfySafe(title, 250, true),
    message: capBytes(lines.join("\n")),
    priority: warn ? 4 : 3,
    tags: [warn ? "warning" : "information_source"],
    click: `${origin}/r/${r.id}`,
    sequence_id: checkSeq(r),
  };
}

/** Alert: an approved grant has ended but the PC never confirmed removing admin. */
export function buildNtfyOverdueAlert(r: RequestRow, device: DeviceRow, origin: string): NtfyMessage {
  const name = ntfySafe(device.name, 100, true);
  const user = ntfySafe(r.windows_user, 200, true);
  return {
    title: `Admin removal not confirmed: ${name}`,
    message:
      `No check-in from ${name} after ${user}'s ${r.decided_minutes}-min admin grant.\n` +
      `The PC may just be off or offline (it reports when it's back). If it's on, the agent may have been stopped: ` +
      `check that ${user} is no longer an administrator.`,
    priority: 4,
    tags: ["alarm_clock"],
    click: `${origin}/r/${r.id}`,
    sequence_id: checkSeq(r),
  };
}

const ACCOUNT_TEXT: Record<AccountEvent["action"], string> = {
  passkey_added: "Passkey added",
  passkey_removed: "Passkey removed",
  passkey_renamed: "Passkey renamed",
  user_created: "User created",
  user_requested: "Account requested",
  user_updated: "User changed",
  user_deleted: "User deleted",
  setup_reset: "Sign-in reset",
  settings_changed: "Setting changed",
  device_added: "PC added",
  device_revoked: "PC revoked",
  device_installed: "PC set up with an install code",
};

/** Alert: a user, passkey or setting changed (see buildAccountAlert in discord.ts). */
export function buildNtfyAccountAlert(e: AccountEvent, origin: string): NtfyMessage {
  const detail = e.detail ? ` (${ntfySafe(e.detail, 300, true)})` : "";
  const lines = [`${ACCOUNT_TEXT[e.action]}: ${ntfySafe(e.subject, 120, true)}${detail}, by ${ntfySafe(e.by, 60, true)}`];
  if (e.action === "user_requested") lines.push("It can't approve anything until an admin activates it and assigns PCs.");
  if (e.pcsAffected) {
    lines.push("Who can approve on some PCs changed. PCs only trust the passkeys pinned on them: update them with the new bundles from the account page.");
  }
  lines.push("Not you? Open the account page at home or on the VPN and undo anything you don't recognise.");
  return {
    title: "Family Elevate accounts changed",
    message: capBytes(lines.join("\n\n")),
    priority: 4,
    tags: ["bust_in_silhouette"],
    click: `${origin}/enroll`,
  };
}

type Fetch = typeof fetch;

export interface Logger {
  warn(obj: object, msg?: string): void;
  error(obj: object, msg?: string): void;
}

export interface NtfyOptions {
  db: DB;
  config: NtfyConfig;
  /** Public origin of the approval site, e.g. https://elevate.example.com */
  origin: string;
  log: Logger;
  fetch?: Fetch;
  nowMs?: () => number;
  /** Wait before retrying after a 429, in ms. */
  retryWaitMs?: number;
}

export class NtfyNotifier {
  private fetch: Fetch;
  private nowMs: () => number;
  private chains = new Map<string, Promise<void>>();
  private listener = (e: RequestEvent) => {
    if (e.db !== this.o.db) return;
    const id = e.requestId;
    switch (e.type) {
      case "created":
      case "decided":
      case "expired":
        return this.enqueue(id, () => this.publishFor(id, (r, d, o) => buildNtfyMessage(r, d, o, Math.floor(this.nowMs() / 1000))));
      case "reported":
        return this.enqueue(id, async () => {
          const alerted = await this.publishFor(id, buildNtfyReportAlert);
          // A clean report: quietly refresh the outcome notification ("Admin removed").
          if (!alerted) await this.publishFor(id, (r, d, o) => ({ ...buildNtfyMessage(r, d, o), priority: 2 }));
        });
      case "overdue":
        return this.enqueue(id, () => this.publishFor(id, buildNtfyOverdueAlert));
    }
  };

  private accountListener = (e: AccountEvent) => {
    if (e.db !== this.o.db) return;
    this.enqueue("accounts", async () => {
      await this.publish(buildNtfyAccountAlert(e, this.o.origin), null);
    });
  };

  constructor(private o: NtfyOptions) {
    this.fetch = o.fetch ?? fetch;
    this.nowMs = o.nowMs ?? Date.now;
  }

  start(): this {
    bus.on("request", this.listener);
    bus.on("account", this.accountListener);
    return this;
  }

  stop(): void {
    bus.off("request", this.listener);
    bus.off("account", this.accountListener);
  }

  /** Resolves when every queued notification has finished (for tests and shutdown). */
  async idle(): Promise<void> {
    while (this.chains.size) await Promise.all([...this.chains.values()]);
  }

  /** Run jobs for one request in order, so an outcome never overtakes the pending notification. */
  private enqueue(id: string, job: () => Promise<unknown>) {
    const prev = this.chains.get(id) ?? Promise.resolve();
    const next = prev
      .then(job)
      .then(() => undefined)
      .catch((err: unknown) => {
        this.o.log.error({ requestId: id, err: err instanceof Error ? err.message : "unknown" }, "ntfy notify failed");
      })
      .finally(() => {
        if (this.chains.get(id) === next) this.chains.delete(id);
      });
    this.chains.set(id, next);
  }

  /** Returns true if a message was built (whether or not it was delivered). */
  private async publishFor(id: string, build: (r: RequestRow, d: DeviceRow, origin: string) => NtfyMessage | undefined): Promise<boolean> {
    const r = this.o.db.prepare<[string], RequestRow>("SELECT * FROM requests WHERE id = ?").get(id);
    if (!r) return false;
    const d = this.o.db.prepare<[string], DeviceRow>("SELECT * FROM devices WHERE id = ?").get(r.device_id)!;
    const msg = build(r, d, this.o.origin);
    if (!msg) return false;
    await this.publish(msg, id);
    return true;
  }

  /** JSON publish to the server root, with one retry on 429, 5xx or network error. */
  private async publish(msg: NtfyMessage, requestId: string | null): Promise<boolean> {
    const { url, topic, token } = this.o.config;
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (token) headers.authorization = `Bearer ${token}`;
    const body = JSON.stringify({ topic, ...msg });
    let lastStatus = 0;
    for (let attempt = 0; attempt < 2; attempt++) {
      let res: Response;
      try {
        res = await this.fetch(`${url}/`, { method: "POST", headers, body, signal: AbortSignal.timeout(10_000) });
      } catch {
        lastStatus = -1;
        continue;
      }
      if (res.ok) return true;
      lastStatus = res.status;
      if (res.status === 429) {
        await new Promise((r) => setTimeout(r, this.o.retryWaitMs ?? 2_000));
        continue;
      }
      if (res.status >= 500) continue;
      break; // other 4xx (bad token, topic not allowed): retrying won't help
    }
    audit(this.o.db, this.nowMs(), {
      event: "notify.failed",
      requestId,
      detail: { channel: "ntfy", method: "POST", status: lastStatus },
    });
    this.o.log.warn({ requestId, status: lastStatus }, "ntfy publish failed");
    return false;
  }
}
