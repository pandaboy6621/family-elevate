import { audit } from "./audit.js";
import type { DB, DeviceRow, RequestRow } from "./db.js";
import { bus, type AccountEvent, type RequestEvent } from "./events.js";
import { parseReport, reportDueAt, type GrantReport } from "./reports.js";

/**
 * Discord is a notification channel only. Nothing here can approve anything: the message
 * links to /r/<id>, where a passkey assertion is required.
 *
 * The webhook URL contains its token. It is never logged, audited or echoed.
 */

const WEBHOOK_RE = /^https:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/\d+\/[\w-]+$/;

export function isDiscordWebhookUrl(url: string): boolean {
  return WEBHOOK_RE.test(url);
}

const COLOR = { pending: 0xf0b232, approved: 0x2e9e5b, denied: 0xd83c3e, expired: 0x80848e } as const;
const ALERT = 0xe67e22;

type Fetch = typeof fetch;

export interface Logger {
  warn(obj: object, msg?: string): void;
  error(obj: object, msg?: string): void;
}

export interface DiscordOptions {
  db: DB;
  webhookUrl: string;
  /** Public origin of the approval site, e.g. https://elevate.example.com */
  origin: string;
  log: Logger;
  fetch?: Fetch;
  nowMs?: () => number;
  /** Cap on how long to honour a Discord 429 retry_after, in ms. */
  maxRetryWaitMs?: number;
}

/** Neutralise Discord markdown and mentions in user-supplied text. */
export function discordSafe(text: string, max: number): string {
  const escaped = text
    .replace(/[\\`*_~|>#\[\]()<:-]/g, (c) => "\\" + c)
    .replace(/@/g, "@​")
    .replace(/\r\n?/g, "\n");
  return escaped.length > max ? escaped.slice(0, max - 1) + "…" : escaped;
}

const ts = (unixSec: number, style: "R" | "f" | "t") => `<t:${unixSec}:${style}>`;

export function buildMessage(r: RequestRow, device: DeviceRow, origin: string) {
  const link = `${origin}/r/${r.id}`;
  const who = discordSafe(device.name, 100);
  const user = discordSafe(r.windows_user, 200);

  let content: string;
  let title: string;
  const once = r.once === 1;
  const fields: { name: string; value: string; inline?: boolean }[] = [
    { name: "User", value: user, inline: true },
    { name: "Asked for", value: once ? "One action (admin prompt)" : `${r.requested_minutes} min`, inline: true },
  ];

  switch (r.status) {
    case "pending":
      content = `🔐 **Admin request** from **${who}**: approve or deny at <${link}>`;
      title = once
        ? `${device.name.slice(0, 200)} wants to run one program as admin`
        : `${device.name.slice(0, 200)} wants admin for ${r.requested_minutes} min`;
      fields.push({ name: "Expires", value: ts(r.expires_at, "R"), inline: true });
      break;
    case "approved":
      content = once ? `✅ Approved: one admin action on **${who}**` : `✅ Approved: **${who}** gets admin for ${r.decided_minutes} min`;
      title = once ? `Approved one action: ${device.name.slice(0, 200)}` : `Approved for ${r.decided_minutes} min: ${device.name.slice(0, 200)}`;
      fields.push({ name: "Decided", value: ts(r.decided_at ?? r.created_at, "f"), inline: true });
      if (r.decided_by) fields.push({ name: "By", value: discordSafe(r.decided_by, 60), inline: true });
      {
        const rep = parseReport(r);
        if (rep && r.reported_at && rep.outcome === "one_action") {
          fields.push({ name: "Handed to the PC", value: ts(r.reported_at, "f"), inline: true });
        } else if (rep && r.reported_at) {
          fields.push({
            name: rep.outcome === "removed" ? "Admin removed" : "Not granted",
            value: rep.outcome === "removed" ? ts(r.reported_at, "f") : discordSafe(rep.detail || "agent refused it", 200),
            inline: true,
          });
        } else if (r.overdue_at) {
          fields.push({ name: "Removal", value: "⚠️ not reported", inline: true });
        }
      }
      break;
    case "denied":
      content = `❌ Denied: admin request from **${who}**`;
      title = `Denied: ${device.name.slice(0, 200)}`;
      fields.push({ name: "Decided", value: ts(r.decided_at ?? r.created_at, "f"), inline: true });
      if (r.decided_by) fields.push({ name: "By", value: discordSafe(r.decided_by, 60), inline: true });
      break;
    case "expired":
      content = `⌛ Expired: admin request from **${who}** was not decided in time`;
      title = `Expired: ${device.name.slice(0, 200)}`;
      fields.push({ name: "Expired", value: ts(r.expires_at, "f"), inline: true });
      break;
  }

  return {
    content,
    // Never ping anyone, whatever the request text contains.
    allowed_mentions: { parse: [] as string[] },
    embeds: [
      {
        title: title.slice(0, 256),
        url: link,
        description: `**Reason**\n${r.reason ? discordSafe(r.reason, 1500) : "_(none given)_"}`,
        color: COLOR[r.status],
        fields,
        footer: { text: r.status === "pending" ? "Tap the title to approve with Face ID / Touch ID" : "Family Elevate" },
        timestamp: new Date(r.created_at * 1000).toISOString(),
      },
    ],
  };
}

const CHANGE_LABEL: Record<GrantReport["changes"][number]["kind"], Record<"added" | "removed" | "changed", string>> = {
  admin: { added: "New administrator", removed: "Administrator removed", changed: "Administrator changed" },
  user: { added: "New local account", removed: "Local account deleted", changed: "Account enabled/disabled" },
  task: { added: "Scheduled task added", removed: "Scheduled task removed", changed: "Scheduled task changed" },
  service: { added: "Service/driver added", removed: "Service/driver removed", changed: "Service/driver changed" },
  agentfile: { added: "Family Elevate file added", removed: "Family Elevate file removed", changed: "Family Elevate file modified" },
};

/**
 * Follow-up when a grant's report is worth a look: changes on the PC, elevated programs that had
 * to be closed, no baseline, or a report that arrives after the overdue alert. Undefined otherwise.
 */
export function buildReportAlert(r: RequestRow, device: DeviceRow, origin: string) {
  const rep = parseReport(r);
  if (!rep || rep.outcome !== "removed") return undefined;
  const late = Boolean(r.overdue_at);
  const changes = rep.changes_total > 0;
  const closed = rep.closed_processes.length > 0;
  const noBaseline = rep.baseline !== "ok";
  const lingering = rep.admin_capable_sessions ?? [];
  const stillAdmin = lingering.length > 0;
  if (!changes && !closed && !noBaseline && !late && !stillAdmin) return undefined;

  const who = discordSafe(device.name, 100);
  const user = discordSafe(r.windows_user, 200);
  const lines: string[] = [];
  if (stillAdmin) {
    const what = lingering
      .map((l) => `session ${l.session_id} (${l.processes.map((p) => discordSafe(p, 40)).join(", ") || "no names"}${l.process_count > l.processes.length ? ", …" : ""})`)
      .join("; ");
    lines.push(
      `**Can still approve admin prompts until signed out:** ${user} signed in while they were an administrator, ` +
        `and that sign-in keeps admin rights until it ends — ${what}. Ask them to sign out now, or sign them out remotely.`,
    );
  }
  if (changes) {
    lines.push(`**Changed during the grant** (${rep.changes_total}; can include Windows updates)`);
    for (const c of rep.changes.slice(0, 15)) lines.push(`• ${CHANGE_LABEL[c.kind][c.change]}: ${discordSafe(c.name, 150)}`);
    const more = rep.changes_total - Math.min(15, rep.changes.length);
    if (more > 0) lines.push(`…and ${more} more (full list in the audit log and on the PC's event log)`);
  }
  if (closed) {
    const names = rep.closed_processes.slice(0, 10).map((p) => discordSafe(p, 80));
    lines.push(`**Closed ${rep.closed_processes.length} program(s) still running as administrator:** ${names.join(", ")}`);
  }
  if (noBaseline) lines.push("**No snapshot from before the grant:** changes made during it are unknown.");
  if (!changes && !closed && !noBaseline && !stillAdmin) lines.push("Nothing changed and no programs had to be closed.");

  const warn = changes || noBaseline || stillAdmin;
  const content = stillAdmin
    ? `⚠️ **${who}:** ${user} can still approve admin prompts until they sign out`
    : changes || noBaseline
      ? `⚠️ **Check ${who}:** changes made during ${user}'s admin grant`
      : late
        ? `✅ **${who}** reported in late: admin removed from ${user}`
        : `ℹ️ **${who}:** admin removed from ${user}, elevated programs closed`;
  return {
    content,
    allowed_mentions: { parse: [] as string[] },
    embeds: [
      {
        title: `After the grant: ${device.name.slice(0, 200)}`.slice(0, 256),
        url: `${origin}/r/${r.id}`,
        description: lines.join("\n").slice(0, 4000),
        color: warn ? ALERT : COLOR.approved,
        fields: [
          { name: "User", value: user, inline: true },
          { name: "Granted", value: `${r.decided_minutes} min`, inline: true },
          { name: "Removed", value: ts(r.reported_at ?? 0, "f"), inline: true },
        ],
        footer: { text: "Family Elevate" },
        timestamp: new Date((r.reported_at ?? r.created_at) * 1000).toISOString(),
      },
    ],
  };
}

/** Alert: an approved grant has ended but the PC never confirmed removing admin. */
export function buildOverdueAlert(r: RequestRow, device: DeviceRow, origin: string) {
  const who = discordSafe(device.name, 100);
  const user = discordSafe(r.windows_user, 200);
  const ended = (r.decided_at ?? 0) + (r.decided_minutes ?? 0) * 60;
  return {
    content: `⏰ **No check-in from ${who}** after ${user}'s ${r.decided_minutes}-min admin grant`,
    allowed_mentions: { parse: [] as string[] },
    embeds: [
      {
        title: `Admin removal not confirmed: ${device.name.slice(0, 200)}`.slice(0, 256),
        url: `${origin}/r/${r.id}`,
        description:
          `The grant ended ${ts(ended, "R")}. The agent should have removed admin and reported back by ` +
          `${ts(reportDueAt(r), "t")}.\n\nThe PC may just be off or offline (it reports when it's back). ` +
          `If it's on, the agent may have been stopped: check that ${user} is no longer an administrator.`,
        color: ALERT,
        footer: { text: "Family Elevate" },
        timestamp: new Date(ended * 1000).toISOString(),
      },
    ],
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

/**
 * Alert: a user, passkey or setting changed. Whoever can add a passkey or assign PCs can approve
 * admin, so every change is announced; one you didn't make means the account page needs a look.
 */
export function buildAccountAlert(e: AccountEvent, origin: string) {
  const what = ACCOUNT_TEXT[e.action];
  const detail = e.detail ? ` (${discordSafe(e.detail, 300)})` : "";
  const lines: string[] = [];
  if (e.action === "user_requested") lines.push("It can't approve anything until an admin activates it and assigns PCs.");
  if (e.pcsAffected) {
    lines.push("Who can approve on some PCs changed. PCs only trust the passkeys pinned on them: update them with the new bundles from the account page.");
  }
  lines.push("Not you? Open the account page at home or on the VPN and undo anything you don't recognise.");
  return {
    content: `👤 **${what}:** ${discordSafe(e.subject, 120)}${detail}, by ${discordSafe(e.by, 60)}`,
    allowed_mentions: { parse: [] as string[] },
    embeds: [
      {
        title: "Family Elevate accounts changed",
        url: `${origin}/enroll`,
        description: lines.join("\n\n"),
        color: ALERT,
        footer: { text: "Family Elevate" },
      },
    ],
  };
}

export class DiscordNotifier {
  private fetch: Fetch;
  private nowMs: () => number;
  private chains = new Map<string, Promise<void>>();
  private listener = (e: RequestEvent) => {
    if (e.db !== this.o.db) return;
    const id = e.requestId;
    switch (e.type) {
      case "created":
        return this.enqueue(id, () => this.post(id));
      case "decided":
      case "expired":
        return this.enqueue(id, () => this.update(id));
      case "reported":
        return this.enqueue(id, async () => {
          await this.update(id);
          await this.alert(id, buildReportAlert);
        });
      case "overdue":
        return this.enqueue(id, async () => {
          await this.update(id);
          await this.alert(id, buildOverdueAlert);
        });
    }
  };

  private accountListener = (e: AccountEvent) => {
    if (e.db !== this.o.db) return;
    this.enqueue("accounts", async () => {
      await this.send("POST", this.o.webhookUrl, buildAccountAlert(e, this.o.origin), null);
    });
  };

  constructor(private o: DiscordOptions) {
    if (!isDiscordWebhookUrl(o.webhookUrl)) throw new Error("DISCORD_WEBHOOK_URL is not a Discord webhook URL");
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

  /** Run jobs for one request in order, so an edit never races ahead of the original post. */
  private enqueue(id: string, job: () => Promise<void>) {
    const prev = this.chains.get(id) ?? Promise.resolve();
    const next = prev
      .then(job)
      .catch((err: unknown) => {
        // Messages only: an error object could carry the request URL with the token.
        this.o.log.error({ requestId: id, err: err instanceof Error ? err.message : "unknown" }, "discord notify failed");
      })
      .finally(() => {
        if (this.chains.get(id) === next) this.chains.delete(id);
      });
    this.chains.set(id, next);
  }

  private load(id: string): { r: RequestRow; d: DeviceRow } | undefined {
    const r = this.o.db.prepare<[string], RequestRow>("SELECT * FROM requests WHERE id = ?").get(id);
    if (!r) return undefined;
    const d = this.o.db.prepare<[string], DeviceRow>("SELECT * FROM devices WHERE id = ?").get(r.device_id)!;
    return { r, d };
  }

  private async post(id: string) {
    const x = this.load(id);
    if (!x) return;
    const res = await this.send("POST", `${this.o.webhookUrl}?wait=true`, buildMessage(x.r, x.d, this.o.origin), id);
    if (!res) return;
    const msg = (await res.json().catch(() => ({}))) as { id?: string };
    if (typeof msg.id === "string" && /^\d+$/.test(msg.id)) {
      this.o.db.prepare("UPDATE requests SET discord_message_id = ? WHERE id = ?").run(msg.id, id);
    }
    // Decided before the post returned: the edit queued behind us will see the message id.
  }

  private async update(id: string) {
    const x = this.load(id);
    if (!x) return;
    const body = buildMessage(x.r, x.d, this.o.origin);
    if (x.r.discord_message_id) {
      const res = await this.send("PATCH", `${this.o.webhookUrl}/messages/${x.r.discord_message_id}`, body, id, [404]);
      if (res && res.status !== 404) return;
    }
    // Original message missing (never posted, or deleted): post the outcome as a new message.
    await this.send("POST", this.o.webhookUrl, body, id);
  }

  /** A separate message (edits don't notify the phone; alerts should). */
  private async alert(id: string, build: (r: RequestRow, d: DeviceRow, origin: string) => object | undefined) {
    const x = this.load(id);
    if (!x) return;
    const body = build(x.r, x.d, this.o.origin);
    if (body) await this.send("POST", this.o.webhookUrl, body, id);
  }

  /**
   * One request with one retry on 429 (honouring retry_after, capped) or 5xx / network error.
   * Returns the response on success or an allowed status, otherwise audits and returns undefined.
   */
  private async send(method: "POST" | "PATCH", url: string, body: unknown, requestId: string | null, allow: number[] = []) {
    let lastStatus = 0;
    for (let attempt = 0; attempt < 2; attempt++) {
      let res: Response;
      try {
        res = await this.fetch(url, {
          method,
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(10_000),
        });
      } catch {
        lastStatus = -1;
        continue;
      }
      if (res.ok || allow.includes(res.status)) return res;
      lastStatus = res.status;
      if (res.status === 429) {
        const j = (await res.json().catch(() => ({}))) as { retry_after?: number };
        const wait = Math.min((j.retry_after ?? 1) * 1000, this.o.maxRetryWaitMs ?? 10_000);
        await new Promise((r) => setTimeout(r, wait));
        continue;
      }
      if (res.status >= 500) continue;
      break; // other 4xx: retrying won't help
    }
    audit(this.o.db, this.nowMs(), {
      event: "notify.failed",
      requestId,
      detail: { channel: "discord", method, status: lastStatus },
    });
    this.o.log.warn({ requestId, method, status: lastStatus }, "discord webhook call failed");
    return undefined;
  }
}
