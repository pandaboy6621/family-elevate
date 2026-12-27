import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, join } from "node:path";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyServerOptions } from "fastify";
import { claimInstall, loadAgent, type AgentBundle } from "./agent.js";
import { checkInSchema, recordCheckIn, type CheckIn } from "./checkin.js";
import type { DB } from "./db.js";
import { deviceAuth } from "./deviceAuth.js";
import { approvalPage, enrollPage, notFoundPage } from "./pages.js";
import { recordReport, reportSchema, type GrantReport } from "./reports.js";
import { cancelRequest, createRequest, getRequestForDevice, toDeviceView } from "./requests.js";
import {
  checkSession,
  createDevice,
  deviceInstallCode,
  createUser,
  revokeDeviceWeb,
  deleteUser,
  inviteOnly,
  requestAccount,
  resetSetup,
  setSettings,
  setViewConfig,
  totpSignIn,
  updateUser,
  type Session,
} from "./users.js";
import { withEnrollAudit } from "./flow.js";
import {
  FlowError,
  approvalOptions,
  approvalVerify,
  loadApproval,
  manageList,
  manageRemove,
  manageRename,
  passkeyCount,
  registrationOptions,
  registrationVerify,
  unlockOptions,
  unlockVerify,
  type WebAuthnConfig,
} from "./webauthn.js";

export interface AppOptions {
  db: DB;
  nowMs?: () => number;
  logger?: FastifyServerOptions["logger"];
  /** Passed to Fastify. Set to Traefik's address/CIDR so only it can supply X-Forwarded-*. */
  trustProxy?: FastifyServerOptions["trustProxy"];
  webauthn: WebAuthnConfig;
  /** The Windows agent served to PCs at install. Defaults to the files next to the app. */
  agent?: AgentBundle;
}

const PAGE_CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "connect-src 'self'",
  "form-action 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
].join("; ");

/** Same-origin static assets, read once at startup. */
function loadStatic(): Record<string, { type: string; body: Buffer }> {
  const pub = new URL("../public/", import.meta.url);
  const require = createRequire(import.meta.url);
  const js = "text/javascript; charset=utf-8";
  return {
    "webauthn.js": { type: js, body: readFileSync(browserBundle(require)) },
    "common.js": { type: js, body: readFileSync(new URL("common.js", pub)) },
    "approve.js": { type: js, body: readFileSync(new URL("approve.js", pub)) },
    "passkeys.js": { type: js, body: readFileSync(new URL("passkeys.js", pub)) },
    "enroll.js": { type: js, body: readFileSync(new URL("enroll.js", pub)) },
    "style.css": { type: "text/css; charset=utf-8", body: readFileSync(new URL("style.css", pub)) },
  };
}

/** The UMD bundle isn't in the package's "exports", so locate it from the package entry. */
function browserBundle(require: NodeJS.Require): string {
  let dir = dirname(require.resolve("@simplewebauthn/browser"));
  while (!(basename(dir) === "browser" && basename(dirname(dir)) === "@simplewebauthn")) {
    const up = dirname(dir);
    if (up === dir) throw new Error("@simplewebauthn/browser package root not found");
    dir = up;
  }
  return join(dir, "dist", "bundle", "index.umd.min.js");
}

function sendHtml(reply: FastifyReply, status: number, html: string) {
  return reply
    .code(status)
    .header("Content-Type", "text/html; charset=utf-8")
    .header("Content-Security-Policy", PAGE_CSP)
    .header("X-Frame-Options", "DENY")
    .send(html);
}

const REQUEST_ID_RE = /^[A-Za-z0-9_-]{22}$/;
// Printable text without control characters.
const NO_CONTROL = /^[^\u0000-\u001f\u007f]*$/;

const createRequestSchema = {
  body: {
    type: "object",
    additionalProperties: false,
    required: ["windows_user", "reason", "requested_minutes", "agent_nonce"],
    properties: {
      windows_user: { type: "string", minLength: 1, maxLength: 256, pattern: NO_CONTROL.source },
      // At least 10 characters, except from the UAC prompt tile (once), where it's optional.
      reason: { type: "string", minLength: 0, maxLength: 500 },
      requested_minutes: { type: "integer", minimum: 1, maximum: 1440 },
      once: { type: "boolean" },
      agent_nonce: { type: "string", pattern: "^[0-9a-f]{32}$" },
    },
  },
} as const;

export function buildApp(opts: AppOptions): FastifyInstance {
  const { db } = opts;
  const nowMs = opts.nowMs ?? Date.now;

  const app = Fastify({
    logger: opts.logger ?? false,
    trustProxy: opts.trustProxy ?? false,
    bodyLimit: 32 * 1024,
    ajv: { customOptions: { removeAdditional: false, coerceTypes: false } },
  });

  // Keep the exact body bytes: the device signature covers sha256(body).
  app.removeContentTypeParser("application/json");
  app.addContentTypeParser("application/json", { parseAs: "string" }, (req, body, done) => {
    const raw = body as string;
    req.rawBody = raw;
    if (raw.length === 0) return done(null, undefined);
    try {
      done(null, JSON.parse(raw));
    } catch {
      const err = new Error("invalid JSON") as Error & { statusCode: number };
      err.statusCode = 400;
      done(err, undefined);
    }
  });

  app.addHook("onSend", async (_req, reply) => {
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Referrer-Policy", "no-referrer");
    reply.header("Cache-Control", "no-store");
  });

  app.setErrorHandler((err: Error & { statusCode?: number; validation?: unknown }, req, reply) => {
    const status = err.statusCode && err.statusCode >= 400 && err.statusCode < 500 ? err.statusCode : 500;
    if (status === 500) req.log.error(err);
    reply.code(status).send({ error: status === 500 ? "internal_error" : err.validation ? "invalid_request" : err.message });
  });

  app.get("/healthz", async () => ({ ok: true }));

  const { webauthn: cfg } = opts;
  const assets = loadStatic();
  app.get<{ Params: { file: string } }>("/static/:file", async (req, reply) => {
    const a = Object.hasOwn(assets, req.params.file) ? assets[req.params.file] : undefined;
    if (!a) return reply.code(404).send({ error: "not_found" });
    return reply.header("Content-Type", a.type).send(a.body);
  });

  // Browser-facing JSON endpoints: same-origin only. The WebAuthn origin check is the real
  // protection; this just refuses cross-site noise before it touches the database.
  const sameOrigin = async (req: { headers: Record<string, unknown> }, reply: FastifyReply) => {
    const o = req.headers["origin"];
    if (o !== undefined && o !== cfg.origin) return reply.code(403).send({ error: "bad_origin" });
  };
  const flow = (reply: FastifyReply, e: unknown) => {
    if (e instanceof FlowError) return reply.code(e.status).send({ error: e.code });
    throw e;
  };

  // ── Approval ──
  app.get<{ Params: { id: string } }>("/r/:id", async (req, reply) => {
    const ctx = REQUEST_ID_RE.test(req.params.id) ? loadApproval(db, nowMs(), req.params.id) : undefined;
    if (!ctx) return sendHtml(reply, 404, notFoundPage());
    return sendHtml(reply, 200, approvalPage(ctx, nowMs()));
  });

  app.post<{ Params: { id: string }; Body: Record<string, unknown> }>(
    "/r/:id/options",
    { preHandler: sameOrigin },
    async (req, reply) => {
      if (!REQUEST_ID_RE.test(req.params.id)) return reply.code(404).send({ error: "not_found" });
      try {
        return await approvalOptions(db, cfg, nowMs(), req.params.id, req.body ?? {});
      } catch (e) {
        return flow(reply, e);
      }
    },
  );

  app.post<{ Params: { id: string }; Body: Record<string, unknown> }>(
    "/r/:id/verify",
    { preHandler: sameOrigin },
    async (req, reply) => {
      if (!REQUEST_ID_RE.test(req.params.id)) return reply.code(404).send({ error: "not_found" });
      try {
        return await approvalVerify(db, cfg, nowMs(), req.params.id, req.body ?? {}, req.ip);
      } catch (e) {
        return flow(reply, e);
      }
    },
  );

  // ── Passkeys page (enrollment and management). Traefik limits /enroll to the home network. ──
  setViewConfig(cfg);
  app.get("/enroll", async (_req, reply) => {
    // The token form is only for a brand-new install; a pending setup code means "First time?".
    const setupPending = !!db.prepare("SELECT 1 FROM users WHERE totp_secret IS NOT NULL AND setup_expires_at > ?").get(nowMs());
    return sendHtml(reply, 200, enrollPage(passkeyCount(db) || (setupPending ? 1 : 0), inviteOnly(db)));
  });

  const enrollPost = (
    path: string,
    fn: (body: Record<string, unknown>, ip: string) => Promise<unknown>,
  ) =>
    app.post<{ Body: Record<string, unknown> }>(path, { preHandler: sameOrigin }, async (req, reply) => {
      try {
        return await fn(req.body ?? {}, req.ip);
      } catch (e) {
        return flow(reply, e);
      }
    });
  enrollPost("/enroll/options", (b, ip) => registrationOptions(db, cfg, nowMs(), b, ip));
  enrollPost("/enroll/verify", (b, ip) => registrationVerify(db, cfg, nowMs(), b, ip));
  enrollPost("/enroll/unlock-options", (_b, ip) => unlockOptions(db, cfg, nowMs(), ip));
  enrollPost("/enroll/unlock", (b, ip) => unlockVerify(db, cfg, nowMs(), b, ip));
  enrollPost("/enroll/list", (b, ip) => manageList(db, cfg, nowMs(), b, ip));
  enrollPost("/enroll/rename", (b, ip) => manageRename(db, cfg, nowMs(), b, ip));
  enrollPost("/enroll/remove", (b, ip) => manageRemove(db, cfg, nowMs(), b, ip));
  // First sign-in with a TOTP setup code, and (invite-only off) asking for an account.
  enrollPost("/enroll/totp", (b, ip) => withEnrollAudit(db, nowMs(), ip, () => totpSignIn(db, nowMs(), b, ip)));
  enrollPost("/enroll/request", (b, ip) => withEnrollAudit(db, nowMs(), ip, () => requestAccount(db, nowMs(), b, ip)));
  // Admin only.
  type AdminFn = (db: DB, nowMs: number, s: Session, body: Record<string, unknown>, ip: string) => unknown;
  const adminPost = (path: string, fn: AdminFn) =>
    enrollPost(path, (b, ip) =>
      withEnrollAudit(db, nowMs(), ip, () => fn(db, nowMs(), checkSession(db, nowMs(), b.session, { kind: "passkey", admin: true }), b, ip)),
    );
  adminPost("/enroll/users/create", createUser);
  adminPost("/enroll/users/update", updateUser);
  adminPost("/enroll/users/reset", resetSetup);
  adminPost("/enroll/users/delete", deleteUser);
  adminPost("/enroll/settings", setSettings);
  adminPost("/enroll/devices/create", createDevice);
  adminPost("/enroll/devices/revoke", revokeDeviceWeb);
  adminPost("/enroll/devices/install-code", deviceInstallCode);

  // ── PC install. Public: the PC may be anywhere. setup.ps1 is generic; the agent files and the
  // device secret only come back for a valid one-time install code. ──
  const agent = opts.agent ?? loadAgent();
  app.get("/agent/setup.ps1", async (_req, reply) =>
    reply.header("Content-Type", "text/plain; charset=utf-8").send(agent.setup),
  );
  app.post<{ Body: Record<string, unknown> }>("/agent/claim", async (req, reply) => {
    try {
      return claimInstall(db, cfg, agent, nowMs(), req.body ?? {}, req.ip);
    } catch (e) {
      return flow(reply, e);
    }
  });

  app.register(async (api) => {
    api.addHook("preHandler", deviceAuth({ db, nowMs }));

    api.post("/api/requests", { schema: createRequestSchema }, async (req, reply) => {
      const body = req.body as { windows_user: string; reason: string; requested_minutes: number; agent_nonce: string; once?: boolean };
      body.reason = body.reason.trim();
      if (body.once !== true && body.reason.length < 10) return reply.code(400).send({ error: "invalid_request" });
      const result = createRequest(db, nowMs(), req.device!.id, body, req.ip);
      if (!result.ok) return reply.code(result.code).send({ error: result.error });
      return reply.code(201).send(toDeviceView(result.request));
    });

    api.get<{ Params: { id: string } }>("/api/requests/:id", async (req, reply) => {
      const { id } = req.params;
      // Unknown id and another device's id answer identically.
      const row = REQUEST_ID_RE.test(id) ? getRequestForDevice(db, nowMs(), id, req.device!.id) : undefined;
      if (!row) return reply.code(404).send({ error: "not_found" });
      return toDeviceView(row);
    });

    api.post<{ Params: { id: string } }>("/api/requests/:id/cancel", async (req, reply) => {
      const { id } = req.params;
      const ok = REQUEST_ID_RE.test(id) && cancelRequest(db, nowMs(), id, req.device!.id, req.ip);
      return ok ? { ok: true } : reply.code(404).send({ error: "not_found" });
    });

    // ── Check-in and agent updates ──
    api.post<{ Body: CheckIn }>("/api/checkin", { schema: checkInSchema }, async (req) =>
      recordCheckIn(db, nowMs(), req.device!, req.body, agent, req.ip),
    );
    api.get<{ Params: { name: string } }>("/api/agent/files/:name", async (req, reply) => {
      const f = agent.files.find((x) => x.name === req.params.name);
      return f ?? reply.code(404).send({ error: "not_found" });
    });

    api.post<{ Params: { id: string }; Body: GrantReport }>(
      "/api/requests/:id/report",
      { schema: reportSchema },
      async (req, reply) => {
        if (!REQUEST_ID_RE.test(req.params.id)) return reply.code(404).send({ error: "not_found" });
        const res = recordReport(db, nowMs(), req.device!.id, req.params.id, req.body, req.ip);
        return reply.code(res.code).send(res.body);
      },
    );
  });

  return app;
}
