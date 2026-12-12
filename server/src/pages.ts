import type { ApprovalContext } from "./webauthn.js";

export function esc(s: unknown): string {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

function layout(title: string, body: string, scripts: string[] = []): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<title>${esc(title)}</title>
<link rel="stylesheet" href="/static/style.css">
</head>
<body>
<main>
${body}
</main>
${scripts.map((s) => `<script src="${esc(s)}"></script>`).join("\n")}
</body>
</html>`;
}

const MINUTE_CHOICES = [5, 10, 15, 30, 45, 60];

const STATUS_TEXT: Record<string, string> = {
  pending: "Waiting for your decision",
  approved: "Approved",
  denied: "Denied",
  expired: "Expired: nobody decided within 10 minutes",
};

export function approvalPage(ctx: ApprovalContext, nowMs: number): string {
  const r = ctx.request;
  const live = r.status === "pending" && r.expires_at * 1000 > nowMs && !ctx.device.revoked;
  const choices = [...new Set([...MINUTE_CHOICES, r.requested_minutes])].sort((a, b) => a - b);
  const once = r.once === 1;
  const reason = r.reason ? esc(r.reason) : '<span class="meta">(no reason given)</span>';

  const details = `
<dl class="details">
  <dt>Computer</dt><dd>${esc(ctx.device.name)}</dd>
  <dt>User</dt><dd>${esc(r.windows_user)}</dd>
  <dt>Reason</dt><dd class="reason">${reason}</dd>
  <dt>Asked for</dt><dd>${once ? "One action: approving finishes the admin prompt on the PC as its admin account" : `${esc(r.requested_minutes)} minutes`}</dd>
  <dt>Requested</dt><dd><time data-ts="${r.created_at}">${new Date(r.created_at * 1000).toISOString()}</time></dd>
</dl>`;

  if (!live) {
    let outcome = STATUS_TEXT[r.status] ?? r.status;
    if (r.status === "approved") outcome = once ? "Approved for this one action" : `Approved for ${esc(r.decided_minutes)} minutes`;
    if (r.status === "pending" && ctx.device.revoked) outcome = "This computer has been revoked";
    const when = r.decided_at
      ? ` <time data-ts="${r.decided_at}">${new Date(r.decided_at * 1000).toISOString()}</time>`
      : "";
    return layout(
      "Admin request",
      `<h1>Admin access request</h1>
${details}
<p class="status status-${esc(r.status)}">${outcome}${when}</p>`,
      ["/static/common.js"],
    );
  }

  return layout(
    "Approve admin request",
    `<h1>Admin access request</h1>
${details}
<p class="countdown">Expires <time data-ts="${r.expires_at}" data-countdown="1">${new Date(r.expires_at * 1000).toISOString()}</time></p>
<form id="decide" data-request="${esc(r.id)}" novalidate>
  ${
    once
      ? `<input type="hidden" id="minutes" name="minutes" value="1">`
      : `<label for="minutes">Allow for</label>
  <select id="minutes" name="minutes">
    ${choices.map((m) => `<option value="${m}"${m === r.requested_minutes ? " selected" : ""}>${m} minutes</option>`).join("")}
  </select>`
  }
  <div class="buttons">
    <button type="button" id="approve" class="approve">Approve</button>
    <button type="button" id="deny" class="deny">Deny</button>
  </div>
</form>
<p id="message" class="message" role="status" aria-live="polite"></p>
<p id="safari-hint" class="hint" hidden>If Face ID doesn't appear, open this page in Safari from the browser menu (••• or the share button).</p>`,
    ["/static/webauthn.js", "/static/common.js", "/static/approve.js"],
  );
}

export function enrollPage(passkeys: number, inviteOnly = true): string {
  if (passkeys === 0) {
    return layout(
      "Set up Family Elevate",
      `<h1>Set up Family Elevate</h1>
<p>No passkey is registered yet. You'll be the first admin. Get a one-use enrollment token on the
server, then register this device.</p>
<p class="hint">On the server: <code>docker exec elevate elevate enroll-token</code> (valid 30 minutes).
Use Safari and save to Apple Passwords, so the passkey syncs to all your Apple devices.</p>
<form id="enroll" novalidate>
  <label for="token">Enrollment token</label>
  <input id="token" name="token" type="password" autocomplete="off" required>
  <label for="label">Name for this passkey</label>
  <input id="label" name="label" type="text" maxlength="50" placeholder="Apple Passwords" required>
  <div class="buttons"><button type="submit" class="approve">Register passkey</button></div>
</form>
<p id="message" class="message" role="status" aria-live="polite"></p>`,
      ["/static/webauthn.js", "/static/common.js", "/static/enroll.js"],
    );
  }
  return layout(
    "Family Elevate account",
    `<h1>Family Elevate account</h1>
<section id="signed-out">
  <p>Sign in with your passkey (Face ID or Touch ID).</p>
  <div class="buttons"><button type="button" id="unlock" class="approve">Sign in with passkey</button></div>

  <h2>First time?</h2>
  <p class="hint">Scan the setup QR code your admin showed you into an authenticator app, then enter
  your username and the 6-digit code to create your passkey.</p>
  <form id="totp" novalidate>
    <label for="totp-user">Username</label>
    <input id="totp-user" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="32" required>
    <label for="totp-code">6-digit code</label>
    <input id="totp-code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required>
    <div class="buttons"><button type="submit" class="secondary">Continue</button></div>
  </form>
${
  inviteOnly
    ? ""
    : `
  <h2>Request an account</h2>
  <p class="hint">Your admin has to approve it and choose which PCs you can approve for.</p>
  <form id="request" novalidate>
    <label for="req-user">Username (lowercase letters, numbers, . _ -)</label>
    <input id="req-user" type="text" autocapitalize="none" spellcheck="false" maxlength="32" required>
    <label for="req-name">Your name</label>
    <input id="req-name" type="text" maxlength="50" required>
    <div class="buttons"><button type="submit" class="secondary">Request account</button></div>
  </form>`
}
</section>
<section id="setup-qr" hidden></section>
<section id="first-passkey" hidden>
  <p id="first-hello"></p>
  <form id="first" novalidate>
    <label for="first-label">Name for this passkey</label>
    <input id="first-label" type="text" maxlength="50" placeholder="Apple Passwords" required>
    <div class="buttons"><button type="submit" class="approve">Create passkey</button></div>
  </form>
</section>
<section id="signed-in" hidden>
  <p class="hint"><span id="whoami"></span> · signed in until <span id="until"></span>.
  <button type="button" id="lock" class="link">Sign out</button></p>
  <p id="pending" class="notice" hidden>Your account is waiting for an admin to approve it. Until then you can't approve any requests.</p>

  <h2>Pending requests</h2>
  <ul id="requests" class="passkeys"></ul>
  <p class="hint">Updates every 15 seconds while you're signed in. <button type="button" id="refresh" class="link">Refresh now</button></p>

  <h2>Your passkeys</h2>
  <ul id="list" class="passkeys"></ul>
  <form id="add" novalidate>
    <label for="label">Add a passkey (another password manager or a security key)</label>
    <input id="label" name="label" type="text" maxlength="50" placeholder="Bitwarden" required>
    <div class="buttons"><button type="submit" class="approve">Add passkey</button></div>
  </form>

  <div id="admin" hidden>
    <h2>Users</h2>
    <ul id="users" class="passkeys"></ul>
    <details id="new-user-box">
      <summary>Add a user</summary>
      <form id="new-user" novalidate>
        <label for="nu-name">Name</label>
        <input id="nu-name" type="text" maxlength="50" required>
        <label for="nu-user">Username (lowercase letters, numbers, . _ -)</label>
        <input id="nu-user" type="text" autocapitalize="none" spellcheck="false" maxlength="32" required>
        <label for="nu-role">Role</label>
        <select id="nu-role"><option value="approver">Approver: only the PCs you pick</option><option value="admin">Admin: every PC, manages users</option></select>
        <fieldset id="nu-devices" class="devices"><legend>Can approve for</legend></fieldset>
        <div class="buttons"><button type="submit" class="approve">Create user</button></div>
      </form>
    </details>
    <div id="user-setup" hidden></div>

    <h2>Settings</h2>
    <label class="check"><input type="checkbox" id="invite-only"> Invite only: only users you create can sign in.
    When off, anyone at home or on the VPN can request an account (it stays pending until you approve it).</label>

    <h2>Family PCs</h2>
    <p class="hint">Each PC only trusts the passkeys pinned on it: its approvers' and every admin's. After
    changing who can approve for a PC, run <code>update-passkeys.ps1</code> on it with its bundle.</p>
    <ul id="pcs" class="passkeys"></ul>
    <details id="new-pc-box">
      <summary>Add a PC</summary>
      <form id="new-pc" novalidate>
        <label for="pc-name">PC name</label>
        <input id="pc-name" type="text" maxlength="50" placeholder="Mum's laptop" required>
        <fieldset id="pc-approvers" class="devices"><legend>Who can approve for it (admins always can)</legend></fieldset>
        <div class="buttons"><button type="submit" class="approve">Add PC</button></div>
      </form>
    </details>
    <div id="pc-setup" hidden></div>
  </div>
</section>
<p id="message" class="message" role="status" aria-live="polite"></p>`,
    ["/static/webauthn.js", "/static/common.js", "/static/passkeys.js"],
  );
}

export function notFoundPage(): string {
  return layout("Not found", `<h1>Not found</h1><p>This request doesn't exist.</p>`);
}
