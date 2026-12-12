"use strict";
// Shared helpers. No inline script anywhere: the CSP allows only same-origin files.
(function () {
  function fmt(ts) {
    return new Date(ts * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  }
  function tick() {
    document.querySelectorAll("time[data-ts]").forEach(function (el) {
      var ts = Number(el.getAttribute("data-ts"));
      if (el.hasAttribute("data-countdown")) {
        var left = Math.max(0, Math.round(ts - Date.now() / 1000));
        el.textContent = left > 0 ? "in " + Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0") : "now";
      } else {
        el.textContent = fmt(ts);
      }
    });
  }
  tick();
  setInterval(tick, 1000);

  window.FE = {
    post: function (url, body) {
      return fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body || {}),
        credentials: "same-origin",
        cache: "no-store",
      }).then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (j) {
          if (!r.ok) {
            var e = new Error(j.error || "HTTP " + r.status);
            e.code = j.error;
            throw e;
          }
          return j;
        });
      });
    },
    say: function (text, kind) {
      var m = document.getElementById("message");
      m.textContent = text;
      m.className = "message" + (kind ? " " + kind : "");
    },
    inDiscord: /Discord/i.test(navigator.userAgent),
    /** A plain-language message for a failed passkey step. */
    explain: function (e) {
      var code = e && (e.code || e.name);
      var text = {
        NotAllowedError: "The passkey prompt was cancelled or timed out. Try again.",
        InvalidStateError: "This password manager already has a passkey for this site. Pick a different one when asked where to save.",
        credential_exists: "That passkey is already registered.",
        token_invalid: "That token isn't valid: it may be mistyped, already used, or older than 30 minutes.",
        token_required: "Paste the enrollment token from the server.",
        passkey_required: "A passkey is already registered. Reload the page and unlock with it.",
        session_invalid: "The page locked itself. Unlock again to continue.",
        last_passkey: "You can't remove the last passkey: add another one first.",
        invalid_label: "Use a name of 1 to 50 characters.",
        challenge_invalid: "That took too long. Try again.",
        no_such_passkey: "That passkey no longer exists. Reload the page.",
        bad_origin: "Open this page from its own address, not inside another app.",
        code_invalid: "That username and code don't match, or the setup code has expired. Codes change every 30 seconds.",
        too_many_attempts: "Too many wrong codes. Wait 15 minutes, or ask your admin for a new setup code.",
        invite_only: "New accounts are invite only. Ask your admin to create one.",
        username_taken: "That username is taken.",
        invalid_username: "Usernames are 2 to 32 lowercase letters, numbers, dots, dashes or underscores.",
        invalid_display_name: "Use a name of 1 to 50 characters.",
        last_admin: "There must always be at least one active admin with a passkey.",
        forbidden: "Only an admin can do that.",
        account_disabled: "This account is disabled.",
        no_approvers: "Nobody can approve requests for this PC yet.",
        not_allowed: "Your account can't approve requests for this PC.",
        too_many_pending: "Too many accounts are waiting for approval. Ask your admin.",
        no_such_user: "That user no longer exists. Reload the page.",
        invalid_device_name: "Give the PC a name of 1 to 50 characters.",
        invalid_approvers: "Pick approvers from the list (admins can always approve).",
        no_such_device: "That PC no longer exists or was already revoked.",
      }[code];
      return text || "Failed: " + (code || (e && e.message) || "unknown error");
    },
  };
})();
