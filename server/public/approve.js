"use strict";
(function () {
  var W = window.SimpleWebAuthnBrowser;
  var form = document.getElementById("decide");
  var id = form.getAttribute("data-request");
  var hint = document.getElementById("safari-hint");
  var buttons = form.querySelectorAll("button");

  if (FE.inDiscord) hint.hidden = false;
  if (!W || !W.browserSupportsWebAuthn()) {
    hint.hidden = false;
    FE.say("This browser can't use passkeys.", "error");
    buttons.forEach(function (b) { b.disabled = true; });
    return;
  }

  var MESSAGES = {
    request_approved: "Already approved.",
    request_denied: "Already denied.",
    request_expired: "This request has expired.",
    challenge_invalid: "That confirmation was already used or timed out. Try again.",
    no_approvers: "Nobody can approve requests for this PC yet. An admin assigns approvers on the account page.",
    not_allowed: "That passkey's account can't approve requests for this PC.",
  };

  function decide(decision) {
    var minutes = decision === "approved" ? Number(document.getElementById("minutes").value) : 0;
    var body = { decision: decision, minutes: minutes };
    buttons.forEach(function (b) { b.disabled = true; });
    FE.say("Confirm with Face ID or Touch ID…");
    FE.post("/r/" + id + "/options", body)
      .then(function (opts) { return W.startAuthentication({ optionsJSON: opts }); })
      .then(function (resp) {
        body.response = resp;
        return FE.post("/r/" + id + "/verify", body);
      })
      .then(function (res) {
        FE.say(res.status === "approved" ? (document.getElementById("minutes").type === "hidden" ? "Approved for this one action." : "Approved for " + res.minutes + " minutes.") : "Denied.", "ok");
        setTimeout(function () { location.reload(); }, 1200);
      })
      .catch(function (e) {
        var known = e && e.code && MESSAGES[e.code];
        if (e && e.name === "NotAllowedError") {
          FE.say("Cancelled, or Face ID wasn't available. Nothing was decided.", "error");
          hint.hidden = false;
        } else {
          FE.say(known || "Couldn't confirm: " + (e && e.message ? e.message : "unknown error"), "error");
        }
        if (!known || e.code === "challenge_invalid") buttons.forEach(function (b) { b.disabled = false; });
      });
  }

  document.getElementById("approve").addEventListener("click", function () { decide("approved"); });
  document.getElementById("deny").addEventListener("click", function () { decide("denied"); });
})();
