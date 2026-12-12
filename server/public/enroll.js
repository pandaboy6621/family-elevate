"use strict";
// First passkey only: a one-use enrollment token from the server. Later passkeys are added
// from the passkeys page (passkeys.js) after confirming with an existing one.
(function () {
  var W = window.SimpleWebAuthnBrowser;
  var form = document.getElementById("enroll");
  var button = form.querySelector("button");

  if (!W || !W.browserSupportsWebAuthn()) {
    FE.say("This browser can't use passkeys.", "error");
    button.disabled = true;
    return;
  }

  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var token = document.getElementById("token").value.trim();
    var label = document.getElementById("label").value.trim();
    if (!token) return FE.say("Paste the enrollment token from the server.", "error");
    if (!label) return FE.say("Give this passkey a name.", "error");
    button.disabled = true;
    FE.say("Creating the passkey…");

    FE.post("/enroll/options", { token: token, label: label })
      .then(function (opts) { return W.startRegistration({ optionsJSON: opts }); })
      .then(function (resp) { return FE.post("/enroll/verify", { response: resp }); })
      .then(function (r) {
        form.hidden = true;
        FE.say("Passkey “" + r.label + "” registered. Opening the passkeys page…", "ok");
        setTimeout(function () { location.reload(); }, 2000);
      })
      .catch(function (e) {
        FE.say(FE.explain(e), "error");
        button.disabled = false;
      });
  });
})();
