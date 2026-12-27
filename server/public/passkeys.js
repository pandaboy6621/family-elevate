"use strict";
// Account page: sign in with a passkey (or a first-time TOTP setup code), manage your passkeys,
// and for admins: users, their passkeys, PC assignments and settings.
// The session token lives only in this page's memory and is sent in request bodies, never as a
// cookie, so other sites can't act on it. Everything user-supplied is shown with textContent.
(function () {
  var W = window.SimpleWebAuthnBrowser;
  var $ = function (id) { return document.getElementById(id); };
  var session = null;
  var lockTimer = null;
  var view = null;

  if (!W || !W.browserSupportsWebAuthn()) {
    FE.say("This browser can't use passkeys.", "error");
    $("unlock").disabled = true;
    return;
  }

  // ───── small DOM helpers ─────

  function el(tag, props, kids) {
    var e = document.createElement(tag);
    Object.keys(props || {}).forEach(function (k) {
      if (k === "text") e.textContent = props[k];
      else if (k === "class") e.className = props[k];
      else if (k === "on") Object.keys(props.on).forEach(function (ev) { e.addEventListener(ev, props.on[ev]); });
      else e.setAttribute(k, props[k]);
    });
    (kids || []).forEach(function (c) { if (c) e.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
    return e;
  }
  function btn(text, cls, onClick) { return el("button", { type: "button", class: cls, text: text, on: { click: onClick } }); }
  function fmt(ts) {
    return ts ? new Date(ts * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "never";
  }
  function fmtMs(ms) { return new Date(ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }); }
  function show(id, on) { $(id).hidden = !on; }
  function fail(e) { if (e.code !== "session_invalid") FE.say(FE.explain(e), "error"); }

  /** QR code from the server's module matrix, as SVG rectangles: no images, no HTML strings. */
  function qrSvg(qr) {
    var NS = "http://www.w3.org/2000/svg";
    var n = qr.size + 8;
    var svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 " + n + " " + n);
    svg.setAttribute("class", "qr");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Setup QR code");
    var bg = document.createElementNS(NS, "rect");
    bg.setAttribute("width", n); bg.setAttribute("height", n); bg.setAttribute("fill", "#fff");
    svg.appendChild(bg);
    qr.rows.forEach(function (row, y) {
      var x = 0;
      while (x < row.length) {
        if (row[x] !== "1") { x++; continue; }
        var start = x;
        while (x < row.length && row[x] === "1") x++;
        var r = document.createElementNS(NS, "rect");
        r.setAttribute("x", start + 4); r.setAttribute("y", y + 4);
        r.setAttribute("width", x - start); r.setAttribute("height", 1); r.setAttribute("fill", "#000");
        svg.appendChild(r);
      }
    });
    return svg;
  }

  function setupBox(target, setup, intro) {
    var box = $(target);
    box.textContent = "";
    box.appendChild(el("div", { class: "setup" }, [
      el("p", { text: intro }),
      qrSvg(setup.qr),
      el("p", { class: "hint", text: "Can't scan? Enter this key in the authenticator app:" }),
      el("code", { text: setup.secret.replace(/(.{4})/g, "$1 ").trim() }),
      el("p", { class: "hint", text: "Username: " + setup.username + " · valid until " + fmtMs(setup.expires_at) +
        ". Then open this page, choose “First time?”, and enter the username and the 6-digit code." }),
      btn("Done, hide this", "secondary", function () { box.textContent = ""; box.hidden = true; }),
    ]));
    box.hidden = false;
    box.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // ───── session ─────

  function startSession(r) {
    session = r.session;
    clearTimeout(lockTimer);
    lockTimer = setTimeout(function () { lock("Signed out after 5 minutes. Sign in again to make changes."); }, r.expires_at - Date.now());
    $("until").textContent = new Date(r.expires_at).toLocaleTimeString(undefined, { timeStyle: "short" });
  }

  function lock(message) {
    session = null;
    view = null;
    clearTimeout(lockTimer);
    show("signed-in", false);
    show("first-passkey", false);
    show("signed-out", true);
    $("unlock").disabled = false;
    $("list").textContent = "";
    $("users").textContent = "";
    $("pcs").textContent = "";
    $("user-setup").textContent = "";
    $("pc-setup").textContent = "";
    FE.say(message || "", message ? "error" : undefined);
  }

  function call(url, body) {
    body = body || {};
    body.session = session;
    return FE.post(url, body).then(function (v) {
      if (v.ended) { lock("You changed your own access, so you've been signed out."); throw { code: "session_invalid" }; }
      return v;
    }, function (e) {
      if (e.code === "session_invalid") lock(FE.explain(e));
      throw e;
    });
  }

  // ───── rendering ─────

  function render(v) {
    view = v;
    show("signed-out", false);
    show("setup-qr", false);
    show("signed-in", true);
    var me = v.me;
    $("whoami").textContent = me.display_name + " (" + me.username + ", " + me.role + ")";
    show("pending", me.status === "pending");

    renderRequests(v.requests || []);

    var list = $("list");
    list.textContent = "";
    v.passkeys.forEach(function (p) {
      list.appendChild(passkeyItem(p, v.passkeys.length > 1, false));
    });

    show("admin", !!v.admin);
    if (v.admin) renderAdmin(v.admin);
  }

  function renderRequests(reqs) {
    var ul = $("requests");
    ul.textContent = "";
    if (reqs.length === 0) {
      ul.appendChild(el("li", { class: "meta", text: "No requests waiting for you." }));
      return;
    }
    reqs.forEach(function (r) {
      var left = Math.max(0, Math.round((r.expires_at * 1000 - Date.now()) / 60000));
      ul.appendChild(el("li", {}, [
        el("div", { class: "name", text: r.windows_user + " on " + r.device }),
        el("div", { class: "meta", text: (r.once ? "One action" : "Wants " + r.minutes + " min") + " · asked " + fmt(r.created_at) + " · expires in " + left + " min" }),
        el("div", { class: "reason", text: r.reason || "(no reason given)" }),
        el("div", { class: "actions" }, [
          // The approval page does the passkey check; it opens in a new tab so this one stays signed in.
          el("a", { class: "button approve", href: "/r/" + encodeURIComponent(r.id), target: "_blank", rel: "noopener noreferrer", text: "Review and decide" }),
        ]),
      ]));
    });
  }

  function refresh() {
    if (!session) return;
    // Only the requests: re-rendering everything would wipe half-filled forms.
    call("/enroll/list", {}).then(function (v) { view = v; renderRequests(v.requests || []); }, fail);
  }
  setInterval(refresh, 15000);
  $("refresh").addEventListener("click", refresh);

  function passkeyItem(p, removable, compact) {
    var name = el("span", { class: "name", text: p.label }, [p.current ? el("span", { class: "tag", text: "signed in with this" }) : null]);
    var actions = el("span", { class: "actions" }, [
      btn("Rename", "secondary", function () { rename(p); }),
      removable ? btn("Remove", "deny", function () { remove(p); }) : null,
    ]);
    if (compact) return el("li", {}, [name, actions]);
    return el("li", {}, [
      el("div", {}, [name]),
      el("div", { class: "meta", text: "Added " + fmt(p.created_at) + " · last used " + fmt(p.last_used_at) }),
      actions,
    ]);
  }

  function deviceName(id) {
    var d = (view.admin.devices || []).filter(function (x) { return x.id === id; })[0];
    return d ? d.name : id;
  }

  function deviceChecks(fieldset, selected) {
    fieldset.querySelectorAll("label").forEach(function (l) { l.remove(); });
    var devices = view.admin.devices;
    if (devices.length === 0) fieldset.appendChild(el("label", { class: "check", text: "No PCs registered yet." }));
    devices.forEach(function (d) {
      var box = el("input", { type: "checkbox", value: d.id });
      box.checked = selected.indexOf(d.id) >= 0;
      fieldset.appendChild(el("label", { class: "check" }, [box, d.name]));
    });
  }

  function checkedDevices(fieldset) {
    return Array.prototype.map.call(fieldset.querySelectorAll("input:checked"), function (b) { return b.value; });
  }

  function renderAdmin(a) {
    $("invite-only").checked = a.invite_only;
    deviceChecks($("nu-devices"), []);
    $("nu-devices").hidden = $("nu-role").value === "admin";

    var users = $("users");
    users.textContent = "";
    a.users.forEach(function (u) {
      var badges = [
        u.role === "admin" ? el("span", { class: "badge admin", text: "admin" }) : null,
        u.status !== "active" ? el("span", { class: "badge " + u.status, text: u.status }) : null,
      ];
      var pcs = u.role === "admin" ? "every PC" : (u.devices.map(deviceName).join(", ") || "no PCs");
      var meta = u.username + " · approves for " + pcs;
      if (u.setup_expires_at) meta += " · setup code valid until " + fmtMs(u.setup_expires_at);
      var keys = el("ul", { class: "sub" }, u.passkeys.map(function (p) { return passkeyItem(p, true, true); }));
      if (u.passkeys.length === 0) keys.appendChild(el("li", { class: "meta", text: "No passkeys yet." }));
      var li = el("li", {}, [
        el("div", { class: "name" }, [u.display_name].concat(badges)),
        el("div", { class: "meta", text: meta }),
        keys,
        el("div", { class: "actions" }, [
          btn("Edit", "secondary", function () { editUser(li, u); }),
          btn("Reset sign-in", "secondary", function () { resetUser(u); }),
          btn("Delete", "deny", function () { deleteUser(u); }),
        ]),
      ]);
      users.appendChild(li);
    });

    var pcs = $("pcs");
    pcs.textContent = "";
    a.devices.forEach(function (d) {
      var state = d.install_expires_at ? " · waiting for install (code valid until " + fmtMs(d.install_expires_at) + ")"
        : d.installed_at ? " · installed " + fmt(d.installed_at) : "";
      if (d.agent_version && d.agent_version !== "0.0.0") state += " · agent " + d.agent_version;
      if (d.unattended) state += " · unattended mode";
      if (d.last_seen_at) state += " · last check-in " + fmtMs(d.last_seen_at * 1000);
      pcs.appendChild(pcItem(d.name, "Added " + fmt(d.created_at) + state + " · approvers: " + (d.approvers.join(", ") || "none"), d, d));
    });
    if (a.devices.length === 0) pcs.appendChild(el("li", { class: "meta", text: "No PCs yet. Add one below." }));

    var approverBox = $("pc-approvers");
    approverBox.querySelectorAll("label").forEach(function (l) { l.remove(); });
    var approvers = a.users.filter(function (u) { return u.role === "approver"; });
    if (approvers.length === 0) approverBox.appendChild(el("label", { class: "check", text: "No approvers yet: only admins will be able to approve." }));
    approvers.forEach(function (u) {
      var box = el("input", { type: "checkbox", value: u.id });
      approverBox.appendChild(el("label", { class: "check" }, [box, u.display_name + (u.status !== "active" ? " (" + u.status + ")" : "")]));
    });
  }

  function pcItem(name, meta, b, device) {
    return el("li", {}, [
      el("div", { class: "name", text: name }),
      el("div", { class: "meta", text: meta }),
      el("div", { class: "meta", text: b.fingerprint ? "Fingerprint " + b.fingerprint : "No passkeys to pin yet." }),
      el("div", { class: "actions" }, [
        device ? btn("New install code", "secondary", function () { newInstallCode(device); }) : null,
        b.bundle ? btn("Copy bundle", "secondary", function () { copy(b.bundle, "Bundle copied. On that PC run update-passkeys.ps1 -Passkeys and paste it."); }) : null,
        device ? btn("Revoke", "deny", function () { revokePc(device); }) : null,
      ]),
    ]);
  }

  function copy(text, done) {
    navigator.clipboard.writeText(text).then(
      function () { FE.say(done, "ok"); },
      function () { FE.say("Couldn't copy: your browser blocked it. Select the text and copy it.", "error"); },
    );
  }

  function revokePc(d) {
    if (!confirm("Revoke " + d.name + "? Its requests will be refused from now on. To use it again you'd add it as a new PC and reinstall.")) return;
    call("/enroll/devices/revoke", { id: d.id }).then(function (v) { render(v); FE.say("Revoked " + d.name + ".", "ok"); }, fail);
  }

  function newInstallCode(d) {
    var msg = d.installed_at
      ? "Make a new install code for " + d.name + "? Using it reinstalls the PC with a new secret; the current install keeps working until then."
      : "Make a new install code for " + d.name + "? Any earlier code for it stops working.";
    if (!confirm(msg)) return;
    call("/enroll/devices/install-code", { id: d.id }).then(function (v) { render(v); showInstall(v); }, fail);
  }

  /** Save the installer as a file. Built from the server's text in memory: nothing in a URL. */
  function download(name, text) {
    var url = URL.createObjectURL(new Blob([text], { type: "application/octet-stream" }));
    var a = el("a", { href: url, download: name });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 10000);
  }

  function showInstall(v) {
    var d = v.device, inst = v.install;
    var box = $("pc-setup");
    box.textContent = "";
    var cmd = el("textarea", { readonly: "", rows: "4", "aria-label": "Install command" });
    cmd.value = inst.command;
    box.appendChild(el("div", { class: "setup" }, [
      el("p", { text: "Install " + d.name + ". The install code works once, until " + fmtMs(inst.expires_at) + "." }),
      el("p", { class: "code", text: inst.code }),
      el("h3", { text: "Installer file" }),
      el("ol", {}, [
        el("li", { text: "Download the installer and copy it to the PC (e.g. with RustDesk's file transfer), or download it on the PC itself." }),
        el("li", { text: "Double-click it and approve the administrator prompt. If Windows warns about it, choose More info > Run anyway." }),
        el("li", { text: "Delete the file afterwards." }),
      ]),
      el("div", { class: "actions" }, [btn("Download installer", "approve", function () { download(inst.file_name, inst.cmd_file); })]),
      el("details", {}, [
        el("summary", { text: "Manual setup (paste a command)" }),
        el("ol", {}, [
          el("li", { text: "On the PC, right-click Start and open Windows PowerShell (Admin) or Terminal (Admin)." }),
          el("li", { text: "Paste and run this command. It downloads the agent from this server; no copy of the repository needed." }),
        ]),
        cmd,
        el("div", { class: "actions" }, [btn("Copy command", "secondary", function () { copy(cmd.value, "Install command copied."); })]),
      ]),
      el("p", { class: "hint", text: "The installer prints a passkey fingerprint: it must be " + (d.fingerprint || "?") + ". Using the code gives the PC its own secret, which is never shown." }),
      el("div", { class: "actions" }, [btn("Done, hide this", "secondary", function () { box.textContent = ""; box.hidden = true; })]),
    ]));
    box.hidden = false;
    box.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  $("new-pc").addEventListener("submit", function (ev) {
    ev.preventDefault();
    call("/enroll/devices/create", { name: $("pc-name").value, approvers: checkedDevices($("pc-approvers")) }).then(function (v) {
      render(v);
      $("new-pc").reset();
      $("new-pc-box").open = false;
      showInstall(v);
      FE.say(v.device.name + " added.", "ok");
    }, fail);
  });

  // ───── your passkeys ─────

  function rename(p) {
    var label = prompt("New name for “" + p.label + "”", p.label);
    if (label === null || !label.trim() || label.trim() === p.label) return;
    call("/enroll/rename", { id: p.id, label: label.trim() }).then(function (v) { render(v); FE.say("Renamed.", "ok"); }, fail);
  }

  function remove(p) {
    var msg = "Remove the passkey “" + p.label + "”? It will no longer sign in or approve requests" +
      (p.current ? ", and you'll be signed out because you signed in with it." : ".");
    if (!confirm(msg)) return;
    call("/enroll/remove", { id: p.id }).then(function (v) {
      render(v);
      FE.say("Removed “" + p.label + "”." + (v.admin ? " Update the PCs with their new bundles." : ""), "ok");
    }, fail);
  }

  $("add").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var input = $("label");
    var label = input.value.trim();
    if (!label) return FE.say("Give the new passkey a name.", "error");
    var b = $("add").querySelector("button");
    b.disabled = true;
    FE.say("Create the new passkey, and pick where to save it…");
    call("/enroll/options", { label: label })
      .then(function (opts) { return W.startRegistration({ optionsJSON: opts }); })
      .then(function (resp) { return FE.post("/enroll/verify", { response: resp }); })
      .then(function (r) {
        input.value = "";
        return call("/enroll/list").then(function (v) {
          render(v);
          FE.say("Passkey “" + r.label + "” added." + (v.admin ? " Update the PCs with their new bundles." : ""), "ok");
        });
      })
      .catch(fail)
      .then(function () { b.disabled = false; });
  });

  // ───── admin ─────

  $("nu-role").addEventListener("change", function () { $("nu-devices").hidden = $("nu-role").value === "admin"; });

  $("new-user").addEventListener("submit", function (ev) {
    ev.preventDefault();
    call("/enroll/users/create", {
      display_name: $("nu-name").value,
      username: $("nu-user").value,
      role: $("nu-role").value,
      devices: checkedDevices($("nu-devices")),
    }).then(function (v) {
      render(v);
      $("new-user").reset();
      $("new-user-box").open = false;
      setupBox("user-setup", v.setup, "Have " + v.setup.username + " scan this now in an authenticator app (Apple Passwords, Google Authenticator, Bitwarden…). It's shown only once.");
      FE.say("User created.", "ok");
    }, fail);
  });

  function editUser(li, u) {
    if (li.querySelector(".edit")) return;
    var name = el("input", { type: "text", maxlength: "50" }); name.value = u.display_name;
    var role = el("select", {}, [el("option", { value: "approver", text: "Approver" }), el("option", { value: "admin", text: "Admin" })]);
    role.value = u.role;
    var status = el("select", {}, [
      el("option", { value: "active", text: "Active" }),
      el("option", { value: "pending", text: "Pending (can't approve)" }),
      el("option", { value: "disabled", text: "Disabled (can't sign in)" }),
    ]);
    status.value = u.status;
    var devs = el("fieldset", { class: "devices" }, [el("legend", { text: "Can approve for" })]);
    deviceChecks(devs, u.devices);
    devs.hidden = u.role === "admin";
    role.addEventListener("change", function () { devs.hidden = role.value === "admin"; });
    var box = el("div", { class: "edit" }, [
      el("label", { text: "Name" }), name,
      el("label", { text: "Role" }), role,
      el("label", { text: "Status" }), status,
      devs,
      el("div", { class: "actions" }, [
        btn("Save", "approve", function () {
          call("/enroll/users/update", {
            id: u.id, display_name: name.value, role: role.value, status: status.value, devices: checkedDevices(devs),
          }).then(function (v) { render(v); FE.say("Saved." + (v.admin ? " Update affected PCs with their new bundles." : ""), "ok"); }, fail);
        }),
        btn("Cancel", "secondary", function () { box.remove(); }),
      ]),
    ]);
    li.appendChild(box);
  }

  function resetUser(u) {
    if (!confirm("Give " + u.display_name + " a new setup QR code (valid 24 hours)?")) return;
    var drop = u.passkeys.length > 0 &&
      confirm("Also remove " + u.display_name + "'s " + u.passkeys.length + " passkey(s)? Choose this if a device was lost. Cancel keeps them.");
    call("/enroll/users/reset", { id: u.id, remove_passkeys: drop }).then(function (v) {
      render(v);
      setupBox("user-setup", v.setup, "New setup code for " + u.display_name + ". Have them scan it now; it's shown only once.");
    }, fail);
  }

  function deleteUser(u) {
    if (!confirm("Delete " + u.display_name + " and their passkeys? They won't be able to sign in or approve anything.")) return;
    call("/enroll/users/delete", { id: u.id }).then(function (v) { render(v); FE.say("Deleted " + u.display_name + ".", "ok"); }, fail);
  }

  $("invite-only").addEventListener("change", function () {
    var on = $("invite-only").checked;
    call("/enroll/settings", { invite_only: on }).then(function (v) {
      render(v);
      FE.say(on ? "Invite only is on." : "Invite only is off: people can request an account from this page.", "ok");
    }, function (e) { $("invite-only").checked = !on; fail(e); });
  });

  // ───── signing in ─────

  $("unlock").addEventListener("click", function () {
    $("unlock").disabled = true;
    FE.say("Confirm with your passkey…");
    FE.post("/enroll/unlock-options")
      .then(function (opts) { return W.startAuthentication({ optionsJSON: opts }); })
      .then(function (resp) { return FE.post("/enroll/unlock", { response: resp }); })
      .then(function (r) { startSession(r); render(r); FE.say(""); })
      .catch(function (e) { FE.say(FE.explain(e), "error"); $("unlock").disabled = false; });
  });

  $("lock").addEventListener("click", function () { lock(); });

  $("totp").addEventListener("submit", function (ev) {
    ev.preventDefault();
    FE.post("/enroll/totp", { username: $("totp-user").value, code: $("totp-code").value })
      .then(function (r) {
        session = r.session;
        $("totp").reset();
        show("signed-out", false);
        show("setup-qr", false);
        show("first-passkey", true);
        $("first-hello").textContent = "Hi " + r.user.display_name + ". Now create your passkey: it's what you'll sign in and approve with from now on.";
        FE.say("");
      })
      .catch(function (e) { FE.say(FE.explain(e), "error"); });
  });

  $("first").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var label = $("first-label").value.trim();
    if (!label) return FE.say("Give this passkey a name.", "error");
    FE.say("Create the passkey, and save it to Apple Passwords…");
    FE.post("/enroll/options", { session: session, label: label })
      .then(function (opts) { return W.startRegistration({ optionsJSON: opts }); })
      .then(function (resp) { return FE.post("/enroll/verify", { response: resp }); })
      .then(function (r) {
        session = null;
        show("first-passkey", false);
        show("signed-out", true);
        FE.say("Passkey “" + r.label + "” created. Sign in with it now. Your setup code no longer works.", "ok");
      })
      .catch(function (e) { FE.say(FE.explain(e), "error"); });
  });

  var request = $("request");
  if (request) {
    request.addEventListener("submit", function (ev) {
      ev.preventDefault();
      FE.post("/enroll/request", { username: $("req-user").value, display_name: $("req-name").value })
        .then(function (setup) {
          request.reset();
          setupBox("setup-qr", setup, "Account requested. Scan this into an authenticator app now (it's shown only once), then use “First time?” below to create your passkey.");
          FE.say("");
        })
        .catch(function (e) { FE.say(FE.explain(e), "error"); });
    });
  }
})();
