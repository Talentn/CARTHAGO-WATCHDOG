// Passkeys. This file asks the browser for a passkey answer and puts it into the form;
// the server checks everything. It is loaded only by the pages that offer a passkey.
(function () {
  "use strict";
  var form = document.querySelector("form[data-passkey]");
  if (!form) return;
  var button = form.querySelector("[data-passkey-button]");
  var answer = form.querySelector("[data-passkey-answer]");
  var note = form.querySelector("[data-passkey-note]");
  var only = form.hasAttribute("data-passkey-only");

  function say(text) {
    if (!note) return;
    note.textContent = text;
    note.hidden = false;
  }
  if (!window.PublicKeyCredential || !navigator.credentials) {
    say("This browser cannot use passkeys");
    return;
  }

  function toBytes(text) {
    var s = text.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var raw = atob(s);
    var out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  }
  function toText(buffer) {
    var b = new Uint8Array(buffer);
    var s = "";
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function withIds(list) {
    return (list || []).map(function (c) {
      return { type: c.type, id: toBytes(c.id) };
    });
  }

  var create = form.getAttribute("data-passkey") === "create";
  var options = JSON.parse(form.getAttribute("data-passkey-options"));
  options.challenge = toBytes(options.challenge);
  if (create) {
    options.user.id = toBytes(options.user.id);
    options.excludeCredentials = withIds(options.excludeCredentials);
  } else {
    options.allowCredentials = withIds(options.allowCredentials);
  }

  // The fields the form needs besides the passkey (the password on a confirmation).
  function filled() {
    var needed = form.querySelectorAll("[data-passkey-needs]");
    for (var i = 0; i < needed.length; i++) {
      if (!needed[i].reportValidity()) return false;
    }
    return true;
  }

  var busy = false;
  function run() {
    if (busy || !filled()) return;
    busy = true;
    if (note) note.hidden = true;
    var asked = create
      ? navigator.credentials.create({ publicKey: options })
      : navigator.credentials.get({ publicKey: options });
    asked.then(function (cred) {
      var r = cred.response;
      var out = { id: toText(cred.rawId), clientDataJSON: toText(r.clientDataJSON) };
      if (create) {
        out.attestationObject = toText(r.attestationObject);
      } else {
        out.authenticatorData = toText(r.authenticatorData);
        out.signature = toText(r.signature);
      }
      answer.value = JSON.stringify(out);
      form.submit();
    }, function (err) {
      busy = false;
      say(err && err.name === "InvalidStateError"
        ? "This device already holds a passkey for this account"
        : "The passkey was not used. Try again");
    });
  }

  button.hidden = false;
  button.addEventListener("click", run);
  if (only) {
    form.addEventListener("submit", function (event) {
      if (answer.value) return;
      event.preventDefault();
      run();
    });
  }
})();
