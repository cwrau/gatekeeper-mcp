"use strict";
(function () {
  const root = document.getElementById("ceremony");
  const button = document.getElementById("go");
  const status = document.getElementById("status");
  if (!root || !button || !status) {
    return;
  }
  const dec = (s) => {
    const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64 + "===".slice((b64.length + 3) % 4);
    return Uint8Array.from(atob(pad), (c) => c.charCodeAt(0));
  };
  const enc = (buf) => {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const post = async (url, body) => {
    const r = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const text = await r.text();
    if (!r.ok) {
      throw new Error(text.trim() || "HTTP " + r.status);
    }
    return JSON.parse(text);
  };
  const say = (msg) => {
    status.textContent = msg;
  };
  const enroll = async () => {
    const opts = (await post(root.dataset.begin, {})).publicKey;
    opts.challenge = dec(opts.challenge);
    opts.user.id = dec(opts.user.id);
    (opts.excludeCredentials || []).forEach((c) => {
      c.id = dec(c.id);
    });
    const cred = await navigator.credentials.create({ publicKey: opts });
    const out = {
      id: cred.id,
      rawId: enc(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: enc(cred.response.clientDataJSON),
        attestationObject: enc(cred.response.attestationObject),
        transports: cred.response.getTransports ? cred.response.getTransports() : [],
      },
      clientExtensionResults: cred.getClientExtensionResults(),
    };
    if (cred.authenticatorAttachment) {
      out.authenticatorAttachment = cred.authenticatorAttachment;
    }
    return post(root.dataset.finish, out);
  };
  const login = async () => {
    const opts = (await post(root.dataset.begin, {})).publicKey;
    opts.challenge = dec(opts.challenge);
    (opts.allowCredentials || []).forEach((c) => {
      c.id = dec(c.id);
    });
    const cred = await navigator.credentials.get({ publicKey: opts });
    const out = {
      id: cred.id,
      rawId: enc(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: enc(cred.response.clientDataJSON),
        authenticatorData: enc(cred.response.authenticatorData),
        signature: enc(cred.response.signature),
      },
      clientExtensionResults: cred.getClientExtensionResults(),
    };
    if (cred.response.userHandle) {
      out.response.userHandle = enc(cred.response.userHandle);
    }
    if (cred.authenticatorAttachment) {
      out.authenticatorAttachment = cred.authenticatorAttachment;
    }
    return post(root.dataset.finish, out);
  };
  button.addEventListener("click", async () => {
    button.disabled = true;
    say("Waiting for the passkey...");
    try {
      const res = root.dataset.mode === "enroll" ? await enroll() : await login();
      if (res.message) {
        say(res.message);
      }
      if (res.redirect && root.dataset.mode !== "enroll") {
        window.location.assign(res.redirect);
      }
    } catch (e) {
      say("Failed: " + (e && e.message ? e.message : String(e)));
      button.disabled = false;
    }
  });
})();
