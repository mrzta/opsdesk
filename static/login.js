(function () {
  "use strict";
  var button = document.getElementById("passkey-signin");
  if (!button) return;
  if (!window.PublicKeyCredential) return;
  button.hidden = false;

  var errorLine = document.getElementById("passkey-error");
  var csrf = document.querySelector('input[name="csrf"]');
  function setError(message) {
    errorLine.textContent = message;
    errorLine.hidden = !message;
  }
  function b64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = "";
    for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function unb64url(value) {
    var padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4);
    var binary = atob(padded);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }
  function safeNext(value) {
    try {
      var url = new URL(value || "/app", location.origin);
      return url.origin === location.origin ? url.pathname + url.search + url.hash : "/app";
    } catch (e) {
      return "/app";
    }
  }
  button.addEventListener("click", async function () {
    if (button.disabled) return;
    button.disabled = true;
    setError("");
    try {
      var optionsResponse = await fetch("/login/passkey/options", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf ? csrf.value : "" },
        body: "{}",
        signal: AbortSignal.timeout(30000)
      });
      var optionsBody = await optionsResponse.json().catch(() => ({}));
      if (!optionsResponse.ok || optionsBody.ok !== true) {
        throw new Error(optionsBody.error && optionsBody.error.message ? optionsBody.error.message : "Could not start passkey sign-in.");
      }
      var pub = optionsBody.publicKey;
      var credential = await navigator.credentials.get({
        publicKey: {
          challenge: unb64url(pub.challenge),
          rpId: pub.rpId,
          timeout: pub.timeout,
          userVerification: pub.userVerification,
          allowCredentials: []
        }
      });
      if (!credential) throw new Error("Could not use your passkey.");
      var assertion = credential.response;
      var c = {
        id: b64url(credential.rawId),
        clientDataJSON: b64url(assertion.clientDataJSON),
        authenticatorData: b64url(assertion.authenticatorData),
        signature: b64url(assertion.signature)
      };
      var signResponse = await fetch("/login/passkey", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf ? csrf.value : "" },
        body: JSON.stringify({ credential: c }),
        signal: AbortSignal.timeout(30000)
      });
      var signBody = await signResponse.json().catch(() => ({}));
      if (!signResponse.ok || signBody.ok !== true) {
        throw new Error(signBody.error && signBody.error.message ? signBody.error.message : "Could not sign in with that passkey.");
      }
      var next = typeof signBody.next === "string" ? signBody.next : button.dataset.next;
      location.assign(safeNext(next));
    } catch (error) {
      if (error && error.name === "NotAllowedError") {
        setError("Cancelled. Try again, or use your password.");
      } else {
        setError(error && error.message ? error.message : "Could not use your passkey.");
      }
    } finally {
      button.disabled = false;
    }
  });
})();
