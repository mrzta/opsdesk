(() => {
  const wv = window.chrome && window.chrome.webview;
  const form = document.getElementById("connect-form");
  const input = document.getElementById("address");
  const reason = document.getElementById("reason");
  const checking = document.getElementById("checking");
  const connect = document.getElementById("connect");
  const retry = document.getElementById("retry");
  const change = document.getElementById("change");
  const trust = document.getElementById("trust");
  const hint = document.getElementById("hint");
  const install = document.getElementById("install");
  const check = document.getElementById("check");
  let busy = false;

  // The app's own version: always here, also while no server answers.
  function showApp(app) {
    document.getElementById("app").hidden = false;
    document.getElementById("version").textContent = document.title + " VPN " + app.version;
    document.getElementById("news").textContent = app.text;
    install.textContent = "Install " + app.newer;
    install.hidden = !app.newer || app.off !== "" || app.busy;
    check.hidden = app.off !== "" || app.busy;
    install.disabled = check.disabled = app.checking;
  }

  function post(action, extra) {
    if (!wv) return;
    wv.postMessage(JSON.stringify(Object.assign({ action: action }, extra || {})));
  }

  function showIdle() {
    hint.hidden = false;
    trust.hidden = true;
    reason.hidden = true;
    reason.textContent = "";
    checking.hidden = true;
    connect.hidden = false;
    retry.hidden = true;
    change.hidden = true;
    input.disabled = false;
    connect.disabled = false;
  }

  function showBusy() {
    hint.hidden = true;
    busy = true;
    trust.hidden = true;
    reason.hidden = true;
    reason.textContent = "";
    checking.hidden = false;
    connect.hidden = false;
    connect.disabled = true;
    retry.hidden = true;
    change.hidden = true;
    input.disabled = true;
  }

  function showError(text, canTrust) {
    hint.hidden = true;
    trust.hidden = !canTrust;
    reason.textContent = text.replace(/([0-9A-F]{2}:)(?=[0-9A-F]{2})/g, "$1\u200b"); // a check code only breaks between its pairs
    reason.hidden = false;
    checking.hidden = true;
    connect.hidden = true;
    retry.hidden = canTrust;
    change.hidden = false;
    change.textContent = canTrust ? "Cancel" : "Change address";
    input.disabled = false;
    retry.disabled = false;
    change.disabled = false;
  }

  function send() {
    if (busy) return;
    showBusy();
    post("connect", { address: input.value });
    if (/^\s*OPSDESK1|\/setup\?token=/i.test(input.value)) input.value = ""; // it holds a key: the app has it now
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    send();
  });
  retry.addEventListener("click", () => {
    if (busy) return;
    busy = false;
    send();
  });
  trust.addEventListener("click", () => {
    if (busy) return;
    showBusy();
    post("trust");
  });
  for (const way of ["code", "file", "check", "install"]) document.getElementById(way).addEventListener("click", () => post(way));
  change.addEventListener("click", () => {
    busy = false;
    post("cancel");
    showIdle();
    input.focus();
    input.select();
  });

  if (wv) {
    wv.addEventListener("message", (event) => {
      let message;
      try {
        message = typeof event.data === "string" ? JSON.parse(event.data) : event.data;
      } catch {
        return;
      }
      if (message && message.app) showApp(message.app);
      if (!message || message.type !== "state") return;
      busy = false;
      if (typeof message.address === "string" && message.address !== "") {
        input.value = message.address;
      }
      if (typeof message.reason === "string" && message.reason !== "") {
        showError(message.reason, message.trust === true); // a certificate to compare: yes or no, nothing else
      } else {
        showIdle();
      }
    });
  }

  post("ready");
})();
