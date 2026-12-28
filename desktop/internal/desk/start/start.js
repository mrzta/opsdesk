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
  const route = document.getElementById("route");
  let busy = false;

  function post(action, extra) {
    if (!wv) return;
    wv.postMessage(JSON.stringify(Object.assign({ action: action }, extra || {})));
  }

  function showIdle() {
    route.className = "route";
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
    route.className = "route busy";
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
    route.className = "route failed";
    hint.hidden = true;
    trust.hidden = !canTrust;
    reason.textContent = text;
    reason.hidden = false;
    checking.hidden = true;
    connect.hidden = true;
    retry.hidden = false;
    change.hidden = false;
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
  for (const way of ["code", "file"]) document.getElementById(way).addEventListener("click", () => post(way));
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
      if (!message || message.type !== "state") return;
      busy = false;
      if (typeof message.address === "string" && message.address !== "") {
        input.value = message.address;
      }
      if (typeof message.reason === "string" && message.reason !== "") {
        showError(message.reason, message.trust === true);
      } else {
        showIdle();
      }
    });
  }

  post("ready");
})();
