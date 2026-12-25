(() => {
  const wv = window.chrome && window.chrome.webview;
  const form = document.getElementById("connect-form");
  const input = document.getElementById("address");
  const reason = document.getElementById("reason");
  const checking = document.getElementById("checking");
  const connect = document.getElementById("connect");
  const retry = document.getElementById("retry");
  const change = document.getElementById("change");
  let busy = false;

  function post(action, extra) {
    if (!wv) return;
    wv.postMessage(JSON.stringify(Object.assign({ action: action }, extra || {})));
  }

  function showIdle() {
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
    busy = true;
    reason.hidden = true;
    reason.textContent = "";
    checking.hidden = false;
    connect.hidden = false;
    connect.disabled = true;
    retry.hidden = true;
    change.hidden = true;
    input.disabled = true;
  }

  function showError(text) {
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
        showError(message.reason);
      } else {
        showIdle();
      }
    });
  }

  post("ready");
})();
