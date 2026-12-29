/* The app's window: plain JavaScript, no framework, no build step.
   Everything from the server is put in with textContent, never HTML. */
(function () {
  "use strict";

  var app = document.getElementById("app");
  var live = document.getElementById("live");
  var view = null;
  var name = ""; // the brand's name, from the view
  var seen = ""; // the last view as text: the same one is not drawn twice
  var page = "vpn"; // or "exits", "protection", "settings"
  var typed = { server: "", person: "", password: "", show: false }; // on the page that connects this PC
  var wv = window.chrome && window.chrome.webview ? window.chrome.webview : null;
  var fault = ""; // a failure of this window itself, shown above the app's own notices
  var waited = 0; // times "ready" was sent again because no view came
  var busy = null; // the pressed button that is still working: {action, was, timer}
  var busyWords = { connect: "Connecting...", disconnect: "Disconnecting...", check_leaks: "Checking..." };

  function post(action, args) {
    if (!wv || typeof wv.postMessage !== "function") {
      problem("This window cannot reach the app. Close it and open it again from the icon.");
      return false;
    }
    var msg = { action: action };
    if (args) {
      for (var k in args) {
        if (Object.prototype.hasOwnProperty.call(args, k)) msg[k] = args[k];
      }
    }
    try {
      wv.postMessage(JSON.stringify(msg));
    } catch (e) {
      problem("The app did not take that. Try again.");
      return false;
    }
    if (fault) { fault = ""; render(); }
    return true;
  }

  // What has to change before a pressed button stops saying it is working. Byte counts and
  // durations are left out: they change by themselves.
  function answerMark() {
    var v = view.vpn || {};
    var l = view.leaks || {};
    return JSON.stringify([v.state, v.line, v.primary_action, v.secondary_action, l.checking, l.checked, l.at, view.notices]);
  }

  function stopBusy() {
    if (busy) clearTimeout(busy.timer);
    busy = null;
  }

  // press sends an action and, for the slow ones, marks its button as working at once.
  function press(action, args) {
    if (busy && busy.action === action) return;
    if (!post(action, args) || !busyWords[action]) return;
    stopBusy();
    busy = { action: action, was: answerMark(), timer: setTimeout(function () {
      busy = null;
      problem("Nothing has changed yet. Try again.");
    }, 15000) };
    render();
  }

  function problem(text) {
    fault = text;
    if (view) render();
    else plain(text);
  }

  function receive(data) {
    var parsed = data;
    if (typeof data === "string") {
      try { parsed = JSON.parse(data); } catch (e) { parsed = null; }
    }
    if (!parsed || typeof parsed !== "object") {
      // The last good view stays on screen; only a window with nothing to show says so.
      if (!view) plain("The window could not read what the app sent. Close it and open it again from the icon.");
      return;
    }
    var text = JSON.stringify(parsed);
    if (text === seen) return;
    seen = text;
    if (!parsed.login !== !(view && view.login)) { // it comes or goes: the first page follows, and what was typed is of no more use
      page = "vpn";
      typed = { server: "", person: "", password: "", show: false };
    }
    if (parsed.login && parsed.login.server && !typed.server) typed.server = parsed.login.server;
    view = parsed;
    name = view.name || "";
    if (name) document.title = name + " VPN";
    if (busy && busy.was !== answerMark()) stopBusy();
    render();
  }

  if (wv && typeof wv.addEventListener === "function") {
    wv.addEventListener("message", function (e) { receive(e.data); });
  }
  window.addEventListener("app-view", function (e) { receive(e.detail); });

  // ---- tiny DOM builder (text only) ----
  function el(tag, attrs) {
    var node = document.createElement(tag);
    if (attrs) {
      for (var k in attrs) {
        if (!Object.prototype.hasOwnProperty.call(attrs, k)) continue;
        var v = attrs[k];
        if (v === null || v === undefined || v === false) continue;
        if (k === "text") node.textContent = String(v);
        else if (k === "class") node.className = String(v);
        else if (k === "checked" || k === "disabled" || k === "selected") node[k] = !!v;
        else if (k === "value") node.value = v;
        else if (k === "on") {
          for (var ev in v) {
            if (Object.prototype.hasOwnProperty.call(v, ev)) node.addEventListener(ev, v[ev]);
          }
        } else node.setAttribute(k, v === true ? "" : String(v));
      }
    }
    for (var i = 2; i < arguments.length; i++) append(node, arguments[i]);
    return node;
  }

  function append(node, child) {
    if (child === null || child === undefined || child === false) return;
    if (Array.isArray(child)) { child.forEach(function (c) { append(node, c); }); return; }
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }

  var NS = "http://www.w3.org/2000/svg";
  function svgIcon(paths, box) {
    var svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", box || "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.9");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    paths.forEach(function (d) {
      if (d[0] === "circle") {
        var c = document.createElementNS(NS, "circle");
        c.setAttribute("cx", d[1]); c.setAttribute("cy", d[2]); c.setAttribute("r", d[3]);
        svg.appendChild(c);
      } else if (d[0] === "rect") {
        var r = document.createElementNS(NS, "rect");
        r.setAttribute("x", d[1]); r.setAttribute("y", d[2]);
        r.setAttribute("width", d[3]); r.setAttribute("height", d[4]); r.setAttribute("rx", d[5] || 0);
        svg.appendChild(r);
      } else {
        var p = document.createElementNS(NS, "path");
        p.setAttribute("d", d[0]);
        svg.appendChild(p);
      }
    });
    return svg;
  }

  var icons = {
    power: function () { return svgIcon([["M12 3v9"], ["M18.4 6.6a9 9 0 1 1-12.8 0"]]); },
    gear: function () { return svgIcon([["M4 7h9"], ["M17 7h3"], ["circle", 15, 7, 2], ["M4 17h3"], ["M11 17h9"], ["circle", 9, 17, 2]]); },
    back: function () { return svgIcon([["M10 3.5L5.5 8l4.5 4.5"]], "0 0 16 16"); },
    check: function () { return svgIcon([["M5 12.5l4.5 4.5L19 7.5"]]); },
    chevron: function () { return svgIcon([["M6 3.5l4.5 4.5L6 12.5"]], "0 0 16 16"); }
  };

  function focusKey(node) {
    if (!node || !node.getAttribute) return null;
    return node.getAttribute("data-key");
  }

  function button(text, cls, action, args, opts) {
    var working = !!busy && busy.action === action;
    var attrs = { class: "btn " + (cls || ""), type: "button", text: working ? busyWords[action] : text };
    if (opts && opts.key) attrs["data-key"] = opts.key;
    if (opts && opts.disabled) attrs.disabled = true;
    // Not "disabled": a working button keeps the keyboard focus.
    if (working) { attrs["aria-busy"] = "true"; attrs["aria-disabled"] = "true"; }
    attrs.on = { click: function () { if (!opts || !opts.disabled) press(action, args); } };
    return el("button", attrs);
  }

  function actionButton(text, cls, action, opts) {
    return button(text, cls, action, null, opts);
  }

  function go(to) {
    page = to;
    render();
    var first = app.querySelector(to !== "vpn" ? '[data-key="back"]' : view.login ? "form input" : '[data-key="vpn-primary"]');
    if (first) first.focus();
  }

  function pageHead(title) {
    return el("header", { class: "page-head" },
      el("button", { class: "icon-btn", type: "button", "aria-label": "Back", "data-key": "back", on: { click: function () { go("vpn"); } } }, icons.back()),
      el("h1", { text: title }));
  }

  function noticeList() {
    var notices = view.notices || [];
    if (!fault && !notices.length) return null;
    var list = el("div", { class: "notice-list" });
    if (fault) {
      list.appendChild(el("div", { class: "notice bad", role: "alert" },
        el("strong", { text: "Not done" }), el("span", { class: "notice-text", text: fault })));
    }
    notices.forEach(function (n, i) {
      var cls = "notice " + (n.kind || "info");
      var kids = [el("strong", { text: n.title }), el("span", { class: "notice-text", text: n.text })];
      if (n.action && n.button) {
        kids.push(actionButton(n.button, n.kind === "bad" ? "" : "secondary", n.action, { key: "notice-" + n.action + "-" + i }));
      }
      list.appendChild(el("div", { class: cls, role: n.kind === "bad" ? "alert" : "status" }, kids));
    });
    return list;
  }

  function shell(content) {
    return el("div", { class: "win", "aria-label": name + " VPN" }, el("main", { class: "main", id: "main" }, content));
  }

  function pageWrap(children) { return el("div", { class: "page" }, children); }

  function dot(tone) { return el("span", { class: "status-dot " + (tone || ""), "aria-hidden": "true" }); }

  function factsHtml(items) {
    return el("div", { class: "facts" }, items.map(function (f) {
      return el("div", { class: "fact" },
        el("span", { class: "fact-label", text: f.label }),
        el("strong", { class: "fact-value", text: f.value }),
        f.sub ? el("span", { class: "fact-sub", text: f.sub }) : null
      );
    }));
  }

  // A grey name on the left, what it is on the right. With "to" it opens that page.
  function row(label, value, to, bad) {
    var kids = [
      el("span", { class: "row-label", text: label }),
      el("span", { class: "row-value" + (bad ? " bad" : ""), text: value }),
      to ? icons.chevron() : null
    ];
    if (!to) return el("div", { class: "row" }, kids);
    return el("button", { class: "row", type: "button", "data-key": "row-" + to, on: { click: function () { go(to); } } }, kids);
  }

  // The round button and the state in words, as in the Android app.
  function powerButton() {
    var v = view.vpn;
    var act = v.primary_action;
    var switches = act === "connect" || act === "disconnect";
    var working = !!busy && (busy.action === "connect" || busy.action === "disconnect");
    var on = act === "disconnect";
    var title = working ? busyWords[busy.action] : v.title;
    return el("section", { class: "power tone-" + (working ? "warn" : v.tone || "idle") },
      el("div", { class: "ring" }, el("button", {
        class: "power-btn" + (on ? " on" : ""), type: "button", "data-key": "vpn-primary",
        "aria-label": v.primary || v.title, disabled: !act, "aria-busy": working ? "true" : null,
        on: { click: function () { if (act && !working) press(act); } }
      }, icons.power())),
      el("h1", { class: title.length > 18 ? "long" : null, text: title }),
      el("p", { class: "power-line", text: v.line }),
      switches ? el("p", { class: "power-tap", "aria-hidden": "true", text: working ? "" : v.primary === "Try again" ? "Click to try again" : on ? "Click to disconnect" : "Click to connect" })
        : v.primary ? button(v.primary, "btn-large btn-primary", act, null, { key: "power-word" }) : null,
      v.secondary ? button(v.secondary, "btn-large", v.secondary_action, null, { key: "vpn-secondary" }) : null
    );
  }

  function topBar() {
    return el("header", { class: "top" },
      el("p", null, el("strong", { text: name + " VPN" }), " ", el("span", { class: "version", text: view.app.version })),
      updateButtons(view.app, true),
      el("button", { class: "icon-btn", type: "button", "aria-label": "Settings", title: "Settings", "data-key": "gear", on: { click: function () { go("settings"); } } }, icons.gear()));
  }

  function field(id, label, more) {
    var attrs = { id: id, type: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", "data-key": id, value: typed[id],
      disabled: view.login.busy, on: { input: function (e) { typed[id] = e.target.value; } } };
    for (var k in more) attrs[k] = more[k];
    return el("div", { class: "field" }, el("label", { for: id, text: label }), el("input", attrs));
  }

  // The page that connects this PC: first the server, then the name and the password.
  function loginPage() {
    var l = view.login;
    function send(e) {
      e.preventDefault();
      if (l.busy) return;
      Array.prototype.forEach.call(e.target.querySelectorAll(".field input"), function (i) { typed[i.id] = i.value; }); // also what a program filled in
      if (l.who) post("login", { person: typed.person, password: typed.password });
      else post("login_server", { server: typed.server });
      if (/\/setup\?token=/i.test(typed.server)) typed.server = ""; // it opens in the browser
    }
    var words = !l.who ? [
      field("server", "Server", { placeholder: "vpn.example.com" }),
      el("p", { class: "set-desc", text: "The address of your own server. Whoever runs it gives you this, with your name and password." })
    ] : [
      el("p", { class: "login-at" }, "Server: ", el("strong", { text: l.server })),
      field("person", "Name"),
      field("password", "Password", { type: typed.show ? "text" : "password" }),
      el("label", { class: "show" }, el("input", { type: "checkbox", checked: typed.show, "data-key": "show", on: { change: function (e) { typed.show = e.target.checked; render(); } } }), "Show the password")
    ];
    return pageWrap([
      topBar(),
      view.app.news ? el("p", { class: "set-desc", role: "status", text: view.app.text }) : null,
      el("form", { class: "login", novalidate: true, on: { submit: send } },
        el("h1", { text: "Connect this PC" }),
        words,
        fault || l.problem ? el("p", { class: "login-problem", role: "alert", text: fault || l.problem }) : null,
        el("div", { class: "login-buttons" },
          el("button", { class: "btn btn-large btn-primary", type: "submit", "data-key": "login-go", "aria-disabled": l.busy ? "true" : null,
            text: l.busy ? (l.who ? "Connecting..." : "Looking for the server...") : l.who ? "Connect" : "Next" }),
          l.back && !l.busy ? actionButton(l.who ? "Another server" : "Cancel", "btn-large", "login_back", { key: "login-back" }) : null)),
      l.who || l.busy ? null : el("section", { class: "login-ways" },
        el("p", { class: "set-desc", text: "No name and password? There are two other ways:" }),
        actionButton("Use a WireGuard file", "link-btn", "import_conf", { key: "way-file" }),
        actionButton("Use a one-time code", "link-btn", "new_token", { key: "way-code" }))
    ]);
  }

  function vpnPage() {
    var v = view.vpn;
    var exits = view.exits;
    var there = v.state !== "noserver" && v.state !== "not_setup" && v.state !== "setting_up";
    var data = String(v.data || "").split(" / ");
    var rows = !there ? null : el("section", { class: "rows", "aria-label": "Connection" },
      row(v.primary_action === "disconnect" ? "Going out through" : "Will go out through",
        exits.current, "exits"),
      row("Websites see", v.seen),
      v.state === "connected" ? row("Data since connected", (data[0] || "0 MB") + " down, " + (data[1] || "0 MB") + " up") : null,
      row("Protection", view.protection.short, "protection")
    );
    return pageWrap([
      topBar(),
      view.app.news ? el("p", { class: "set-desc", role: "status", text: view.app.text }) : null,
      noticeList(),
      powerButton(),
      rows,
      view.once ? el("div", { class: "once-line" },
        el("span", { text: view.once.text }),
        actionButton(view.once.button, "btn-small", view.once.action, { key: "once-" + view.once.action })) : null
    ]);
  }

  function exitsPage() {
    var exits = view.exits;
    var list = !exits.options ? null : el("div", { class: "exit-list", role: "radiogroup", "aria-label": "Go out through" }, exits.options.map(function (o, i) {
      return el("button", {
        class: "exit-option", type: "button", role: "radio", "aria-checked": o.current ? "true" : "false",
        "data-key": "exit-" + i, disabled: !exits.can_set,
        on: { click: function () { if (exits.can_set && !o.current) post("choose_exit", { exit: o.name }); } }
      },
        el("span", { class: "exit-text" }, el("span", { class: "exit-name", text: o.label }), el("span", { class: "exit-meta", text: o.meta })),
        o.current ? icons.check() : null);
    }));
    return pageWrap([
      pageHead("Go out through"), noticeList(), list,
      exits.why ? el("p", { class: "set-desc", role: "status", text: exits.why }) : null,
      // Nothing to choose from yet: say where that comes from.
      exits.can_set && exits.options.length < 2 ? el("section", { class: "admin-line" },
        el("p", { class: "set-desc", text: "There is no exit node yet. Whoever runs the server adds Private Internet Access on its web page, with their own account there. Then you choose it here." }),
        actionButton("Add one on the web page", "btn-primary", "open_app", { key: "add-exit" })) : null,
      el("p", { class: "set-desc", text: "Websites see the address of what you choose here. It counts for this PC only." })
    ]);
  }

  function switchControl(id, checked, label, action, disabled) {
    var input = el("input", {
      id: id, type: "checkbox", role: "switch", checked: !!checked, disabled: !!disabled,
      "aria-label": label, "data-key": id,
      on: { change: function () {
        // The switch moves when the app says it is done: a "No" or a failure leaves it where it was.
        var want = input.checked;
        input.checked = !!checked;
        if (!disabled) post(action, { on: want });
      } }
    });
    return el("span", { class: "setting-side" },
      el("span", { class: "switch-state", text: checked ? "On" : "Off" }),
      el("label", { class: "switch" }, input, el("span", { class: "slider" }))
    );
  }

  function protectionRow(id, label, note, on, action) {
    return el("div", { class: "setting-row" },
      el("div", { class: "setting-copy" },
        el("label", { class: "setting-label", for: id, text: label }),
        el("p", { class: "setting-desc", text: note })
      ),
      switchControl(id, on, label, action, !view.protection.can_change)
    );
  }

  function protectionRows() {
    var p = view.protection;
    return [
      protectionRow("dns-leaks", "DNS leak protection", p.dns_note, p.dns_on, "set_dns"),
      protectionRow("kill-switch", p.kill_name, p.kill_note, p.kill_on, "set_kill"),
      p.always ? el("p", { class: "set-desc", text: p.always }) : null
    ];
  }

  // The leak check as one row, and what it found under it.
  function leakRows(buttonClass) {
    var leaks = view.leaks;
    var tone = leaks.checking ? "warn" : !leaks.checked ? "idle" : leaks.tone === "ok" || leaks.tone === "bad" ? leaks.tone : "warn";
    var title = leaks.checking ? "Checking for leaks..." : leaks.checked ? leaks.title : "Leaks not checked yet";
    var line = leaks.checking ? "Trying addresses that belong to nobody." : String(leaks.line || "").replace(/^No leak found\.\s*/, "");
    var check = button("Check for leaks", buttonClass, "check_leaks", null, { key: "check-leaks" });
    if (leaks.checking) {
      check.textContent = busyWords.check_leaks;
      check.setAttribute("aria-busy", "true");
      check.disabled = true;
    }
    var row = el("div", { class: "setting-row leak-row " + tone },
      el("div", { class: "setting-copy", role: "status" },
        el("strong", { class: "setting-label" }, tone === "idle" ? null : dot(tone), title),
        el("p", { class: "setting-desc", text: line })
      ),
      check
    );
    return [row, !leaks.checked ? null : factsHtml([
      { label: "DNS", value: leaks.dns || "Unknown", sub: "What Windows asks" },
      { label: "IPv6", value: leaks.ipv6, sub: leaks.ipv6_sub },
      { label: "Other DNS", value: leaks.dns_blocked ? "Blocked" : "Open", sub: leaks.name_rules ? "Some software has its own name rules" : "Outside the VPN" }
    ])];
  }

  function protectionPage() {
    var switches = el("section", { class: "card setting-card", "aria-label": "Protection switches" },
      protectionRows(),
      view.protection.has_service ? null : el("p", { class: "set-desc", text: "The VPN is not set up in this app yet." })
    );
    var leakCard = el("section", { class: "card setting-card", "aria-label": "Leak check" }, leakRows("btn-primary"));
    return pageWrap([pageHead("Protection"), noticeList(), switches, leakCard]);
  }

  // One button to look for a new version of this app, and one to install what was found. On the first page there is room for one.
  function updateButtons(a, one) {
    if (a.off || a.busy) return null;
    return el("div", { class: "upd-actions" },
      a.newer ? actionButton("Install " + a.newer, "btn-primary btn-small", "install_app_update", { key: "install-app-update", disabled: a.checking }) : null,
      one && a.newer ? null : actionButton(a.checking ? "Checking..." : "Check for updates", "btn-small", "check_app_updates", { key: "check-app-updates", disabled: a.checking })
    );
  }

  function appUpdateCard(a) {
    return el("section", { class: "card upd-card app-update" },
      el("div", null,
        el("strong", { text: name + " VPN " + a.version }),
        el("p", { class: "set-desc", role: "status", text: a.text })
      ),
      updateButtons(a)
    );
  }

  function switchRow(id, label, on, action, note, disabled) {
    return el("div", { class: "set-row" },
      el("div", { class: "set-head" },
        el("label", { class: "setting-label", for: id, text: label }),
        switchControl(id, on, label, action, !!disabled)
      ),
      el("p", { class: "set-desc", text: note })
    );
  }

  function startupRow() {
    return switchRow("startup", "Start with Windows", view.settings.startup, "set_startup", "Open quietly to the tray when you sign in.");
  }

  function serverRow() {
    var s = view.settings;
    return el("div", { class: "set-row" },
      el("div", { class: "set-kv" },
        el("span", { class: "k", text: "Address" }),
        el("span", { class: "v", text: s.address || "Not connected" })
      ),
      el("div", { class: "set-kv" },
        el("span", { class: "k", text: "Server" }),
        el("span", { class: "v", text: s.server_name ? s.server_name + (s.server_version ? " " + s.server_version : "") : (view.server.label || "Unknown") })
      ),
      !s.address ? null : el("p", { class: "set-desc", text: "Whoever runs the server finds people, devices and exit nodes on its web page. The browser warns there once, because the server made its own certificate: choose Advanced, then Continue." }),
      el("div", { class: "link-lines" },
        s.address ? button("Manage the server on its web page", "link-btn", "open_app", null, { key: "open-app" }) : null,
        s.can_new_token ? actionButton("Enter a new token...", "link-btn muted-link", "new_token", { key: "new-token" }) : null,
        s.can_check_cert ? actionButton("Check the certificate...", "link-btn muted-link", "check_cert", { key: "check-cert" }) : null
      )
    );
  }

  function aboutRow() {
    var s = view.settings;
    return el("div", { class: "set-row" },
      s.updater_off ? el("p", { class: "set-desc", text: "No self-update: " + s.updater_off }) : null,
      el("div", { class: "set-actions" },
        actionButton("About this app", "link-btn muted-link", "about", { key: "about" })
      )
    );
  }

  function autoUpdateRow() {
    if (view.settings.updater_off) return null;
    return switchRow("auto-updates", "Install updates by itself", view.settings.auto_update, "set_auto_update", "Install new versions of the app when this PC is idle.");
  }

  function removeRow() {
    return el("div", { class: "set-row" },
      el("div", { class: "settings-danger" },
        view.login ? null : actionButton("Sign out...", "btn-danger", "disconnect_all", { key: "disconnect-all" }),
        actionButton("Uninstall...", "btn-danger", "uninstall", { key: "uninstall" })
      ),
      el("p", { class: "set-desc", text: (view.login ? "" : "Sign out switches the VPN off and deletes this PC's connection, for another server or another person. ") + "Uninstall opens Windows' list of installed apps." })
    );
  }

  function settingsPage() {
    function group(title, rows) {
      return el("section", { class: "card set-card pc-group", "aria-label": title },
        el("h2", { class: "card-title", text: title }), rows);
    }
    return pageWrap([
      pageHead("Settings"),
      noticeList(),
      group(view.pc || "This PC", [startupRow(), autoUpdateRow()]),
      group(name + " server", [serverRow()]),
      group("This app", [appUpdateCard(view.app), aboutRow(), removeRow()])
    ]);
  }

  // plain replaces the whole window with one sentence, for when the app's own pages cannot be
  // drawn. It uses nothing from the view, so it always works.
  function plain(text) {
    app.replaceChildren(el("main", { class: "main" },
      el("div", { class: "page" },
        el("div", { class: "notice bad", role: "alert" },
          el("strong", { text: "Window problem" }), el("span", { class: "notice-text", text: text })))));
    drawn = "";
    if (live && live.textContent !== text) live.textContent = text;
  }

  function render() {
    if (!view) return;
    try {
      draw();
    } catch (e) {
      plain("This page could not be shown. Close the window and open it again from the icon; the VPN is not affected.");
    }
  }

  function draw() {
    var active = focusKey(document.activeElement);
    var from = null, to = null; // of the text cursor
    try { from = document.activeElement.selectionStart; to = document.activeElement.selectionEnd; } catch (e) { /* not a text field */ }
    var at = view.login && page !== "settings" ? (view.login.who ? "login-who" : "login") : page;
    var win = shell(view.login && page !== "settings" ? loginPage() : at === "exits" ? exitsPage() : at === "protection" ? protectionPage() : at === "settings" ? settingsPage() : vpnPage());
    var first = drawn !== at && { login: "server", "login-who": "person" }[at];
    // A redraw keeps every list where it was scrolled to, on the same page.
    var scrolled = drawn === at ? scrollers().map(function (n) { return n.scrollTop; }) : [];
    app.replaceChildren(win);
    drawn = at;
    scrollers().forEach(function (n, i) { n.scrollTop = scrolled[i] || 0; });
    if (active) {
      var escaped = (window.CSS && typeof window.CSS.escape === "function")
        ? window.CSS.escape(active)
        : active.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
      var again = app.querySelector('[data-key="' + escaped + '"]');
      if (again && typeof again.focus === "function") again.focus();
      if (again && typeof from === "number" && again.setSelectionRange) again.setSelectionRange(from, to);
    }
    if (first) document.getElementById(first).focus();
    if (live) {
      var text = (view.vpn ? view.vpn.title + ". " + view.vpn.line : "");
      if (view.notices && view.notices.length) text = view.notices[0].title + ". " + view.notices[0].text + ". " + text;
      if (live.textContent !== text) live.textContent = text;
    }
  }

  var drawn = "";
  function scrollers() {
    return Array.prototype.slice.call(app.querySelectorAll(".page"));
  }

  // Ask for the first view, and again if none comes: the window never stays empty without a reason.
  function waitForView() {
    if (view) return;
    if (waited >= 3) {
      plain("The app did not answer this window. Close it and open it again from the icon.");
      return;
    }
    waited++;
    post("ready");
    setTimeout(waitForView, 4000);
  }
  window.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && view && page !== "vpn") go("vpn");
  });
  waitForView();
})();
