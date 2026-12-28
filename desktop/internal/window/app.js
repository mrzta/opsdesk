/* The app's window: plain JavaScript, no framework, no build step.
   Everything from the server is put in with textContent, never HTML. */
(function () {
  "use strict";

  /* schemes:start */
var SCHEMES = [
  { id: "slate", name: "Slate" },
  { id: "warm", name: "Warm" },
  { id: "soft", name: "Soft" },
  { id: "grey", name: "Graphite" },
  { id: "forest", name: "Forest" },
  { id: "ocean", name: "Ocean" },
  { id: "plum", name: "Plum" },
  { id: "sand", name: "Sand" },
  { id: "ink", name: "Ink" },
  { id: "rose", name: "Rose" },
];
/* schemes:end */

  var app = document.getElementById("app");
  var live = document.getElementById("live");
  var view = null;
  var name = ""; // the brand's name, from the view
  var seen = ""; // the last view as text: the same one is not drawn twice
  var page = "vpn";
  var settingsTab = "general";
  var chosen = {}; // update id -> ticked, kept while the page is open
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
    return JSON.stringify([v.state, v.primary_action, v.secondary_action, l.checking, l.checked, l.at, view.notices]);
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
    view = parsed;
    name = view.name || "";
    if (name) document.title = name + " VPN";
    if (busy && busy.was !== answerMark()) stopBusy();
    applyScheme(view.settings ? view.settings.scheme : "warm");
    render();
  }

  if (wv && typeof wv.addEventListener === "function") {
    wv.addEventListener("message", function (e) { receive(e.data); });
  }
  window.addEventListener("app-view", function (e) { receive(e.detail); });

  function applyScheme(id) {
    var known = false;
    for (var i = 0; i < SCHEMES.length; i++) {
      if (SCHEMES[i].id === id) known = true;
    }
    if (!known) id = "warm";
    document.documentElement.setAttribute("data-scheme", id);
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) {
      var colour = getComputedStyle(document.documentElement).getPropertyValue("--bg").trim();
      if (colour) meta.setAttribute("content", colour);
    }
  }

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
    vpn: function () { return svgIcon([["M12 3l7 3v5c0 4.4-2.9 8.4-7 10-4.1-1.6-7-5.6-7-10V6l7-3z"], ["M8.7 12.2l2.2 2.2 4.4-4.6"]]); },
    shield: function () { return svgIcon([["M12 3l7 3v5c0 4.4-2.9 8.4-7 10-4.1-1.6-7-5.6-7-10V6l7-3z"]]); },
    alert: function () { return svgIcon([["M12 3l7 3v5c0 4.4-2.9 8.4-7 10-4.1-1.6-7-5.6-7-10V6l7-3z"], ["M12 8v4.5"], ["M12 15.6h.01"]]); },
    protection: function () { return svgIcon([["M4 7h9"], ["M17 7h3"], ["circle", 15, 7, 2], ["M4 17h3"], ["M11 17h9"], ["circle", 9, 17, 2]]); },
    servers: function () { return svgIcon([["rect", 4, 4, 16, 6, 2], ["rect", 4, 14, 16, 6, 2], ["M8 7h.01"], ["M8 17h.01"]]); },
    updates: function () { return svgIcon([["M12 4v11"], ["M7.5 11.5L12 16l4.5-4.5"], ["M5 20h14"]]); },
    settings: function () { return svgIcon([["circle", 12, 12, 3], ["M19.1 14.4a1.6 1.6 0 0 0 .32 1.76l.06.06a2 2 0 1 1-2.82 2.82l-.06-.06a1.6 1.6 0 0 0-1.76-.32 1.6 1.6 0 0 0-.97 1.47V20a2 2 0 1 1-4 0v-.09a1.6 1.6 0 0 0-1.04-1.47 1.6 1.6 0 0 0-1.76.32l-.06.06a2 2 0 1 1-2.82-2.82l.06-.06a1.6 1.6 0 0 0 .32-1.76 1.6 1.6 0 0 0-1.47-.97H4a2 2 0 1 1 0-4h.09a1.6 1.6 0 0 0 1.47-1.04 1.6 1.6 0 0 0-.32-1.76l-.06-.06a2 2 0 1 1 2.82-2.82l.06.06a1.6 1.6 0 0 0 1.76.32h.01A1.6 1.6 0 0 0 10.8 4.1V4a2 2 0 1 1 4 0v.09a1.6 1.6 0 0 0 .97 1.47 1.6 1.6 0 0 0 1.76-.32l.06-.06a2 2 0 1 1 2.82 2.82l-.06.06a1.6 1.6 0 0 0-.32 1.76v.01c.26.61.86 1.03 1.52 1.03H22a2 2 0 1 1 0 4h-.09a1.6 1.6 0 0 0-1.47.97z"]]); },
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

  function pageHead(title, sub, actionNode, tabNode) {
    var left = el("div", null,
      el("h1", { text: title }),
      sub ? el("p", { class: "page-sub", text: sub }) : null
    );
    var right = null;
    if (actionNode || tabNode) right = el("div", { class: "server-toolbar" }, actionNode, tabNode);
    return el("header", { class: "page-head" }, left, right);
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

  function navButton(id, label, iconFn) {
    var b = el("button", {
      class: "nav-item", type: "button", "aria-current": page === id ? "page" : null,
      "data-key": "nav-" + id,
      on: { click: function () { page = id; render(); } }
    }, iconFn(), el("span", { text: label }));
    return b;
  }

  // Beside the full app's own menu there are no sections of its own: that menu picks the page.
  function shell(content) {
    var nav = view.embedded ? null : el("nav", { class: "rail", "aria-label": "Sections" },
      navButton("vpn", "VPN", icons.vpn),
      navButton("protection", "Protection", icons.protection),
      navButton("servers", "Servers", icons.servers),
      navButton("updates", "Updates", icons.updates),
      navButton("settings", "Settings", icons.settings),
      el("div", { class: "rail-foot", text: view.pc || "This PC" })
    );
    return el("div", { class: "win" + (view.embedded ? " embedded" : ""), "aria-label": name + " VPN" },
      el("div", { class: "win-body" }, nav, el("main", { class: "main", id: "main" }, content))
    );
  }

  function pageWrap(children) {
    if (view.server_line) {
      children = [el("div", { class: "server-line", role: "status" },
        el("span", { text: view.server_line }),
        actionButton(view.server_button || "Try again", "btn-small", "retry_server", { key: "retry-server" })
      )].concat(children);
    }
    return el("div", { class: "page" }, children);
  }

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

  // The VPN page. Beside the full app it carries protection and the leak check too.
  function vpnPage() {
    var one = !!view.embedded;
    var v = view.vpn;
    var fresh = v.state === "not_setup";
    var actions = el("div", { class: "status-actions" });
    if (v.primary) {
      actions.appendChild(button(v.primary, fresh || v.state === "off" || v.state === "blocked" || v.state === "noserver" || v.state === "cert_changed" ? "btn-large btn-primary" : "btn-large", v.primary_action, null, { key: "vpn-primary" }));
    }
    if (v.secondary) {
      actions.appendChild(button(v.secondary, "btn-large", v.secondary_action, null, { key: "vpn-secondary" }));
    }
    var card = el("section", { class: "status-card tone-" + (v.tone || "idle") + (fresh ? " fresh" : "") },
      el("span", { class: "status-badge", "aria-hidden": "true" }, v.tone === "ok" ? icons.vpn() : v.tone === "bad" ? icons.alert() : icons.shield()),
      el("div", { class: "status-text" },
        el("div", { class: "status-title" }, el("h2", { class: v.long_title ? "long" : null, text: v.title })),
        el("p", { class: "status-line", text: v.line })
      ),
      actions
    );

    var data = String(v.data || "").split(" / ");
    var facts = fresh ? null : factsHtml([
      { label: "Internet", value: v.internet, sub: v.internet_sub },
      { label: "Downloaded", value: data[0] || "0 MB", sub: v.data_sub },
      { label: "Uploaded", value: data[1] || "0 MB", sub: v.data_sub }
    ]);

    var parts = [one ? pageHead("This PC's VPN") : pageHead("VPN", view.pc || "This PC"), noticeList(), card, facts];

    var exits = view.exits;
    if (!fresh && exits && exits.options && exits.options.length) {
      var list = el("div", { class: "exit-list", role: "radiogroup", "aria-label": "Exit node" });
      exits.options.forEach(function (o, i) {
        var disabled = !exits.can_set;
        var row = el("button", {
          class: "exit-option", type: "button", role: "radio", "aria-checked": o.current ? "true" : "false",
          "data-key": "exit-" + i, disabled: disabled,
          on: { click: function () { if (!disabled && !o.current) post("choose_exit", { exit: o.name }); } }
        },
          el("span", { class: "radio-mark", "aria-hidden": "true" }),
          el("span", { class: "exit-name", text: o.label }),
          el("span", { class: "exit-meta", text: o.meta })
        );
        if (o.current) row.classList.add("current");
        list.appendChild(row);
      });
      var exitCard = el("section", { class: "card exit-card", "aria-labelledby": "exit-title" },
        el("h2", { class: "card-title", id: "exit-title", text: "Exit node" }),
        list,
        exits.why ? el("p", { class: "set-desc", text: exits.why }) : null
      );
      parts.push(exitCard);
    }

    if (one) {
      parts.push(el("section", { class: "card setting-card", "aria-labelledby": "protection-title" },
        el("h2", { class: "card-title", id: "protection-title", text: "Protection" }),
        protectionRows(),
        leakRows("")
      ));
    } else {
      parts.push(el("button", {
        class: "link-row", type: "button", "data-key": "open-protection",
        on: { click: function () { page = "protection"; render(); } }
      },
        el("span", { text: view.protection.summary }),
        el("span", { class: "row-side" }, "Protection", icons.chevron())
      ));
    }

    if (view.once) {
      parts.push(el("div", { class: "once-line" },
        el("span", { text: view.once.text }),
        actionButton(view.once.button, "bt", view.once.action, { key: "once-" + view.once.action })
      ));
    }
    return pageWrap(parts);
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
      protectionRow("kill-switch", "Kill switch", p.kill_note, p.kill_on, "set_kill")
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
    return pageWrap([pageHead("Protection", "What keeps your traffic inside the VPN"), noticeList(), switches, leakCard]);
  }

  function serversPage() {
    var devices = view.devices || [];
    var online = 0;
    devices.forEach(function (d) { if (d.online) online += 1; });
    var headAction = button("Open " + name, "btn-primary", "open_page", { path: "/app" }, { key: "open-server" });

    var rows = el("div", { class: "server-rows" });
    if (!devices.length) {
      rows.appendChild(el("p", { class: "empty-note", text: "No devices have been read yet." }));
    }
    devices.forEach(function (d, i) {
      var row = el("button", {
        class: "server-row", type: "button", "data-key": "device-" + i,
        on: { click: function () { post("open_page", { path: d.path }); } }
      },
        dot(d.tone),
        el("span", { class: "srv-main" },
          el("span", { class: "srv-name" }, d.name, d.this_pc ? el("span", { class: "tag", text: "This PC" }) : null),
          el("span", { class: "srv-state", text: d.state })
        ),
        el("span", { class: "srv-alert " + (d.alert_tone === "bad" ? "bad-text" : d.alert ? "warn-text" : ""), text: d.alert || "No open alerts" }),
        el("span", { class: "srv-open", "aria-hidden": "true" }, icons.chevron())
      );
      rows.appendChild(row);
    });
    var serverCard = el("section", { class: "card server-card", "aria-label": "Servers" },
      rows
    );

    var parts = [pageHead("Servers", (view.pc || "This PC") + " · " + devices.length + " device" + (devices.length === 1 ? "" : "s") + ", " + online + " online", headAction), noticeList(), serverCard];

    var alerts = view.alerts || [];
    if (alerts.length) {
      var list = el("div");
      alerts.forEach(function (a, i) {
        list.appendChild(el("button", {
          class: "alert-row", type: "button", "data-key": "alert-" + i,
          on: { click: function () { post("open_page", { path: a.path }); } }
        },
          el("strong", { text: a.title }),
          el("span", { class: "alert-side", text: a.since_text }),
          a.subject ? el("span", { class: "alert-sub", text: a.subject }) : null
        ));
      });
      parts.push(el("section", { class: "card recent-card" },
        el("div", { class: "card-head" }, el("h2", { class: "card-title", text: "Open alerts" }), el("span", { class: "card-sub", text: "Opens in " + name })),
        list
      ));
    }
    if (view.recent && view.recent.length) {
      var recentList = el("div", { class: "recent-list" });
      view.recent.forEach(function (r, i) {
        recentList.appendChild(el("button", {
          class: "recent-row", type: "button", "data-key": "recent-" + i,
          on: { click: function () { post("open_page", { path: r.path }); } }
        },
          el("span", { class: "recent-time", text: r.time }),
          el("span", { text: r.title }),
          el("span", { class: "recent-server", text: r.count > 1 ? r.count + " times" : "" })
        ));
      });
      parts.push(el("section", { class: "card recent-card" },
        el("div", { class: "card-head" }, el("h2", { class: "card-title", text: "Recent alerts" }), el("span", { class: "card-sub", text: "Last 10" })),
        recentList
      ));
    }
    return pageWrap(parts);
  }

  function updateChecked(u) {
    return Object.prototype.hasOwnProperty.call(chosen, u.id) ? !!chosen[u.id] : !!u.default_on;
  }

  function selectedUpdateIds() {
    if (!view || !view.updates || !view.updates.waiting) return [];
    var ids = [];
    view.updates.waiting.forEach(function (u) { if (updateChecked(u)) ids.push(u.id); });
    return ids;
  }

  function updateGroups(waiting) {
    var groups = [
      { id: "security", title: "Security updates", items: [] },
      { id: "quality", title: "Quality and other updates", items: [] },
      { id: "driver", title: "Driver updates", items: [] },
      { id: "feature", title: "Feature updates", items: [] }
    ];
    waiting.forEach(function (u) {
      var g = groups[1];
      if (u.kind === "security" || u.kind === "defender") g = groups[0];
      else if (u.kind === "driver") g = groups[2];
      else if (u.kind === "feature") g = groups[3];
      g.items.push(u);
    });
    return groups.filter(function (g) { return g.items.length > 0; });
  }

  // This app's own version: one button to look, and one to install what was found.
  function appUpdateCard(a) {
    return el("section", { class: "card upd-card app-update" },
      el("div", null,
        el("strong", { text: name + " VPN " + a.version }),
        el("p", { class: "set-desc", role: "status", text: a.text })
      ),
      el("div", { class: "upd-actions" },
        a.newer && !a.off && !a.busy ? actionButton("Install " + a.newer, "btn-primary btn-small", "install_app_update", { key: "install-app-update", disabled: a.checking }) : null,
        a.off || a.busy ? null : actionButton(a.checking ? "Checking..." : "Check for updates", "btn-small", "check_app_updates", { key: "check-app-updates", disabled: a.checking })
      )
    );
  }

  function updatesPage() {
    var u = view.updates;
    var waiting = u.waiting || [];
    var selected = selectedUpdateIds().length;
    var headAction = el("button", {
      class: "btn btn-primary", type: "button", disabled: !selected || !u.can_install, "data-key": "install-updates",
      text: "Install", on: { click: function () { post("install_updates", { ids: selectedUpdateIds() }); } }
    });

    var parts = [pageHead("Updates", (view.pc || "This PC") + " · " + selected + " of " + waiting.length + " selected", headAction), noticeList(), appUpdateCard(u.app)];

    if (!u.available) {
      parts.push(el("section", { class: "card upd-card" },
        el("p", { class: "set-desc", text: "Windows updates have not been read on this PC yet." }),
        el("div", { class: "upd-actions" }, actionButton("Check now", "bt", "check_updates", { key: "check-updates" }))
      ));
      return pageWrap(parts);
    }

    if (u.restart) {
      parts.push(el("div", { class: "notice", role: "status" },
        dot("warn"), el("strong", { text: "Restart needed" }),
        el("span", { class: "notice-text", text: "to finish installing an earlier Windows update." }),
        actionButton("Restart now...", "", "restart", { key: "restart-now" })
      ));
    }

    var summary = el("div", { class: "upd-summary" },
      el("strong", { text: u.system || "Windows version unknown" }),
      el("span", { text: "· " + (u.ok ? "Checked " : "Last check failed ") + u.checked_text }),
      u.active_hours ? el("span", { text: "· Active hours " + u.active_hours }) : null
    );

    if (u.error) parts.push(el("p", { class: "set-desc", text: u.error, role: "alert" }));

    var controls = el("div", { class: "upd-actions" },
      actionButton("Check now", "bt", "check_updates", { key: "check-updates", disabled: u.progress && ["searching", "downloading", "installing"].indexOf(u.progress.state) >= 0 })
    );
    if (!u.can_install) {
      controls.appendChild(el("span", { class: "set-desc", text: "Updates on this PC are installed in Windows' own settings; this app does not run the VPN service." }));
    }
    if (u.progress) {
      controls.appendChild(el("div", { class: "upd-progress " + (u.progress.state === "failed" ? "failed" : ""), role: "status", text: u.progress.text }));
    }

    var card = el("section", { class: "card upd-card" }, summary, controls);
    if (!waiting.length) {
      card.appendChild(el("p", { class: "set-desc", text: "No Windows updates are waiting on this PC." }));
    } else {
      updateGroups(waiting).forEach(function (g) {
        var group = el("div", { class: "upd-group" }, el("h2", { class: "upd-group-title", text: g.title }));
        g.items.forEach(function (item) {
          var box = el("input", {
            type: "checkbox", checked: updateChecked(item), "aria-label": item.title, "data-key": "upd-" + item.id,
            on: { change: function () { chosen[item.id] = box.checked; render(); } }
          });
          var metaBits = [];
          if (item.kb) metaBits.push(el("span", { class: "upd-kb", text: item.kb }));
          metaBits.push(el("span", { text: item.kind_word }));
          if (item.restart) metaBits.push(el("span", { text: "Restart to finish" }));
          if (item.downloaded) metaBits.push(el("span", { text: "Downloaded" }));
          group.appendChild(el("label", { class: "upd-row" },
            box,
            el("span", { class: "cb", "aria-hidden": "true" }),
            el("span", { class: "upd-copy" },
              el("span", { class: "upd-name", text: item.title }),
              el("span", { class: "upd-meta" }, metaBits)
            ),
            el("span", { class: "upd-size", text: item.size_text })
          ));
        });
        card.appendChild(group);
      });
      card.appendChild(el("p", { class: "upd-foot", text: "Only ticked updates are installed. Drivers and feature updates start unticked. Windows never restarts this PC by itself." }));
    }
    parts.push(card);
    return pageWrap(parts);
  }

  function settingsTabs() {
    var tabs = [["general", "General"], ["server", name + " server"], ["app", "This app"]];
    return el("div", { class: "settings-tabs", role: "tablist", "aria-label": "Settings" }, tabs.map(function (t) {
      return el("button", {
        class: "tab-btn", type: "button", role: "tab", "aria-selected": settingsTab === t[0] ? "true" : "false",
        text: t[1], "data-key": "settab-" + t[0],
        on: { click: function () { settingsTab = t[0]; render(); } }
      });
    }));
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

  function alertsRow() {
    var s = view.settings;
    return el("div", { class: "set-row" },
      el("div", { class: "set-head" },
        el("span", { class: "setting-label", text: "Alert notifications" })
      ),
      el("p", { class: "set-desc", text: s.muted ? "Muted. " + s.muted_text + "." : "Show " + name + " alerts on this PC." }),
      el("div", { class: "mute-row" },
        s.muted
          ? actionButton("Unmute", "chip-btn", "unmute", { key: "unmute" })
          : [actionButton("Mute for 1 hour", "chip-btn", "mute_hour", { key: "mute-hour" }),
             actionButton("Until tomorrow (8:00)", "chip-btn", "mute_tomorrow", { key: "mute-tomorrow" })]
      )
    );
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
      el("div", { class: "link-lines" },
        button("Open this PC in " + name, "link-btn", "open_page", { path: s.this_pc_path || "/app" }, { key: "open-this-pc" }),
        s.can_new_token ? actionButton("Enter a new token...", "link-btn muted-link", "new_token", { key: "new-token" }) : null,
        s.can_check_cert ? actionButton("Check the certificate...", "link-btn muted-link", "check_cert", { key: "check-cert" }) : null
      )
    );
  }

  function manageRow() {
    var s = view.settings;
    var blocked = !s.manage_allowed && !s.manage;
    return switchRow("manage", "Allow " + name + " to manage this PC", s.manage, "manage",
      blocked ? "Needs a manage token connected to " + name + " (" + (s.manage_why || "not connected") + ")." : s.manage ? name + " at " + (s.address || "your server") + " can control this PC while you are signed in." : "Whoever controls " + name + " can then read, change and delete files, run commands, restart, lock and shut down this PC while you are signed in.",
      blocked);
  }

  // Beside the full app the version is at the foot of its menu, so it is not said again there.
  function aboutRow(withVersion) {
    var s = view.settings;
    return el("div", { class: "set-row" },
      withVersion ? el("div", null,
        el("div", { class: "setting-label", text: name + " VPN " + s.app_version }),
        el("p", { class: "set-desc", text: "Server version " + (s.server_version || "unknown") })
      ) : null,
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
        actionButton("Forget " + name + "...", "btn-danger", "disconnect_all", { key: "disconnect-all" }),
        actionButton("Uninstall...", "btn-danger", "uninstall", { key: "uninstall" })
      ),
      el("p", { class: "set-desc", text: "Forget " + name + " deletes the saved token and settings on this PC. Uninstall opens Windows' list of installed apps." })
    );
  }

  function settingsPage() {
    var rows = settingsTab === "general" ? [startupRow(), alertsRow()]
      : settingsTab === "server" ? [serverRow(), manageRow()]
      : [aboutRow(true), autoUpdateRow(), removeRow()];
    var panel = el("div", { class: "settings-panel", role: "tabpanel" }, el("section", { class: "card set-card" }, rows));
    return pageWrap([pageHead("Settings", (view.pc || "This PC") + " · Version " + view.settings.app_version, settingsTabs()), noticeList(), panel]);
  }

  // This PC: the program's own options, opened from the full app's Settings.
  function pcPage() {
    function group(title, rows) {
      return el("section", { class: "card set-card pc-group", "aria-label": title },
        el("h2", { class: "card-title", text: title }), rows);
    }
    return pageWrap([
      pageHead("This PC"),
      noticeList(),
      group("Options", [startupRow(), alertsRow(), autoUpdateRow()]),
      group(name + " server", [serverRow(), manageRow()]),
      group("This app", [aboutRow(false), removeRow()])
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
    var at = view.embedded ? (view.section === "pc" ? "pc" : "vpn") : page;
    var content;
    if (at === "pc") content = pcPage();
    else if (at === "protection") content = protectionPage();
    else if (at === "servers") content = serversPage();
    else if (at === "updates") content = updatesPage();
    else if (at === "settings") content = settingsPage();
    else content = vpnPage();

    var win = shell(content);
    // A redraw keeps every list where it was scrolled to, on the same page.
    var here = view.embedded ? at : at + settingsTab;
    var scrolled = drawn === here ? scrollers().map(function (n) { return n.scrollTop; }) : [];
    app.replaceChildren(win);
    drawn = here;
    scrollers().forEach(function (n, i) { n.scrollTop = scrolled[i] || 0; });
    if (active) {
      var escaped = (window.CSS && typeof window.CSS.escape === "function")
        ? window.CSS.escape(active)
        : active.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
      var again = app.querySelector('[data-key="' + escaped + '"]');
      if (again && typeof again.focus === "function") again.focus();
    }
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
  waitForView();
})();
