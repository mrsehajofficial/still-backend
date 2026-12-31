(function () {
  "use strict";

  var SESSION_KEY = "still_web_session";
  var CHAT_THEMES = [
    { id: "classic", name: "Classic", color: "#FF5A5F" },
    { id: "ocean", name: "Ocean", color: "#00B4D8" },
    { id: "berry", name: "Berry", color: "#D81B60" },
    { id: "sunset", name: "Sunset", color: "#FF6E40" },
    { id: "love", name: "Love", color: "#E53955" },
    { id: "lofi", name: "Lo-Fi", color: "#7E57C2" },
    { id: "tiedye", name: "Tie-Dye", color: "#2575FC" },
    { id: "candy", name: "Candy", color: "#D81B99" },
    { id: "citrus", name: "Citrus", color: "#FB8C00" },
    { id: "meadow", name: "Meadow", color: "#26A66D" },
    { id: "midnight", name: "Midnight", color: "#5C8EE6" },
    { id: "matcha", name: "Matcha", color: "#6B9A5B" },
    { id: "peach", name: "Peach", color: "#E57A6D" },
    { id: "cherry", name: "Cherry", color: "#E0749B" },
    { id: "galaxy", name: "Galaxy", color: "#7C4DFF" },
    { id: "monochrome", name: "Mono", color: "#71717A" },
    { id: "aurora", name: "Aurora", color: "#26A69A" },
    { id: "lavender", name: "Lavender", color: "#9575CD" },
    { id: "earth", name: "Earth", color: "#A97142" },
    { id: "prism", name: "Prism", color: "#00ACC1" }
  ];

  // Signature family (Classic / Coffee / Grey) + Dark / Light toggle
  var savedMode = localStorage.getItem("still_site_theme") || "dark";
  var savedFam = localStorage.getItem("still_site_family") || "classic";
  function applyMode(mode) {
    var normalized = mode === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", normalized);
    var b = document.getElementById("themeToggleBtn");
    if (b) b.textContent = normalized === "light" ? "Dark" : "Light";
    try { localStorage.setItem("still_site_theme", normalized); } catch (_) {}
  }
  function applyFamily(fam) {
    var valid = (fam === "coffee" || fam === "grey") ? fam : "classic";
    document.documentElement.setAttribute("data-family", valid);
    document.querySelectorAll(".fam-btn").forEach(function (el) {
      el.classList.toggle("active", el.getAttribute("data-family") === valid);
    });
    try { localStorage.setItem("still_site_family", valid); } catch (_) {}
  }
  applyMode(savedMode);
  applyFamily(savedFam);
  document.getElementById("themeToggleBtn").addEventListener("click", function () {
    applyMode(document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light");
  });
  document.querySelectorAll(".fam-btn").forEach(function (el) {
    el.addEventListener("click", function () {
      applyFamily(el.getAttribute("data-family"));
    });
  });

  var banner = document.getElementById("webBanner");
  var qrView = document.getElementById("qrView");
  var dashView = document.getElementById("dashView");
  var qrImg = document.getElementById("qrImg");
  var qrLoading = document.getElementById("qrLoading");
  var qrStatusText = document.getElementById("qrStatusText");
  var browserLabelText = document.getElementById("browserLabelText");
  var pairingCodeEl = document.getElementById("pairingCode");

  var qrChallenge = null;
  var qrPollTimer = null;
  var qrCountdownTimer = null;
  var qrPollInFlight = false;
  var qrGeneration = 0;
  var sessionTimer = null;
  var refreshTimer = null;
  var activeSession = null;

  function showBanner(msg, kind) {
    if (!msg) {
      banner.classList.add("hidden");
      banner.textContent = "";
      return;
    }
    banner.textContent = msg;
    banner.className = "notice-banner" + (kind ? " " + kind : "");
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function saveSession(s) {
    activeSession = s;
    try { sessionStorage.setItem(SESSION_KEY, JSON.stringify(s)); } catch (_) {}
  }

  function loadSession() {
    try {
      var raw = sessionStorage.getItem(SESSION_KEY);
      if (!raw) return null;
      var parsed = JSON.parse(raw);
      if (!parsed || !parsed.access_token || !parsed.session_expires_at_ms) return null;
      if (Date.now() >= parsed.session_expires_at_ms) {
        sessionStorage.removeItem(SESSION_KEY);
        return null;
      }
      return parsed;
    } catch (_) {
      return null;
    }
  }

  function clearSessionState(reasonMsg, kind) {
    activeSession = null;
    try { sessionStorage.removeItem(SESSION_KEY); } catch (_) {}
    if (sessionTimer) { clearInterval(sessionTimer); sessionTimer = null; }
    if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
    dashView.classList.add("hidden");
    qrView.classList.remove("hidden");
    if (reasonMsg) showBanner(reasonMsg, kind || "warn");
    startQRChallenge();
  }

  function formatDuration(ms) {
    var total = Math.max(0, Math.floor(ms / 1000));
    var h = Math.floor(total / 3600);
    var m = Math.floor((total % 3600) / 60);
    var s = total % 60;
    return h + ":" + String(m).padStart(2, "0") + ":" + String(s).padStart(2, "0");
  }

  function formatTime(ms) {
    if (!ms) return "";
    try { return new Date(ms).toLocaleString(); } catch (_) { return ""; }
  }

  function themeColor(id) {
    var found = CHAT_THEMES.find(function (t) { return t.id === id; });
    return found ? found.color : "#3797F0";
  }

  function stopQRTimers() {
    if (qrPollTimer) { clearInterval(qrPollTimer); qrPollTimer = null; }
    if (qrCountdownTimer) { clearInterval(qrCountdownTimer); qrCountdownTimer = null; }
    qrPollInFlight = false;
  }

  function startQRChallenge() {
    stopQRTimers();
    var myGen = ++qrGeneration;
    qrChallenge = null;
    qrImg.classList.add("hidden");
    qrLoading.classList.remove("hidden");
    qrLoading.textContent = "Generating QR…";
    pairingCodeEl.textContent = "---- ----";
    qrStatusText.textContent = "Contacting still.publicvm.com…";

    fetch("/v1/auth/qr/start", { method: "POST", cache: "no-store" })
      .then(function (r) {
        if (!r.ok) throw new Error("Server returned " + r.status);
        return r.json();
      })
      .then(function (data) {
        if (myGen !== qrGeneration) return;
        qrChallenge = data;
        var activeChallenge = data;
        var qrExpiresAt = Date.now() + (data.expires_in_sec || 180) * 1000;
        // Render server-generated SVG via data URI image (strict CSP safe, zero inline script surface).
        qrImg.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(data.qr_svg);
        qrImg.classList.remove("hidden");
        qrLoading.classList.add("hidden");
        pairingCodeEl.textContent = data.pairing_code || "---- ----";
        browserLabelText.textContent = "This browser: " + (data.browser_label || "Web Browser");

        function tickQr() {
          if (myGen !== qrGeneration) return;
          var remSec = Math.max(0, Math.ceil((qrExpiresAt - Date.now()) / 1000));
          if (remSec <= 0) {
            qrStatusText.textContent = "QR expired — click New QR to generate another.";
            stopQRTimers();
            return;
          }
          qrStatusText.textContent = "Waiting for approval · QR expires in " + remSec + "s";
        }
        tickQr();
        qrCountdownTimer = setInterval(tickQr, 1000);

        qrPollTimer = setInterval(function () {
          if (myGen !== qrGeneration || qrPollInFlight) return;
          qrPollInFlight = true;
          fetch("/v1/auth/qr/status?challenge_id=" + encodeURIComponent(activeChallenge.challenge_id), {
            headers: { "X-QR-Poll-Token": activeChallenge.poll_token },
            cache: "no-store"
          })
            .then(function (r) {
              return r.json().catch(function () { return {}; }).then(function (body) {
                return { ok: r.ok, statusCode: r.status, body: body };
              });
            })
            .then(function (resp) {
              if (myGen !== qrGeneration) return;
              if (!resp.ok) {
                if (resp.statusCode === 429) {
                  qrStatusText.textContent = "Polling throttled — waiting a moment…";
                } else {
                  qrStatusText.textContent = (resp.body && resp.body.message)
                    ? ("Server error: " + resp.body.message)
                    : ("Server error (" + resp.statusCode + ") — retrying…");
                }
                return;
              }
              var res = resp.body || {};
              if (res.status === "approved" && res.access_token) {
                qrGeneration++;
                stopQRTimers();
                saveSession({
                  access_token: res.access_token,
                  refresh_token: res.refresh_token,
                  device_id: res.device_id,
                  session_id: res.session_id,
                  session_expires_at_ms: res.session_expires_at_ms || (Date.now() + 3 * 3600 * 1000),
                  user: res.user || null
                });
                showBanner("", "");
                openDashboard();
              } else if (res.status === "pending" && typeof res.expires_in_sec === "number") {
                qrExpiresAt = Date.now() + Math.max(0, res.expires_in_sec) * 1000;
              } else if (res.status === "expired") {
                stopQRTimers();
                qrStatusText.textContent = res.reason === "claimed"
                  ? "This QR code was already used — click New QR to generate another."
                  : "QR expired — click New QR to generate another.";
              }
            })
            .catch(function () {
              if (myGen === qrGeneration) {
                qrStatusText.textContent = "Temporary network hiccup — retrying…";
              }
            })
            .finally(function () {
              if (myGen === qrGeneration) qrPollInFlight = false;
            });
        }, 2000);
      })
      .catch(function (err) {
        if (myGen !== qrGeneration) return;
        qrLoading.textContent = "Unavailable";
        qrStatusText.textContent = "Could not create QR challenge: " + err.message;
      });
  }

  document.getElementById("refreshQrBtn").addEventListener("click", startQRChallenge);
  document.getElementById("copyLinkBtn").addEventListener("click", function () {
    if (!qrChallenge || !qrChallenge.qr_url) return;
    navigator.clipboard.writeText(qrChallenge.qr_url)
      .then(function () { showBanner("Pairing link copied — paste it in Still Android → Profile → Link Browser (QR).", ""); })
      .catch(function () { showBanner("Code: " + (qrChallenge.pairing_code || ""), ""); });
  });

  function refreshTokens() {
    if (!activeSession || !activeSession.refresh_token) return Promise.resolve(false);
    if (Date.now() >= activeSession.session_expires_at_ms) {
      clearSessionState("Your 3-hour Web Connect session ended — scan a new QR code to log in again.", "warn");
      return Promise.resolve(false);
    }
    return fetch("/v1/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: activeSession.refresh_token })
    })
      .then(function (r) {
        if (!r.ok) return false;
        return r.json().then(function (data) {
          saveSession({
            access_token: data.access_token,
            refresh_token: data.refresh_token,
            device_id: data.device_id || activeSession.device_id,
            session_id: data.session_id || activeSession.session_id,
            session_expires_at_ms: data.session_expires_at_ms || activeSession.session_expires_at_ms,
            user: activeSession.user
          });
          return true;
        });
      })
      .catch(function () { return false; });
  }

  function apiFetch(path, opts, isRetry) {
    if (!activeSession) return Promise.reject(new Error("Not signed in"));
    if (Date.now() >= activeSession.session_expires_at_ms) {
      clearSessionState("Your 3-hour Web Connect session ended — scan a new QR code to log in again.", "warn");
      return Promise.reject(new Error("Session expired"));
    }
    var options = Object.assign({ cache: "no-store" }, opts || {});
    options.headers = Object.assign({}, options.headers || {}, {
      "Authorization": "Bearer " + activeSession.access_token
    });
    return fetch(path, options).then(function (r) {
      if (r.status === 401 && !isRetry) {
        return refreshTokens().then(function (ok) {
          if (ok) return apiFetch(path, opts, true);
          clearSessionState("Session expired or revoked — please scan a new QR code.", "warn");
          throw new Error("Unauthorized");
        });
      }
      if (!r.ok) {
        return r.json().catch(function () { return {}; }).then(function (b) {
          throw new Error(b.message || ("HTTP " + r.status));
        });
      }
      return r.json().catch(function () { return {}; });
    });
  }

  function measureRtt() {
    var t0 = performance.now();
    var dot = document.getElementById("dashRttDot");
    var txt = document.getElementById("dashRttText");
    fetch("/healthz", { cache: "no-store" })
      .then(function (r) {
        var ms = Math.max(1, Math.round(performance.now() - t0));
        if (r.ok) { dot.className = "dot"; txt.textContent = ms + " ms"; }
        else { dot.className = "dot dot-warn"; txt.textContent = "HTTP " + r.status; }
      })
      .catch(function () { dot.className = "dot dot-red"; txt.textContent = "Offline"; });
  }

  function openDashboard() {
    qrView.classList.add("hidden");
    dashView.classList.remove("hidden");
    if (sessionTimer) clearInterval(sessionTimer);
    if (refreshTimer) clearInterval(refreshTimer);

    function tickSession() {
      if (!activeSession) return;
      var rem = activeSession.session_expires_at_ms - Date.now();
      if (rem <= 0) {
        clearSessionState("Your 3-hour Web Connect session ended — scan a new QR code to log in again.", "warn");
        return;
      }
      document.getElementById("sessionCountdown").textContent = formatDuration(rem) + " left";
    }
    tickSession();
    sessionTimer = setInterval(tickSession, 1000);
    // Keep access JWT fresh within the hard 3-hour cap (never extends beyond 3h).
    refreshTimer = setInterval(function () {
      refreshTokens();
      measureRtt();
    }, 10 * 60 * 1000);

    measureRtt();
    loadAllDashboardData();
  }

  function loadAllDashboardData() {
    loadProfile();
    loadInbox();
    loadFriends();
    loadCalls();
    loadSessions();
  }

  function loadProfile() {
    apiFetch("/v1/me").then(function (u) {
      activeSession.user = u;
      saveSession(activeSession);
      document.getElementById("userDisplayName").textContent = u.display_name || u.username || "Still User";
      document.getElementById("userHandle").textContent = "@" + (u.username || "still");
      document.getElementById("userAvatar").textContent = (u.display_name || u.username || "S").charAt(0).toUpperCase();
      document.getElementById("profName").value = u.display_name || "";
      document.getElementById("profStatus").value = u.status_text || "";
      document.getElementById("profBio").value = u.bio || "";
      document.getElementById("swPrivate").checked = !!u.is_private;
      document.getElementById("swRead").checked = !!u.show_read_rcpts;
      document.getElementById("swTyping").checked = !!u.show_typing;
      document.getElementById("swLastSeen").checked = !!u.show_last_seen;
    }).catch(function () {});
  }

  function loadInbox() {
    var box = document.getElementById("inboxList");
    apiFetch("/v1/conversations").then(function (res) {
      clearEl(box);
      var list = res.conversations || [];
      if (!list.length) {
        var empty = document.createElement("p");
        empty.className = "row-sub";
        empty.textContent = "No conversations yet — start a chat from the Still Android app.";
        box.appendChild(empty);
        return;
      }
      var selfId = activeSession && activeSession.user ? activeSession.user.id : "";
      list.forEach(function (c) {
        var row = document.createElement("div");
        row.className = "row-item";
        var left = document.createElement("div");
        left.className = "row-left";
        var peer = (c.members || []).find(function (m) { return m.user_id !== selfId; });
        var title = c.kind === 2 ? (c.title || "Group") : (peer ? peer.display_name : (c.title || "Chat"));
        var av = document.createElement("span");
        av.className = "avatar";
        av.style.background = themeColor(c.theme_id);
        av.style.color = "#FFFFFF";
        av.textContent = (title || "C").charAt(0).toUpperCase();
        var info = document.createElement("div");
        var t = document.createElement("div");
        t.className = "row-title";
        t.textContent = title;
        var s = document.createElement("div");
        s.className = "row-sub";
        s.textContent = (c.kind === 2 ? "Group · " : "Direct · ") + (c.unread_count > 0 ? (c.unread_count + " unread · ") : "") + "PQXDH encrypted on phone";
        info.appendChild(t);
        info.appendChild(s);
        left.appendChild(av);
        left.appendChild(info);

        var sel = document.createElement("select");
        sel.className = "input";
        sel.style.width = "140px";
        sel.style.padding = "7px 10px";
        sel.setAttribute("aria-label", "Theme for " + title);
        CHAT_THEMES.forEach(function (th) {
          var opt = document.createElement("option");
          opt.value = th.id;
          opt.textContent = th.name;
          if (th.id === c.theme_id) opt.selected = true;
          sel.appendChild(opt);
        });
        sel.addEventListener("change", function () {
          apiFetch("/v1/conversations/" + encodeURIComponent(c.id) + "/theme", {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ theme_id: sel.value })
          }).then(function () {
            av.style.background = themeColor(sel.value);
            showBanner("Theme updated for " + title + " (synced to app).", "");
          }).catch(function (e) { showBanner("Theme update failed: " + e.message, "err"); });
        });

        row.appendChild(left);
        row.appendChild(sel);
        box.appendChild(row);
      });
    }).catch(function () {});
  }

  function renderUserRow(u, actions) {
    var row = document.createElement("div");
    row.className = "row-item";
    var left = document.createElement("div");
    left.className = "row-left";
    var av = document.createElement("span");
    av.className = "avatar";
    av.textContent = (u.display_name || u.username || "U").charAt(0).toUpperCase();
    var info = document.createElement("div");
    var nm = document.createElement("div");
    nm.className = "row-title";
    nm.textContent = u.display_name || u.username;
    var sub = document.createElement("div");
    sub.className = "row-sub";
    sub.textContent = "@" + u.username;
    info.appendChild(nm);
    info.appendChild(sub);
    left.appendChild(av);
    left.appendChild(info);

    var right = document.createElement("div");
    right.style.display = "flex";
    right.style.gap = "6px";
    actions.forEach(function (a) {
      var b = document.createElement("button");
      b.type = "button";
      b.className = "btn btn-sm " + (a.cls || "btn-secondary");
      b.textContent = a.label;
      b.addEventListener("click", a.onClick);
      right.appendChild(b);
    });
    row.appendChild(left);
    row.appendChild(right);
    return row;
  }

  function loadFriends() {
    apiFetch("/v1/friends").then(function (data) {
      var fEl = document.getElementById("friendsList");
      var iEl = document.getElementById("incomingList");
      var oEl = document.getElementById("outgoingList");
      var bEl = document.getElementById("blockedList");
      [fEl, iEl, oEl, bEl].forEach(clearEl);

      var friends = data.friends || [];
      if (!friends.length) fEl.appendChild(Object.assign(document.createElement("p"), { className: "row-sub", textContent: "No friends yet." }));
      friends.forEach(function (u) {
        fEl.appendChild(renderUserRow(u, [
          { label: "Remove", cls: "btn-ghost", onClick: function () { apiFetch("/v1/friends/" + encodeURIComponent(u.id), { method: "DELETE" }).then(loadFriends); } },
          { label: "Block", cls: "btn-danger", onClick: function () { apiFetch("/v1/friends/" + encodeURIComponent(u.id) + "/block", { method: "POST" }).then(loadFriends); } }
        ]));
      });

      var inc = data.incoming || [];
      if (!inc.length) iEl.appendChild(Object.assign(document.createElement("p"), { className: "row-sub", textContent: "No incoming requests." }));
      inc.forEach(function (u) {
        iEl.appendChild(renderUserRow(u, [
          { label: "Accept", cls: "btn-primary", onClick: function () { apiFetch("/v1/friends/" + encodeURIComponent(u.id) + "/accept", { method: "POST" }).then(loadFriends); } },
          { label: "Decline", cls: "btn-ghost", onClick: function () { apiFetch("/v1/friends/" + encodeURIComponent(u.id), { method: "DELETE" }).then(loadFriends); } }
        ]));
      });

      (data.outgoing || []).forEach(function (u) {
        oEl.appendChild(renderUserRow(u, [
          { label: "Cancel", cls: "btn-ghost", onClick: function () { apiFetch("/v1/friends/" + encodeURIComponent(u.id), { method: "DELETE" }).then(loadFriends); } }
        ]));
      });
      (data.blocked || []).forEach(function (u) {
        bEl.appendChild(renderUserRow(u, [
          { label: "Unblock", cls: "btn-secondary", onClick: function () { apiFetch("/v1/friends/" + encodeURIComponent(u.id) + "/block", { method: "DELETE" }).then(loadFriends); } }
        ]));
      });
    }).catch(function () {});
  }

  document.getElementById("friendSearchForm").addEventListener("submit", function (e) {
    e.preventDefault();
    var q = document.getElementById("friendSearchInput").value.trim();
    var wrap = document.getElementById("searchResultsWrap");
    var listEl = document.getElementById("searchResultsList");
    if (!q) { wrap.classList.add("hidden"); return; }
    apiFetch("/v1/users/search?q=" + encodeURIComponent(q)).then(function (res) {
      clearEl(listEl);
      var users = res.users || [];
      wrap.classList.remove("hidden");
      if (!users.length) {
        listEl.appendChild(Object.assign(document.createElement("p"), { className: "row-sub", textContent: "No matching users found." }));
        return;
      }
      users.forEach(function (u) {
        listEl.appendChild(renderUserRow(u, [
          {
            label: u.relation_status === "friend" ? "Friends" : u.relation_status === "pending_out" ? "Sent" : "Add friend",
            cls: u.relation_status === "none" ? "btn-primary" : "btn-ghost",
            onClick: function () {
              if (u.relation_status !== "none") return;
              apiFetch("/v1/friends/" + encodeURIComponent(u.id) + "/request", { method: "POST" }).then(function () {
                showBanner("Friend request sent to @" + u.username + ".", "");
                loadFriends();
              }).catch(function (err) { showBanner(err.message, "err"); });
            }
          }
        ]));
      });
    }).catch(function (err) { showBanner(err.message, "err"); });
  });

  function loadCalls() {
    var box = document.getElementById("callsList");
    var outcomes = { 1: "Completed", 2: "Missed", 3: "Declined", 4: "Busy", 5: "Failed" };
    apiFetch("/v1/calls/history").then(function (res) {
      clearEl(box);
      var calls = res.calls || [];
      if (!calls.length) {
        box.appendChild(Object.assign(document.createElement("p"), { className: "row-sub", textContent: "No call history yet." }));
        return;
      }
      var selfId = activeSession && activeSession.user ? activeSession.user.id : "";
      calls.forEach(function (c) {
        var row = document.createElement("div");
        row.className = "row-item";
        var dir = c.callee_id === selfId ? "Incoming" : "Outgoing";
        var kind = c.media_kind === 2 ? "Video call" : "Voice call";
        var dur = (c.answered_ms && c.ended_ms > c.answered_ms) ? (" · " + Math.round((c.ended_ms - c.answered_ms) / 1000) + "s") : "";
        var left = document.createElement("div");
        var t = document.createElement("div");
        t.className = "row-title";
        t.textContent = dir + " " + kind + " — " + (outcomes[c.outcome] || "Ended") + dur;
        var s = document.createElement("div");
        s.className = "row-sub tnum";
        s.textContent = formatTime(c.started_ms);
        left.appendChild(t);
        left.appendChild(s);
        row.appendChild(left);
        box.appendChild(row);
      });
    }).catch(function () {});
  }

  function loadSessions() {
    var box = document.getElementById("sessionsList");
    apiFetch("/v1/auth/sessions").then(function (res) {
      clearEl(box);
      (res.sessions || []).forEach(function (s) {
        var row = document.createElement("div");
        row.className = "row-item";
        var left = document.createElement("div");
        var t = document.createElement("div");
        t.className = "row-title";
        t.textContent = s.device_name + (s.current ? " (this browser)" : "");
        var sub = document.createElement("div");
        sub.className = "row-sub tnum";
        sub.textContent = s.platform + (s.expires_at_ms ? " · expires " + formatTime(s.expires_at_ms) : "");
        left.appendChild(t);
        left.appendChild(sub);
        row.appendChild(left);
        if (!s.current) {
          var rev = document.createElement("button");
          rev.type = "button";
          rev.className = "btn btn-danger btn-sm";
          rev.textContent = "Revoke";
          rev.addEventListener("click", function () {
            apiFetch("/v1/auth/sessions/" + encodeURIComponent(s.device_id), { method: "DELETE" }).then(loadSessions);
          });
          row.appendChild(rev);
        }
        box.appendChild(row);
      });
    }).catch(function () {});
  }

  document.getElementById("profileForm").addEventListener("submit", function (e) {
    e.preventDefault();
    apiFetch("/v1/me", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        display_name: document.getElementById("profName").value.trim(),
        status_text: document.getElementById("profStatus").value.trim(),
        bio: document.getElementById("profBio").value.trim(),
        is_private: document.getElementById("swPrivate").checked,
        show_read_rcpts: document.getElementById("swRead").checked,
        show_typing: document.getElementById("swTyping").checked,
        show_last_seen: document.getElementById("swLastSeen").checked
      })
    }).then(function () {
      showBanner("Profile and privacy settings saved.", "");
      loadProfile();
    }).catch(function (err) { showBanner(err.message, "err"); });
  });

  document.getElementById("refreshDashBtn").addEventListener("click", function () {
    measureRtt();
    loadAllDashboardData();
  });

  document.getElementById("signOutBtn").addEventListener("click", function () {
    apiFetch("/v1/auth/logout", { method: "POST", body: "{}" }).catch(function () {})
      .finally(function () { clearSessionState("Signed out cleanly. Scan a new QR code to reconnect.", ""); });
  });

  // Tab switcher
  var tabMap = {
    inbox: "tabInbox",
    friends: "tabFriends",
    calls: "tabCalls",
    account: "tabAccount"
  };
  Array.prototype.forEach.call(document.querySelectorAll(".tab-btn"), function (btn) {
    btn.addEventListener("click", function () {
      var target = btn.getAttribute("data-tab");
      Array.prototype.forEach.call(document.querySelectorAll(".tab-btn"), function (b) {
        b.classList.toggle("active", b === btn);
      });
      Object.keys(tabMap).forEach(function (k) {
        document.getElementById(tabMap[k]).classList.toggle("hidden", k !== target);
      });
    });
  });

  // Boot
  var existing = loadSession();
  if (existing) {
    activeSession = existing;
    openDashboard();
  } else {
    startQRChallenge();
  }
})();
