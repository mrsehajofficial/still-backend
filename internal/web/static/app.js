(function () {
  "use strict";

  // Exact palette parity with android/.../designsystem/ChatThemes.kt & DotSignature.kt
  var SITE_PALETTES = {
    classic: {
      dark: { bg: "#151517", surface: "#1B1B1E", surfaceHigh: "#212124", text: "#EDEAE2", text2: "#A09D99", border: "#2E2E32", accent: "#FF5A5F" },
      light: { bg: "#F0EDE6", surface: "#F7F5EF", surfaceHigh: "#E5E1D8", text: "#151413", text2: "#5F5B55", border: "#D7D2C7", accent: "#D71921" }
    },
    coffee: {
      dark: { bg: "#1C1511", surface: "#251C16", surfaceHigh: "#2C211A", text: "#F3EAE0", text2: "#B29F8E", border: "#3B2E24", accent: "#E3A86F" },
      light: { bg: "#D9C3A9", surface: "#E6D5BF", surfaceHigh: "#C9B193", text: "#2A1D15", text2: "#54402F", border: "#B99F80", accent: "#7A3F18" }
    },
    grey: {
      dark: { bg: "#17181A", surface: "#1F2023", surfaceHigh: "#27292B", text: "#F1F1EF", text2: "#A2A5A8", border: "#34363A", accent: "#FF6B6B" },
      light: { bg: "#ECECEA", surface: "#F7F7F5", surfaceHigh: "#DFDFDC", text: "#1A1B1C", text2: "#5C5F62", border: "#CFCFCB", accent: "#C4262E" }
    }
  };

  var THEMES = [
    { id: "classic", name: "Classic", sub: "Signature obsidian & red dot", grad: "linear-gradient(135deg,#28282C,#1A1A1E)", outText: "#EDEAE2", darkOutline: true, accent: "#FF5A5F", oledBg: "#0B0B0D", oledIn: "#1B1B1E", darkBg: "#151517", darkIn: "#212124", lightBg: "#F0EDE6", lightIn: "#E5E1D8", pattern: "Dots" },
    { id: "ocean", name: "Ocean", sub: "Deep teal & cerulean tide", grad: "linear-gradient(135deg,#0077B6,#00B4D8)", outText: "#FFFFFF", accent: "#00B4D8", oledBg: "#000000", oledIn: "#0E242E", darkBg: "#07161E", darkIn: "#12303D", lightBg: "#F2FAFC", lightIn: "#E0F2F7", pattern: "Waves" },
    { id: "berry", name: "Berry", sub: "Plum, magenta & orchid", grad: "linear-gradient(135deg,#C2185B,#7B1FA2)", outText: "#FFFFFF", accent: "#D81B60", oledBg: "#000000", oledIn: "#241020", darkBg: "#180915", darkIn: "#32172C", lightBg: "#FDF3F8", lightIn: "#F3E2EC", pattern: "Dots" },
    { id: "sunset", name: "Sunset", sub: "Warm coral & amber dusk", grad: "linear-gradient(135deg,#F4511E,#E91E63)", outText: "#FFFFFF", accent: "#FF6E40", oledBg: "#000000", oledIn: "#261513", darkBg: "#1A0E0C", darkIn: "#341E1A", lightBg: "#FFF6F2", lightIn: "#FAE6DC", pattern: "Ripples" },
    { id: "love", name: "Love", sub: "Soft rose & crimson glow", grad: "linear-gradient(135deg,#E53955,#F06292)", outText: "#FFFFFF", accent: "#E53955", oledBg: "#000000", oledIn: "#251017", darkBg: "#1A0A0F", darkIn: "#331820", lightBg: "#FFF4F6", lightIn: "#F9E1E6", pattern: "Hearts" },
    { id: "lofi", name: "Lo-Fi", sub: "Late-night indigo & lilac", grad: "linear-gradient(135deg,#5E35B1,#3949AB)", outText: "#FFFFFF", accent: "#7E57C2", oledBg: "#000000", oledIn: "#18142C", darkBg: "#0D0B1B", darkIn: "#211C3B", lightBg: "#F5F3FC", lightIn: "#E5E0F6", pattern: "Stars" },
    { id: "tiedye", name: "Tie-Dye", sub: "Playful indigo to coral", grad: "linear-gradient(135deg,#6A11CB,#2575FC,#00C9A7)", outText: "#FFFFFF", accent: "#2575FC", oledBg: "#000000", oledIn: "#151A2E", darkBg: "#0C1020", darkIn: "#1D243E", lightBg: "#F6F7FF", lightIn: "#E4EAFA", pattern: "Waves" },
    { id: "candy", name: "Candy", sub: "Cotton candy sky & pink", grad: "linear-gradient(135deg,#D81B99,#42A5F5)", outText: "#FFFFFF", accent: "#D81B99", oledBg: "#000000", oledIn: "#211526", darkBg: "#170E1A", darkIn: "#2E1E33", lightBg: "#FFF5FC", lightIn: "#F2E2F5", pattern: "Clouds" },
    { id: "citrus", name: "Citrus", sub: "Tangerine zest & gold", grad: "linear-gradient(135deg,#EF6C00,#D84315)", outText: "#FFFFFF", accent: "#FB8C00", oledBg: "#000000", oledIn: "#241A0D", darkBg: "#191208", darkIn: "#332512", lightBg: "#FFFAF2", lightIn: "#F7ECD9", pattern: "Dots" },
    { id: "meadow", name: "Meadow", sub: "Emerald moss & fresh mint", grad: "linear-gradient(135deg,#1B8A5A,#2E7D32)", outText: "#FFFFFF", accent: "#26A66D", oledBg: "#000000", oledIn: "#10241C", darkBg: "#081711", darkIn: "#163126", lightBg: "#F2FAF5", lightIn: "#DFEFE5", pattern: "Petals" },
    { id: "midnight", name: "Midnight", sub: "Starlit navy & slate blue", grad: "linear-gradient(135deg,#1A3A6C,#2E5B9A)", outText: "#FFFFFF", accent: "#5C8EE6", oledBg: "#000000", oledIn: "#111A2B", darkBg: "#070C17", darkIn: "#172236", lightBg: "#F2F5FA", lightIn: "#E0E7F2", pattern: "Stars" },
    { id: "matcha", name: "Matcha", sub: "Calm ceremonial sage", grad: "linear-gradient(135deg,#4F7942,#3A6332)", outText: "#FFFFFF", accent: "#6B9A5B", oledBg: "#000000", oledIn: "#182014", darkBg: "#0E140C", darkIn: "#212C1C", lightBg: "#F5F8F2", lightIn: "#E5ECDE", pattern: "Ripples" },
    { id: "peach", name: "Peach", sub: "Velvet apricot & blush", grad: "linear-gradient(135deg,#D96459,#C85A4A)", outText: "#FFFFFF", accent: "#E57A6D", oledBg: "#000000", oledIn: "#251714", darkBg: "#1A100E", darkIn: "#33211D", lightBg: "#FFF6F4", lightIn: "#F8E5DF", pattern: "Clouds" },
    { id: "cherry", name: "Cherry", sub: "Sakura petals & rosewood", grad: "linear-gradient(135deg,#C8507A,#9F3D66)", outText: "#FFFFFF", accent: "#E0749B", oledBg: "#000000", oledIn: "#24131B", darkBg: "#190C12", darkIn: "#331B26", lightBg: "#FFF5F8", lightIn: "#F5E2E8", pattern: "Petals" },
    { id: "galaxy", name: "Galaxy", sub: "Cosmic violet & nebula", grad: "linear-gradient(135deg,#4A148C,#1A237E,#006064)", outText: "#FFFFFF", accent: "#7C4DFF", oledBg: "#000000", oledIn: "#141026", darkBg: "#080614", darkIn: "#1B1633", lightBg: "#F4F3FC", lightIn: "#E3E0F5", pattern: "Stars" },
    { id: "monochrome", name: "Mono", sub: "Editorial charcoal & paper", grad: "linear-gradient(135deg,#26262B,#111114)", outText: "#FFFFFF", darkOutline: true, accent: "#71717A", oledBg: "#000000", oledIn: "#1B1B1E", darkBg: "#0E0E10", darkIn: "#242428", lightBg: "#FFFFFF", lightIn: "#EEEEF0", pattern: "Geometric" },
    { id: "aurora", name: "Aurora", sub: "Northern lights teal & violet", grad: "linear-gradient(135deg,#00897B,#3949AB)", outText: "#FFFFFF", accent: "#26A69A", oledBg: "#000000", oledIn: "#0F2223", darkBg: "#071515", darkIn: "#152E2F", lightBg: "#F2FAF9", lightIn: "#DFEFED", pattern: "Waves" },
    { id: "lavender", name: "Lavender", sub: "Misty iris & muted violet", grad: "linear-gradient(135deg,#7E57C2,#5C6BC0)", outText: "#FFFFFF", accent: "#9575CD", oledBg: "#000000", oledIn: "#1C1729", darkBg: "#110E1A", darkIn: "#262038", lightBg: "#F7F5FC", lightIn: "#E8E2F5", pattern: "Ripples" },
    { id: "earth", name: "Earth", sub: "Terracotta, clay & sand", grad: "linear-gradient(135deg,#8D5524,#6D4C41)", outText: "#FFFFFF", accent: "#A97142", oledBg: "#000000", oledIn: "#211A14", darkBg: "#16110D", darkIn: "#2E241D", lightBg: "#FAF6F1", lightIn: "#EDE4DA", pattern: "Geometric" },
    { id: "prism", name: "Prism", sub: "Crisp spectrum facet", grad: "linear-gradient(135deg,#5E35B1,#00838F,#2E7D32)", outText: "#FFFFFF", accent: "#00ACC1", oledBg: "#000000", oledIn: "#141C24", darkBg: "#0A1014", darkIn: "#1C2730", lightBg: "#F5F8FA", lightIn: "#E4ECF2", pattern: "Prism" }
  ];

  var renderPreviews = null;

  // Signature family (Classic / Coffee / Grey) + Dark / Light toggle
  var savedMode = localStorage.getItem("still_site_theme") || "dark";
  var savedFam = localStorage.getItem("still_site_family") || "classic";
  function applyMode(mode) {
    var normalized = mode === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", normalized);
    var btn = document.getElementById("themeToggleBtn");
    if (btn) btn.textContent = normalized === "light" ? "Dark" : "Light";
    try { localStorage.setItem("still_site_theme", normalized); } catch (_) {}
    if (renderPreviews) renderPreviews();
  }
  function applyFamily(fam) {
    var valid = (fam === "coffee" || fam === "grey") ? fam : "classic";
    document.documentElement.setAttribute("data-family", valid);
    document.querySelectorAll(".fam-btn").forEach(function (el) {
      el.classList.toggle("active", el.getAttribute("data-family") === valid);
    });
    try { localStorage.setItem("still_site_family", valid); } catch (_) {}
    if (renderPreviews) renderPreviews();
  }
  applyMode(savedMode);
  applyFamily(savedFam);
  var toggleBtn = document.getElementById("themeToggleBtn");
  if (toggleBtn) {
    toggleBtn.addEventListener("click", function () {
      var cur = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      applyMode(cur);
    });
  }
  document.querySelectorAll(".fam-btn").forEach(function (el) {
    el.addEventListener("click", function () {
      applyFamily(el.getAttribute("data-family"));
    });
  });

  // Live health / RTT probe on landing page
  var liveDot = document.getElementById("liveDot");
  var liveText = document.getElementById("liveText");
  if (liveText && liveDot) {
    var t0 = performance.now();
    fetch("/healthz", { cache: "no-store" })
      .then(function (r) {
        var ms = Math.max(1, Math.round(performance.now() - t0));
        if (r.ok) {
          liveDot.className = "dot";
          liveText.textContent = "Live on still.publicvm.com · " + ms + " ms";
        } else {
          liveDot.className = "dot dot-warn";
          liveText.textContent = "Server responded " + r.status;
        }
      })
      .catch(function () {
        liveDot.className = "dot dot-red";
        liveText.textContent = "Unable to reach health endpoint";
      });
  }

  // Interactive 20-Theme Studio
  var grid = document.getElementById("themeGrid");
  if (!grid) return;

  var activeTheme = THEMES[0];
  var activeSurface = "oled";

  function drawPattern(svg, pattern, color) {
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    var ns = "http://www.w3.org/2000/svg";
    function add(tag, attrs) {
      var el = document.createElementNS(ns, tag);
      Object.keys(attrs).forEach(function (k) { el.setAttribute(k, String(attrs[k])); });
      svg.appendChild(el);
    }
    if (pattern === "Ripples") {
      for (var i = 1; i <= 6; i++) add("circle", { cx: 290, cy: 60, r: i * 44, fill: "none", stroke: color, "stroke-width": 1.6 });
    } else if (pattern === "Waves") {
      for (var r = 0; r < 7; r++) {
        var y = 26 + r * 42;
        add("path", { d: "M0," + y + " Q90," + (y - 18) + " 180," + y + " T360," + y, fill: "none", stroke: color, "stroke-width": 1.6 });
      }
    } else if (pattern === "Dots") {
      for (var dy = 20; dy < 280; dy += 36) {
        for (var dx = 20; dx < 360; dx += 36) add("circle", { cx: dx, cy: dy, r: 2.8, fill: color });
      }
    } else if (pattern === "Stars") {
      for (var s = 0; s < 18; s++) {
        var sx = ((s * 97 + 23) % 330) + 15;
        var sy = ((s * 67 + 17) % 250) + 15;
        add("line", { x1: sx - 5, y1: sy, x2: sx + 5, y2: sy, stroke: color, "stroke-width": 1.6 });
        add("line", { x1: sx, y1: sy - 5, x2: sx, y2: sy + 5, stroke: color, "stroke-width": 1.6 });
      }
    } else if (pattern === "Geometric" || pattern === "Prism") {
      for (var gy = 20; gy < 280; gy += 64) {
        for (var gx = 20; gx < 360; gx += 64) {
          add("polygon", { points: gx + "," + (gy - 16) + " " + (gx + 16) + "," + gy + " " + gx + "," + (gy + 16) + " " + (gx - 16) + "," + gy, fill: "none", stroke: color, "stroke-width": 1.5 });
        }
      }
    } else if (pattern !== "Solid") {
      for (var c = 0; c < 9; c++) {
        add("circle", { cx: ((c * 83 + 31) % 310) + 25, cy: ((c * 59 + 29) % 230) + 25, r: 16 + (c % 3) * 6, fill: "none", stroke: color, "stroke-width": 1.5 });
      }
    }
  }

  function applyChatPreview(ids, theme, surfaceMode) {
    var screen = document.getElementById(ids.screen);
    if (!screen) return;
    var fam = document.documentElement.getAttribute("data-family") || "classic";
    var famSet = SITE_PALETTES[fam] || SITE_PALETTES.classic;
    var isLight = surfaceMode === "light";
    var isOled = surfaceMode === "oled";
    var pal = isLight ? famSet.light : famSet.dark;

    // Match ChatScreen.kt: classic follows the active Signature palette bg; other themes use their own bg.
    var bg = theme.id === "classic"
      ? (isOled ? "#0B0B0D" : pal.bg)
      : (isLight ? theme.lightBg : isOled ? theme.oledBg : theme.darkBg);
    var inc = isLight ? theme.lightIn : isOled ? theme.oledIn : theme.darkIn;
    var chrome = pal.surface;
    var inputBg = pal.surfaceHigh;
    var border = pal.border;
    var fg = pal.text;
    var subFg = pal.text2;
    var outBorder = (theme.darkOutline && !isLight) ? "1px solid rgba(237,234,226,0.14)" : "1px solid transparent";
    var avatarBorder = isLight ? "1px solid rgba(21,20,19,0.14)" : "1px solid rgba(237,234,226,0.14)";

    screen.style.background = bg;
    screen.style.borderColor = border;

    var head = document.getElementById(ids.head);
    var compose = document.getElementById(ids.compose);
    if (head) { head.style.background = chrome; head.style.borderBottomColor = border; }
    if (compose) { compose.style.background = chrome; compose.style.borderTopColor = border; }

    var nameEl = document.getElementById(ids.name);
    var subEl = document.getElementById(ids.sub);
    if (nameEl) nameEl.style.color = fg;
    if (subEl) subEl.style.color = subFg;

    var av = document.getElementById(ids.avatar);
    var send = document.getElementById(ids.send);
    if (av) {
      av.style.background = theme.grad;
      av.style.color = "#FFFFFF";
      av.style.border = avatarBorder;
    }
    if (send) {
      send.style.background = theme.grad;
      send.style.color = "#FFFFFF";
      send.style.border = avatarBorder;
    }

    ids.outs.forEach(function (id) {
      var el = document.getElementById(id);
      if (!el) return;
      el.style.background = theme.grad;
      el.style.color = theme.outText || "#FFFFFF";
      el.style.border = outBorder;
    });
    ids.ins.forEach(function (id) {
      var el = document.getElementById(id);
      if (!el) return;
      el.style.background = inc;
      el.style.color = fg;
      el.style.borderColor = border;
    });

    var input = document.getElementById(ids.input);
    if (input) {
      input.style.background = inputBg;
      input.style.borderColor = border;
      input.style.color = subFg;
    }
    var badge = document.getElementById(ids.badge);
    if (badge) {
      badge.style.background = inputBg;
      badge.style.borderColor = border;
      badge.style.color = subFg;
    }
    var badgeDot = document.getElementById(ids.badgeDot);
    if (badgeDot) badgeDot.style.background = theme.accent;
    var reaction = document.getElementById(ids.reaction);
    if (reaction) {
      reaction.style.background = chrome;
      reaction.style.borderColor = border;
      reaction.style.color = fg;
    }
    var patternEl = document.getElementById(ids.pattern);
    if (patternEl) drawPattern(patternEl, theme.pattern, theme.accent);
  }

  function renderStudio() {
    var siteMode = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";

    document.getElementById("studioThemeName").textContent = activeTheme.name;
    document.getElementById("studioThemeSub").textContent = activeTheme.sub;
    document.getElementById("studioAvatar").textContent = activeTheme.name.charAt(0);
    document.getElementById("studioPatternBadge").textContent = activeTheme.pattern;

    applyChatPreview({
      screen: "studioScreen",
      head: "studioHead",
      compose: "studioCompose",
      name: "studioThemeName",
      sub: "studioThemeSub",
      avatar: "studioAvatar",
      send: "studioSend",
      outs: ["studioOut1", "studioOut2"],
      ins: ["studioIn1", "studioIn2"],
      input: "studioInput",
      badge: "studioPatternBadge",
      pattern: "studioPattern"
    }, activeTheme, activeSurface);

    applyChatPreview({
      screen: "heroScreen",
      head: "heroHead",
      compose: "heroCompose",
      name: "heroName",
      sub: "heroMeta",
      avatar: "heroAvatar",
      send: "heroMic",
      outs: ["heroBubble1", "heroBubble2"],
      ins: ["heroIn1", "heroIn2"],
      input: "heroInput",
      badge: "heroE2eePill",
      badgeDot: "heroE2eeDot",
      reaction: "heroReaction",
      pattern: "heroPattern"
    }, activeTheme, siteMode);

    Array.prototype.forEach.call(grid.children, function (el, idx) {
      var t = THEMES[idx];
      var isAct = t.id === activeTheme.id;
      el.classList.toggle("active", isAct);
      el.style.borderColor = isAct ? t.accent : "";
    });
  }
  renderPreviews = renderStudio;

  THEMES.forEach(function (t) {
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "theme-swatch";
    var dot = document.createElement("span");
    dot.className = "swatch-dot";
    dot.style.background = t.grad;
    var nm = document.createElement("span");
    nm.className = "swatch-name";
    nm.textContent = t.name;
    btn.appendChild(dot);
    btn.appendChild(nm);
    btn.addEventListener("click", function () {
      activeTheme = t;
      renderStudio();
    });
    grid.appendChild(btn);
  });

  Array.prototype.forEach.call(document.querySelectorAll(".seg-btn"), function (btn) {
    btn.addEventListener("click", function () {
      activeSurface = btn.getAttribute("data-surface") || "oled";
      Array.prototype.forEach.call(document.querySelectorAll(".seg-btn"), function (b) {
        b.classList.toggle("active", b === btn);
      });
      renderStudio();
    });
  });

  renderStudio();

  // ---- Still Plus Interactive S-Curve & Custom Accent Studio ----
  var ACCENTS = [
    { name: "Default", hex: "" },
    { name: "Signal", hex: "#FF5A5F" },
    { name: "Amber", hex: "#E3A86F" },
    { name: "Coral", hex: "#FF7A59" },
    { name: "Emerald", hex: "#2DC653" },
    { name: "Cerulean", hex: "#3B82F6" },
    { name: "Iris", hex: "#8B5CF6" },
    { name: "Sakura", hex: "#F472B6" },
    { name: "Teal", hex: "#14B8A6" },
    { name: "Gold", hex: "#F59E0B" }
  ];

  function parseHex(raw) {
    if (!raw) return null;
    var clean = String(raw).trim().replace(/^#/, "").toUpperCase();
    if (!/^[0-9A-F]{6}$/.test(clean)) return null;
    return "#" + clean;
  }

  function hexToRgb(hex) {
    var n = parseInt(hex.slice(1), 16);
    return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255 };
  }

  function relLum(rgb) {
    function ch(v) {
      var s = v / 255;
      return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    }
    return 0.2126 * ch(rgb.r) + 0.7152 * ch(rgb.g) + 0.0722 * ch(rgb.b);
  }

  function contrastRatio(a, b) {
    var l1 = relLum(a), l2 = relLum(b);
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  }

  function readableOnHex(hex) {
    var rgb = hexToRgb(hex);
    var dark = { r: 21, g: 20, b: 19 };
    var white = { r: 255, g: 255, b: 255 };
    return contrastRatio(rgb, dark) >= contrastRatio(rgb, white) ? "#151413" : "#FFFFFF";
  }

  var customAccent = "";
  try { customAccent = parseHex(localStorage.getItem("still_site_accent")) || ""; } catch (_) {}
  var sCurveOn = true;
  var dockActiveIdx = 0;
  var dockDragging = false;

  var accentGrid = document.getElementById("accentGrid");
  var accentHexInput = document.getElementById("accentHexInput");
  var accentPicker = document.getElementById("accentColorPicker");
  var scurveDesktop = document.getElementById("scurveDesktop");
  var scurveWingPath = document.getElementById("scurveWingPath");
  var scurveRailPath = document.getElementById("scurveRailPath");
  var scurveFillPath = document.getElementById("scurveFillPath");
  var scurveKnob = document.getElementById("scurveKnob");
  var scurveOrb = document.getElementById("scurveOrb");
  var scurveEyebrow = document.getElementById("scurveEyebrow");
  var plusStatusLabel = document.getElementById("plusStatusLabel");
  var dockWrap = document.getElementById("scurveDockWrap");
  var dockBodyPath = document.getElementById("scurveDockBody");
  var dockSpinePath = document.getElementById("scurveDockSpine");
  var scrubPill = document.getElementById("scurveScrubPill");
  var scrubLabel = document.getElementById("scurveScrubLabel");

  function currentDefaultAccent() {
    var fam = document.documentElement.getAttribute("data-family") || "classic";
    var mode = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
    return (SITE_PALETTES[fam] && SITE_PALETTES[fam][mode] && SITE_PALETTES[fam][mode].accent) || "#FF5A5F";
  }

  function applyCustomAccentSite(hex) {
    var valid = parseHex(hex);
    customAccent = valid || "";
    try {
      if (customAccent) localStorage.setItem("still_site_accent", customAccent);
      else localStorage.removeItem("still_site_accent");
    } catch (_) {}

    if (customAccent) {
      document.documentElement.style.setProperty("--accent", customAccent);
      document.documentElement.style.setProperty("--on-accent", readableOnHex(customAccent));
    } else {
      document.documentElement.style.removeProperty("--accent");
      document.documentElement.style.removeProperty("--on-accent");
    }

    var shown = customAccent || currentDefaultAccent();
    if (accentPicker) accentPicker.value = shown;
    if (accentHexInput) accentHexInput.value = customAccent;
    if (accentGrid) {
      Array.prototype.forEach.call(accentGrid.children, function (el, i) {
        var sw = ACCENTS[i];
        var isAct = sw.hex ? (sw.hex === customAccent) : !customAccent;
        el.classList.toggle("active", isAct);
        var dot = el.querySelector(".accent-dot");
        if (dot) dot.textContent = isAct ? "✓" : "";
      });
    }
  }

  // Literal 1:1 port of Dot-Play's scurveSpine.ts (verbatim control points, smoothMax, coverClipPath, ORB_AT).
  var SCP_SEGMENTS = [
    [{ x: 950, y: 20 }, { x: 1060, y: 280 }, { x: 810, y: 480 }, { x: 910, y: 740 }],
    [{ x: 910, y: 740 }, { x: 970, y: 880 }, { x: 1010, y: 960 }, { x: 950, y: 985 }]
  ];
  var SCP_EDGE = [
    [{ x: 0.92, y: 0 }, { x: 1.03, y: 0.28 }, { x: 0.78, y: 0.48 }, { x: 0.88, y: 0.74 }],
    [{ x: 0.88, y: 0.74 }, { x: 0.94, y: 0.88 }, { x: 0.98, y: 0.96 }, { x: 0.92, y: 1 }]
  ];
  function scpBezier(seg, t) {
    var u = 1 - t, a = u * u * u, b = 3 * u * u * t, c = 3 * u * t * t, d = t * t * t;
    return { x: a * seg[0].x + b * seg[1].x + c * seg[2].x + d * seg[3].x, y: a * seg[0].y + b * seg[1].y + c * seg[2].y + d * seg[3].y };
  }
  function scpSmoothMax(a, b, k) {
    var h = Math.min(1, Math.max(0, 0.5 + (0.5 * (b - a)) / k));
    return a + (b - a) * h + k * h * (1 - h);
  }
  var SCP_SAMPLES = (function () {
    var pts = [];
    SCP_SEGMENTS.forEach(function (seg, i) {
      for (var k = i === 0 ? 0 : 1; k <= 120; k++) pts.push(scpBezier(seg, k / 120));
    });
    var lens = [0];
    for (var i = 1; i < pts.length; i++) lens.push(lens[i - 1] + Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y));
    var total = lens[lens.length - 1];
    return pts.map(function (p, i) { return { x: p.x, y: p.y, at: lens[i] / total }; });
  })();
  var SCP_DIP = (function () {
    var best = { x: Infinity, y: 0 };
    SCP_EDGE.forEach(function (seg) {
      for (var k = 0; k <= 400; k++) {
        var p = scpBezier(seg, k / 400);
        if (p.y > 0.2 && p.x < best.x) best = p;
      }
    });
    return best;
  })();
  var SCP_ORB_AT = { x: SCP_DIP.x + 0.03, y: SCP_DIP.y };
  function scpPointAt(frac) {
    var f = Math.min(1, Math.max(0, frac));
    var i = SCP_SAMPLES.findIndex(function (p) { return p.at >= f; });
    if (i <= 0) return SCP_SAMPLES[0];
    var a = SCP_SAMPLES[i - 1], b = SCP_SAMPLES[i];
    var t = b.at === a.at ? 0 : (f - a.at) / (b.at - a.at);
    return { x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t };
  }
  function scpSpinePath(frac, w, h) {
    var f = Math.min(1, Math.max(0, frac));
    var end = scpPointAt(f);
    var parts = [];
    for (var i = 0; i < SCP_SAMPLES.length; i++) {
      if (SCP_SAMPLES[i].at < f) parts.push((SCP_SAMPLES[i].x / 1000 * w).toFixed(1) + "," + (SCP_SAMPLES[i].y / 1000 * h).toFixed(1));
      else break;
    }
    parts.push((end.x / 1000 * w).toFixed(1) + "," + (end.y / 1000 * h).toFixed(1));
    return "M " + parts.join(" L ");
  }
  function scpCoverPath(w, h, cx, cy, radius, fillet) {
    var pts = [];
    SCP_EDGE.forEach(function (seg, i) {
      for (var k = i === 0 ? 0 : 1; k <= 160; k++) {
        var p = scpBezier(seg, k / 160);
        var x = p.x * w, y = p.y * h;
        var dx = x - cx, dy = y - cy, d = Math.hypot(dx, dy);
        if (d > 0 && d < radius + fillet) {
          var pushed = scpSmoothMax(d, radius, fillet);
          x = cx + (dx / d) * pushed;
          y = cy + (dy / d) * pushed;
        }
        pts.push("L " + x.toFixed(1) + " " + y.toFixed(1));
      }
    });
    return "M 0 0 " + pts.join(" ") + " L 0 " + h.toFixed(1) + " Z";
  }

  // Build literal 1:1 Dot-Play S-curve wing (matches scurveSpine.ts & StillSCurve.kt).
  function renderDesktopSCurve() {
    if (!scurveDesktop || !scurveWingPath) return;
    scurveDesktop.classList.toggle("is-scurve", sCurveOn);
    scurveDesktop.classList.toggle("is-flat", !sCurveOn);
    if (scurveEyebrow) scurveEyebrow.textContent = sCurveOn ? "S-CURVE SPINE" : "FLAT MODE";
    if (plusStatusLabel) plusStatusLabel.textContent = sCurveOn ? "S-CURVE ACTIVE" : "FLAT SIGNATURE";

    var vw = 220, vh = 230;
    if (sCurveOn) {
      var cx = SCP_ORB_AT.x * vw, cy = SCP_ORB_AT.y * vh;
      var k = scpPointAt(0.56);
      scurveWingPath.setAttribute("d", scpCoverPath(vw, vh, cx, cy, 24 + 8, 22));
      scurveRailPath.setAttribute("d", scpSpinePath(1, vw, vh));
      scurveFillPath.setAttribute("d", scpSpinePath(0.56, vw, vh));
      scurveKnob.setAttribute("cx", (k.x / 1000 * vw).toFixed(1));
      scurveKnob.setAttribute("cy", (k.y / 1000 * vh).toFixed(1));
      scurveKnob.style.opacity = "1";
      scurveRailPath.style.opacity = "1";
      scurveFillPath.style.opacity = "1";
      if (scurveOrb) {
        scurveOrb.style.left = (SCP_ORB_AT.x * 48).toFixed(2) + "%";
        scurveOrb.style.top = (SCP_ORB_AT.y * 100).toFixed(2) + "%";
        scurveOrb.style.opacity = "1";
      }
    } else {
      scurveWingPath.setAttribute("d", "M 0 0 L 185 0 L 185 230 L 0 230 Z");
      scurveRailPath.style.opacity = "0";
      scurveFillPath.style.opacity = "0";
      scurveKnob.style.opacity = "0";
      if (scurveOrb) scurveOrb.style.opacity = "0";
    }
  }

  function renderPhoneDock() {
    if (!dockWrap || !dockBodyPath || !dockSpinePath) return;
    dockWrap.classList.toggle("is-scurve", sCurveOn);
    dockWrap.classList.toggle("is-flat", !sCurveOn);
    var tabBtns = dockWrap.querySelectorAll(".scurve-dock-tab");
    Array.prototype.forEach.call(tabBtns, function (btn, idx) {
      btn.classList.toggle("active", idx === dockActiveIdx);
    });

    var w = 400, h = 54, top = 12, r = 27;
    dockBodyPath.setAttribute("d", "M " + r + "," + top + " L " + (w - r) + "," + top + " Q " + w + "," + top + " " + w + "," + (top + r) + " L " + w + "," + (top + h - r) + " Q " + w + "," + (top + h) + " " + (w - r) + "," + (top + h) + " L " + r + "," + (top + h) + " Q 0," + (top + h) + " 0," + (top + h - r) + " L 0," + (top + r) + " Q 0," + top + " " + r + "," + top + " Z");
    dockSpinePath.style.opacity = "0";

    if (scrubPill && scrubLabel) {
      var names = ["CHATS", "CALLS", "FRIENDS", "PROFILE"];
      scrubLabel.textContent = names[dockActiveIdx] || "CHATS";
      scrubPill.style.left = (((dockActiveIdx + 0.5) / 4) * 100) + "%";
    }
  }

  if (accentGrid) {
    ACCENTS.forEach(function (sw) {
      var b = document.createElement("button");
      b.type = "button";
      b.className = "accent-swatch";
      var dot = document.createElement("span");
      dot.className = "accent-dot";
      var fill = sw.hex || currentDefaultAccent();
      dot.style.background = fill;
      dot.style.color = readableOnHex(fill);
      var lbl = document.createElement("span");
      lbl.className = "accent-name";
      lbl.textContent = sw.name;
      b.appendChild(dot);
      b.appendChild(lbl);
      b.addEventListener("click", function () {
        applyCustomAccentSite(sw.hex);
      });
      accentGrid.appendChild(b);
    });
  }

  if (accentPicker) {
    accentPicker.addEventListener("input", function () {
      applyCustomAccentSite(accentPicker.value);
    });
  }
  var applyBtn = document.getElementById("accentApplyBtn");
  if (applyBtn && accentHexInput) {
    applyBtn.addEventListener("click", function () {
      var valid = parseHex(accentHexInput.value);
      if (valid) applyCustomAccentSite(valid);
    });
  }
  var resetBtn = document.getElementById("accentResetBtn");
  if (resetBtn) {
    resetBtn.addEventListener("click", function () {
      applyCustomAccentSite("");
    });
  }

  Array.prototype.forEach.call(document.querySelectorAll(".plus-mode-btn"), function (btn) {
    btn.addEventListener("click", function () {
      sCurveOn = btn.getAttribute("data-scurve") !== "off";
      Array.prototype.forEach.call(document.querySelectorAll(".plus-mode-btn"), function (b) {
        b.classList.toggle("active", b === btn);
      });
      renderDesktopSCurve();
      renderPhoneDock();
    });
  });

  if (dockWrap) {
    function idxFromEvent(e) {
      var rect = dockWrap.getBoundingClientRect();
      var frac = (e.clientX - rect.left) / Math.max(1, rect.width);
      return Math.max(0, Math.min(3, Math.floor(frac * 4)));
    }
    Array.prototype.forEach.call(dockWrap.querySelectorAll(".scurve-dock-tab"), function (btn) {
      btn.addEventListener("click", function () {
        dockActiveIdx = parseInt(btn.getAttribute("data-idx") || "0", 10);
        renderPhoneDock();
      });
    });
    dockWrap.addEventListener("pointerdown", function (e) {
      dockDragging = true;
      dockActiveIdx = idxFromEvent(e);
      if (scrubPill) scrubPill.classList.remove("hidden");
      renderPhoneDock();
    });
    dockWrap.addEventListener("pointermove", function (e) {
      if (!dockDragging) return;
      var next = idxFromEvent(e);
      if (next !== dockActiveIdx) {
        dockActiveIdx = next;
        renderPhoneDock();
      }
    });
    function endDrag() {
      dockDragging = false;
      if (scrubPill) scrubPill.classList.add("hidden");
    }
    dockWrap.addEventListener("pointerup", endDrag);
    dockWrap.addEventListener("pointercancel", endDrag);
    dockWrap.addEventListener("pointerleave", endDrag);
  }

  var prevRenderPreviews = renderPreviews;
  renderPreviews = function () {
    if (prevRenderPreviews) prevRenderPreviews();
    if (!customAccent && accentGrid && accentGrid.children[0]) {
      var def = currentDefaultAccent();
      var dot0 = accentGrid.children[0].querySelector(".accent-dot");
      if (dot0) { dot0.style.background = def; dot0.style.color = readableOnHex(def); }
      if (accentPicker) accentPicker.value = def;
    }
  };

  applyCustomAccentSite(customAccent);
  renderDesktopSCurve();
  renderPhoneDock();
})();
