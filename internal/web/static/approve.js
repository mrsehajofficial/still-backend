(function () {
  "use strict";
  var savedMode = localStorage.getItem("still_site_theme") === "light" ? "light" : "dark";
  var savedFam = localStorage.getItem("still_site_family");
  savedFam = (savedFam === "coffee" || savedFam === "grey") ? savedFam : "classic";
  document.documentElement.setAttribute("data-theme", savedMode);
  document.documentElement.setAttribute("data-family", savedFam);

  var params = new URLSearchParams(window.location.search);
  var c = params.get("c") || "";
  var s = params.get("s") || "";
  var openBtn = document.getElementById("openAppBtn");
  var copyBtn = document.getElementById("copyApproveBtn");
  var hint = document.getElementById("approveHint");

  if (!c || !s) {
    hint.textContent = "Missing QR parameters. Return to /web and scan a fresh QR code.";
    openBtn.textContent = "Go to Web Connect";
    openBtn.href = "/web";
    copyBtn.style.display = "none";
    return;
  }

  var deepLink = "still://qr-login?c=" + encodeURIComponent(c) + "&s=" + encodeURIComponent(s);
  openBtn.href = deepLink;
  copyBtn.addEventListener("click", function () {
    navigator.clipboard.writeText(window.location.href)
      .then(function () { hint.textContent = "Copied! Paste it inside Still → Profile → Link Browser (QR)."; })
      .catch(function () { hint.textContent = "Deep link: " + deepLink; });
  });
})();
