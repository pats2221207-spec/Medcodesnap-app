// MedCodeSnap installable-app helper (shared by /, /login and /dashboard).
//  1. Registers the service worker (/sw.js) so phones can install the site.
//  2. Shows a small, dismissible "Add to Home Screen" banner on phones:
//     - Android/Chrome: an "Install" button using the browser's own prompt.
//     - iPhone/iPad Safari: short instructions (Share → Add to Home Screen),
//       since iOS has no install button for websites.
// Hidden when already running as an installed app, on desktop, or once dismissed.
(function () {
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", function () {
      navigator.serviceWorker.register("/sw.js").catch(function () {});
    });
  }

  var DISMISS_KEY = "mcs_install_dismissed";
  var isStandalone = window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
  var isPhone = /Android|iPhone|iPad|iPod/i.test(navigator.userAgent) ||
                (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1); // iPadOS reports as Mac
  var isIOS = /iPhone|iPad|iPod/i.test(navigator.userAgent) ||
              (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  if (isStandalone || !isPhone) return;
  try { if (localStorage.getItem(DISMISS_KEY)) return; } catch (e) {}

  var deferredPrompt = null;

  function injectStyles() {
    if (document.getElementById("mcsInstallCss")) return;
    var css = document.createElement("style");
    css.id = "mcsInstallCss";
    css.textContent =
      ".mcs-install{position:fixed;left:12px;right:12px;bottom:calc(12px + env(safe-area-inset-bottom));z-index:3000;" +
      "background:#1e3d50;color:#fff;border-radius:14px;padding:12px 14px;display:flex;align-items:center;gap:12px;" +
      "box-shadow:0 10px 30px rgba(0,0,0,.3);font-family:Inter,-apple-system,sans-serif;font-size:13px;line-height:1.45}" +
      ".mcs-install img{width:40px;height:40px;border-radius:10px;flex-shrink:0}" +
      ".mcs-install .mi-txt{flex:1}.mcs-install b{display:block;font-size:14px}" +
      ".mcs-install .mi-go{background:#00C896;color:#fff;border:0;border-radius:8px;padding:9px 14px;font-weight:700;font-size:13px}" +
      ".mcs-install .mi-x{background:transparent;border:0;color:rgba(255,255,255,.7);font-size:18px;padding:4px 6px}";
    document.head.appendChild(css);
  }

  function showBanner(mode) {
    if (document.getElementById("mcsInstall")) return;
    injectStyles();
    var bar = document.createElement("div");
    bar.className = "mcs-install";
    bar.id = "mcsInstall";
    var msg = mode === "ios"
      ? "Tap the Share button <span aria-hidden=\"true\">(□↑)</span>, then <b style=\"display:inline\">Add to Home Screen</b>."
      : "Open MedCodeSnap from your home screen like an app.";
    bar.innerHTML =
      '<img src="/icons/icon-192.png" alt=""/>' +
      '<div class="mi-txt"><b>Install MedCodeSnap</b>' + msg + '</div>' +
      (mode === "android" ? '<button class="mi-go" type="button">Install</button>' : "") +
      '<button class="mi-x" type="button" aria-label="Dismiss">✕</button>';
    document.body.appendChild(bar);

    bar.querySelector(".mi-x").onclick = function () {
      try { localStorage.setItem(DISMISS_KEY, "1"); } catch (e) {}
      bar.remove();
    };
    var go = bar.querySelector(".mi-go");
    if (go) go.onclick = function () {
      if (!deferredPrompt) return;
      deferredPrompt.prompt();
      deferredPrompt.userChoice.finally(function () { deferredPrompt = null; bar.remove(); });
    };
  }

  window.addEventListener("beforeinstallprompt", function (e) {
    e.preventDefault();
    deferredPrompt = e;
    showBanner("android");
  });
  window.addEventListener("appinstalled", function () {
    var bar = document.getElementById("mcsInstall");
    if (bar) bar.remove();
  });

  // iOS Safari never fires beforeinstallprompt — show instructions instead.
  // (Other iOS browsers can't add to home screen reliably, so only Safari.)
  var isIOSSafari = isIOS && /Safari/i.test(navigator.userAgent) && !/CriOS|FxiOS|EdgiOS/i.test(navigator.userAgent);
  if (isIOSSafari) {
    window.addEventListener("load", function () { setTimeout(function () { showBanner("ios"); }, 1500); });
  }
})();
