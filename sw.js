// MedCodeSnap service worker — makes the site installable as a home-screen app.
//
// HIPAA: this worker deliberately caches NOTHING that can hold patient data.
//  - Only a fixed list of static, PHI-free files is cached (offline page, icons, manifest).
//  - App pages are always fetched fresh from the network (never stored).
//  - Cross-origin requests (the analyze API, Cognito, Stripe, Google, NLM search)
//    are never intercepted at all — the browser handles them exactly as before.
// If the phone is offline, page loads fall back to /offline.html.

const CACHE = "mcs-static-v1";
const STATIC_FILES = [
  "/offline.html",
  "/manifest.webmanifest",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
  "/icons/apple-touch-icon.png",
  "/icons/favicon-32.png"
];

self.addEventListener("install", event => {
  event.waitUntil(caches.open(CACHE).then(c => c.addAll(STATIC_FILES)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", event => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return; // never touch API/Cognito/Stripe traffic

  // Page loads: always network, offline page only as a fallback. Not cached.
  if (req.mode === "navigate") {
    event.respondWith(fetch(req).catch(() => caches.match("/offline.html")));
    return;
  }

  // Static PHI-free files from the fixed list: cache first.
  if (STATIC_FILES.includes(url.pathname)) {
    event.respondWith(caches.match(req).then(hit => hit || fetch(req)));
  }
  // Everything else: default browser behaviour.
});
