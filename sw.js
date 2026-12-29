/* The Unburnable Pocket Shelf v4.4.4 — Scope-Isolated Offline-First Service Worker (LG-03 Fix) */
const CACHE_APP_PREFIX = "unburnable-pocket-shelf-";
const SCOPE_PATH = (() => {
  try {
    if (typeof self !== "undefined" && self.registration && self.registration.scope) {
      return new URL(self.registration.scope).pathname;
    }
  } catch (_) {}
  return "/";
})();
const CACHE_SCOPE_PREFIX = `${CACHE_APP_PREFIX}scope:${SCOPE_PATH}::`;
const CACHE_NAME = `${CACHE_SCOPE_PREFIX}v444-1`;
const LEGACY_SHELF_CACHE_RE = /^unburnable-pocket-shelf-v44[0-3](?:-[0-9a-zA-Z_-]+)?$/;

const PRECACHE_URLS = [
  "./",
  "./index.html",
  "./manifest.webmanifest",
  "./icon-192.png",
  "./icon-512.png",
  "./apple-touch-icon.png"
];

function isOwnedStaleCache(key) {
  if (typeof key !== "string" || key === CACHE_NAME) return false;
  if (key.startsWith(CACHE_SCOPE_PREFIX)) return true;
  if (LEGACY_SHELF_CACHE_RE.test(key)) return true;
  return false;
}

self.addEventListener("install", event => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(cache => cache.addAll(PRECACHE_URLS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(isOwnedStaleCache).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", event => {
  const req = event.request;
  if (req.method !== "GET") return;
  event.respondWith(
    caches.open(CACHE_NAME).then(cache =>
      cache.match(req, { ignoreSearch: true }).then(cached => {
        if (cached) return cached;
        return fetch(req).then(resp => {
          if (resp && resp.status === 200 && resp.type === "basic") {
            const clone = resp.clone();
            cache.put(req, clone);
          }
          return resp;
        }).catch(() => cache.match("./index.html"));
      })
    )
  );
});
