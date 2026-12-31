// Lets Conclave be installed to a home screen and open without a connection.
// The page is fetched fresh when online, so an update shows on the next launch; the hashed files in
// assets/ never change, so they're served from the cache once fetched.

const CACHE = "conclave-v1";
const SHELL = ["./", "./manifest.webmanifest", "./icon-192.png", "./icon-512.png", "./apple-touch-icon.png"];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(SHELL)));
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((key) => key !== CACHE).map((key) => caches.delete(key))))
      .then(() => self.clients.claim()),
  );
});

async function fresh(request, key = request) {
  try {
    const response = await fetch(request);
    if (response.ok) {
      const cache = await caches.open(CACHE);
      await cache.put(key, response.clone());
    }
    return response;
  } catch (err) {
    const cached = await caches.match(key);
    if (cached) return cached;
    throw err;
  }
}

async function cacheFirst(request) {
  return (await caches.match(request)) ?? fresh(request);
}

self.addEventListener("fetch", (event) => {
  const request = event.request;
  const url = new URL(request.url);
  // Only this app's own files: peers, trackers and anything else pass straight through.
  if (request.method !== "GET" || url.origin !== location.origin) return;
  const scope = new URL(self.registration.scope);
  if (!url.pathname.startsWith(scope.pathname)) return;
  // A diagnostic page of its own, not the app: never stored as the app's page.
  if (url.pathname.endsWith("/viewport-test.html")) return;

  if (request.mode === "navigate") {
    // Any page in scope is the app, whatever its hash; keep one copy of it.
    event.respondWith(fresh(request, new URL("./", scope).href));
  } else if (url.pathname.startsWith(new URL("./assets/", scope).pathname)) {
    event.respondWith(cacheFirst(request));
  } else {
    event.respondWith(fresh(request));
  }
});
