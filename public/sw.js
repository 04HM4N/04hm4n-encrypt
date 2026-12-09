/*
  04HM4N service worker — makes the app installable and usable offline.

  Strategy:
    shell (/, /index.html)   network first, cache as fallback, last resort the shell
    other same-origin GET     cache first, refresh in the background
    /api/* and non-GET        never touched

  The app does no network work of its own, so a stale cache only means an older
  copy of the code, never stale data.
*/

const CACHE = '04hm4n-shell-v2';

/* These two must be cached, or the install fails. */
const SHELL = ['/', '/index.html'];

/* Everything else is best effort: one failure must not break the install. */
const PRECACHE = [
  '/app.js',
  '/style.css',
  '/engine.js',
  '/lib/format.js',
  '/lib/engine-core.js',
  '/lib/qr.js',
  '/pages.css',
  '/pages.js',
  '/manifest.webmanifest',
  '/brand/favicon.svg',
  '/brand/icon.svg',
  '/brand/mark.svg',
  '/brand/wordmark.svg',
  '/developer',
  '/brand'
];

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    await cache.addAll(SHELL);
    await Promise.all(
      PRECACHE.map((path) => cache.add(path).catch(() => null))
    );
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((key) => key !== CACHE).map((key) => caches.delete(key)));
    await self.clients.claim();
  })());
});

async function networkFirst(request) {
  const cache = await caches.open(CACHE);
  try {
    const response = await fetch(request);
    if (response && response.ok) cache.put(request, response.clone());
    return response;
  } catch (err) {
    const cached = await cache.match(request);
    if (cached) return cached;
    const shell = await cache.match('/index.html');
    if (shell) return shell;
    throw err;
  }
}

async function staleWhileRevalidate(request, event) {
  const cache = await caches.open(CACHE);
  const cached = await cache.match(request);

  const refresh = fetch(request)
    .then((response) => {
      if (response && response.ok) cache.put(request, response.clone());
      return response;
    })
    .catch(() => null);

  if (cached) {
    event.waitUntil(refresh);
    return cached;
  }

  const response = await refresh;
  if (response) return response;
  return new Response('', { status: 504, statusText: 'Offline' });
}

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/')) return;

  if (request.mode === 'navigate') {
    event.respondWith(networkFirst(request));
    return;
  }

  event.respondWith(staleWhileRevalidate(request, event));
});
