/**
 * SavePass v4.0 — Service Worker (App Shell Offline Cache)
 * Caches static UI assets only. Never caches plaintext passwords or API auth responses.
 */
const CACHE_NAME = 'savepass-shell-v4.1';
const APP_SHELL = [
  './',
  './login/',
  './signup/',
  './forgot-password/',
  './update-password/',
  './dashboard/',
  './css/style.css',
  './js/env.js',
  './js/config.js',
  './js/supabase.js',
  './js/encryption.js',
  './js/auth.js',
  './js/vault.js',
  './js/utils.js',
  './js/totp.js',
  './js/biometrics.js',
  './js/dashboard.js',
  './manifest.json',
  './assets/icon.svg',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(APP_SHELL)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  // Never intercept non-GET or external API requests (Supabase, HIBP)
  if (event.request.method !== 'GET' || url.origin !== self.location.origin) {
    return;
  }

  event.respondWith(
    fetch(event.request)
      .then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
        }
        return res;
      })
      .catch(() => caches.match(event.request).then((cached) => cached || caches.match('./dashboard/')))
  );
});
