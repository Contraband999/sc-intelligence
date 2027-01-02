// SC Intelligence service worker: makes the app installable and work offline.
// It only touches same-origin GET requests; the API and live socket (another origin) pass straight through.
const CACHE = 'sci-v10';
const SHELL = ['./', './index.html', './manifest.webmanifest', './fonts/manrope.woff2', './fonts/chakra.woff2', './icon-192.png', './icon-512.png'];
self.addEventListener('install', (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()).catch(() => {})); });
self.addEventListener('activate', (e) => { e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', (e) => {
  const req = e.request; if (req.method !== 'GET') return;
  const url = new URL(req.url); if (url.origin !== location.origin) return;
  if (req.mode === 'navigate') { e.respondWith(fetch(req).catch(() => caches.match('./index.html'))); return; }
  e.respondWith(caches.match(req).then((hit) => hit || fetch(req).then((res) => { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); return res; }).catch(() => hit)));
});
self.addEventListener('push', (e) => {
  let d = {}; try { d = e.data.json(); } catch (err) { /* no payload */ }
  e.waitUntil(self.registration.showNotification(d.title || 'SC Intelligence', { body: d.body || '', icon: './icon-192.png', badge: './icon-192.png', tag: d.url || './', data: { url: d.url || './' } }));
});
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  e.waitUntil(clients.matchAll({ type: 'window', includeUncontrolled: true }).then((cs) => { for (const c of cs) if ('focus' in c) return c.focus(); return clients.openWindow((e.notification.data && e.notification.data.url) || './'); }));
});
