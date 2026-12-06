const V = 'holo-v2';
const SHELL = ['./', './index.html', './manifest.json', './icon.svg', './icon-192.png'];
self.addEventListener('install', e => { e.waitUntil(caches.open(V).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== V).map(k => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET') return;
  // App: primero la red, si no hay conexión la copia guardada
  if (u.origin === location.origin) {
    e.respondWith(fetch(e.request).then(r => { const c = r.clone(); caches.open(V).then(x => x.put(e.request, c)); return r; }).catch(() => caches.match(e.request).then(r => r || caches.match('./index.html'))));
    return;
  }
  // Imágenes de cartas y librería de lectura: caché primero
  if (u.hostname === 'assets.tcgdex.net' || u.hostname === 'cdn.jsdelivr.net' || u.hostname.endsWith('projectnaptha.com')) {
    e.respondWith(caches.open(V + '-ext').then(async c => (await c.match(e.request)) || fetch(e.request).then(r => { if (r.ok || r.type === 'opaque') c.put(e.request, r.clone()); return r; })));
  }
});
