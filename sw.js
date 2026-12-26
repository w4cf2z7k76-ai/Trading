// Wellen-Desk Service Worker: App offline verfügbar, Kursdaten immer live
const CACHE = 'wellen-desk-v255';
const SHELL = ['./', './index.html', './manifest.json', './icon-192.png', './icon-512.png', './icon-maskable.png', './apple-touch-icon.png'];
self.addEventListener('install', e => { e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL))); self.skipWaiting(); });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE && k !== 'wd-diag').map(k => caches.delete(k))))); self.clients.claim(); });
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (u.origin !== location.origin || e.request.method !== 'GET') return; // Binance & Co. nie cachen
  if (u.pathname.endsWith('/calendar.json')) return; // Kalender immer frisch, nicht cachen
  // Nur gute Antworten merken. Meldet der Server eine Störung (z. B. 503), kommt die letzte gute Kopie.
  const page = e.request.mode === 'navigate', old = () => caches.match(e.request).then(r => r || (page ? caches.match('./index.html') : undefined));
  e.respondWith(fetch(e.request).then(r => {
    if (r.ok) { const c = r.clone(); caches.open(CACHE).then(x => x.put(e.request, c)).catch(() => {}); return r; }
    return r.type === 'opaqueredirect' ? r : old().then(o => o || r);
  }, () => old().then(o => o || Response.error())));
});
// Tippen auf eine Meldung öffnet die App
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const nav = (e.notification.data && e.notification.data.nav) || null;
  const msg = nav ? { type: 'wd-nav', nav, title: e.notification.title || '', body: e.notification.body || '', t: Date.now() } : null;
  // Ziel merken, falls die App erst startet oder neu lädt
  const keep = msg ? caches.open('wd-diag').then(c => c.put('./__nav', new Response(JSON.stringify(msg)))).catch(() => {}) : Promise.resolve();
  e.waitUntil(keep.then(() => self.clients.matchAll({ type: 'window', includeUncontrolled: true })).then(cs => {
    for (const c of cs) if ('focus' in c) { if (msg) { try { c.postMessage(msg); } catch (_) {} } return c.focus(); }
    return self.clients.openWindow('./' + (msg ? '#nav=' + encodeURIComponent(JSON.stringify(nav)) : ''));
  }));
});
// Push vom eigenen Server (auch wenn die App geschlossen ist)
self.addEventListener('push', e => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (_) { d = { title: 'Wellen-Desk', body: e.data ? e.data.text() : '' }; }
  const show = self.registration.showNotification(d.title || 'Wellen-Desk', { body: d.body || '', tag: d.tag || undefined, icon: 'icon-192.png', badge: 'icon-192.png', data: { nav: d.nav || null } });
  // Für die Diagnose merken: wann kam zuletzt ein Push an?
  const log = caches.open('wd-diag').then(c => c.put('./__lastpush', new Response(JSON.stringify({ t: Date.now(), title: d.title || '' })))).catch(() => {});
  // Server-Meldungen (Setups, Divergenzen, Kalender) merken, damit die App sie beim Öffnen nicht noch einmal meldet
  const seen = d.key && d.kind ? caches.open('wd-diag').then(async c => { const r = await c.match('./__ntseen'); const L = r ? await r.json() : []; L.push({ kind: d.kind, key: d.key }); await c.put('./__ntseen', new Response(JSON.stringify(L.slice(-200)))); }).catch(() => {}) : null;
  e.waitUntil(Promise.all([show, log, seen]));
});
