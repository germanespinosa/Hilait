// Hilait service worker: shows Web Push notifications and opens the right page when one is tapped.
// It deliberately does not cache or intercept requests; Hilait always talks to the live server.
'use strict';

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));

self.addEventListener('push', event => {
  let message = {};
  try { message = event.data ? event.data.json() : {}; } catch { message = {body: event.data ? event.data.text() : ''}; }
  const url = typeof message.url === 'string' && message.url.startsWith('/') ? message.url : '/';
  event.waitUntil(self.registration.showNotification(message.title || 'Hilait', {
    body: message.body || '',
    tag: message.tag || undefined,
    renotify: Boolean(message.tag),
    icon: '/static/icon-192.png',
    badge: '/static/icon-192.png',
    data: {url},
  }));
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  const target = new URL(event.notification.data?.url || '/', self.location.origin).href;
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({type: 'window', includeUncontrolled: true});
    for (const client of windows) {
      const page = new URL(client.url);
      if (page.origin !== self.location.origin || page.pathname === '/logs') continue; // the logs tab has no request dialogs
      if ('navigate' in client && client.url !== target) await client.navigate(target).catch(() => {});
      return client.focus();
    }
    return self.clients.openWindow(target);
  })());
});

// The browser can rotate a subscription; tell Hilait about the replacement so notifications keep arriving.
self.addEventListener('pushsubscriptionchange', event => {
  event.waitUntil(self.clients.matchAll({type: 'window'}).then(clients => clients.forEach(c => c.postMessage({type: 'hilait-push-resubscribe'}))));
});
