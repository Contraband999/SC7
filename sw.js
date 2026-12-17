// SC7 Service Worker — Push Notifications
// v1.0.0

self.addEventListener('install', function(e) {
  self.skipWaiting();
});

self.addEventListener('activate', function(e) {
  e.waitUntil(self.clients.claim());
});

self.addEventListener('push', function(e) {
  var data = {};
  try {
    data = e.data ? e.data.json() : {};
  } catch (err) {
    try { data = { title: 'SC7', body: e.data ? e.data.text() : 'New activity' }; } catch (e2) {}
  }

  var title = data.title || 'SC7';
  var options = {
    body: data.body || 'Friend activity detected',
    icon: data.icon || 'data:image/svg+xml,' + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><rect fill="#111" width="64" height="64" rx="12"/><text x="32" y="42" text-anchor="middle" fill="#c084fc" font-size="28" font-family="monospace">S7</text></svg>'),
    badge: data.badge || 'data:image/svg+xml,' + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24"><rect fill="#c084fc" width="24" height="24" rx="6"/></svg>'),
    tag: data.tag || 'sc7-push',
    renotify: true,
    data: {
      url: data.url || 'https://contraband999.github.io/SC7/',
      friendId: data.friendId || null,
      type: data.type || null
    }
  };

  e.waitUntil(
    self.registration.showNotification(title, options)
  );
});

self.addEventListener('notificationclick', function(e) {
  e.notification.close();
  var url = (e.notification.data && e.notification.data.url) || 'https://contraband999.github.io/SC7/';
  e.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function(clients) {
      for (var i = 0; i < clients.length; i++) {
        if (clients[i].url.indexOf('SC7') !== -1 && 'focus' in clients[i]) {
          return clients[i].focus();
        }
      }
      return self.clients.openWindow(url);
    })
  );
});
