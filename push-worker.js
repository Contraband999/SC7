// SC7 Push Notification Worker v1.0.0
// Cloudflare Worker — polls VRChat API, detects friend changes, sends Web Push
// Deploy: wrangler deploy push-worker.js --name sc7-push
// Secrets: VAPID_PRIVATE_KEY, VAPID_PUBLIC_KEY, VAPID_SUBJECT
// KV Namespaces: SC7_PUSH (binding name)
// Cron Trigger: */1 * * * * (every minute)

// ═══════════════════════════════════
// Web Push Encryption (RFC 8291)
// ═══════════════════════════════════

function base64urlToUint8(str) {
  var pad = str.length % 4;
  if (pad === 2) str += '==';
  else if (pad === 3) str += '=';
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  var raw = atob(str);
  var arr = new Uint8Array(raw.length);
  for (var i = 0; i < raw.length; i++) arr[i] = raw.charCodeAt(i);
  return arr;
}

function uint8ToBase64url(arr) {
  var str = '';
  for (var i = 0; i < arr.length; i++) str += String.fromCharCode(arr[i]);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function concatUint8() {
  var total = 0;
  for (var i = 0; i < arguments.length; i++) total += arguments[i].length;
  var result = new Uint8Array(total);
  var offset = 0;
  for (var i = 0; i < arguments.length; i++) {
    result.set(arguments[i], offset);
    offset += arguments[i].length;
  }
  return result;
}

// HKDF-SHA256 extract + expand
async function hkdfExtract(salt, ikm) {
  var key = await crypto.subtle.importKey('raw', salt, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  var prk = await crypto.subtle.sign('HMAC', key, ikm);
  return new Uint8Array(prk);
}

async function hkdfExpand(prk, info, length) {
  var key = await crypto.subtle.importKey('raw', prk, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  var infoLen = info ? info.length : 0;
  var t = new Uint8Array(0);
  var okm = new Uint8Array(0);
  var counter = 0;
  while (okm.length < length) {
    counter++;
    var input = concatUint8(t, info || new Uint8Array(0), new Uint8Array([counter]));
    var sig = await crypto.subtle.sign('HMAC', key, input);
    t = new Uint8Array(sig);
    okm = concatUint8(okm, t);
  }
  return okm.slice(0, length);
}

// Build info for Web Push content encryption
function buildInfo(type, clientPub, serverPub) {
  var enc = new TextEncoder();
  var typeBytes = enc.encode(type);
  var header = enc.encode('Content-Encoding: ');
  var nul = new Uint8Array([0]);
  return concatUint8(header, typeBytes, nul);
}

function buildKeyInfo(clientPub, serverPub) {
  var enc = new TextEncoder();
  var header = enc.encode('WebPush: info\0');
  return concatUint8(header, clientPub, serverPub);
}

// Encrypt payload using aes128gcm (RFC 8188 / 8291)
async function encryptPayload(subscription, payload) {
  var enc = new TextEncoder();
  var payloadBytes = enc.encode(typeof payload === 'string' ? payload : JSON.stringify(payload));

  var clientPubB64 = subscription.keys.p256dh;
  var authSecretB64 = subscription.keys.auth;
  var clientPub = base64urlToUint8(clientPubB64);
  var authSecret = base64urlToUint8(authSecretB64);

  // Generate ephemeral ECDH key pair
  var serverKeys = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  var serverPubRaw = await crypto.subtle.exportKey('raw', serverKeys.publicKey);
  var serverPub = new Uint8Array(serverPubRaw);

  // Import client public key
  var clientKey = await crypto.subtle.importKey('raw', clientPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);

  // ECDH shared secret
  var sharedBits = await crypto.subtle.deriveBits({ name: 'ECDH', public: clientKey }, serverKeys.privateKey, 256);
  var sharedSecret = new Uint8Array(sharedBits);

  // IKM = HKDF(auth_secret, shared_secret, keyInfo, 32)
  var keyInfo = buildKeyInfo(clientPub, serverPub);
  var prk = await hkdfExtract(authSecret, sharedSecret);
  var ikm = await hkdfExpand(prk, keyInfo, 32);

  // Generate 16-byte salt
  var salt = crypto.getRandomValues(new Uint8Array(16));

  // PRK for content encryption
  var cekPrk = await hkdfExtract(salt, ikm);

  // CEK: HKDF-Expand(PRK, "Content-Encoding: aes128gcm\0", 16)
  var cekInfo = buildInfo('aes128gcm', clientPub, serverPub);
  var cek = await hkdfExpand(cekPrk, cekInfo, 16);

  // Nonce: HKDF-Expand(PRK, "Content-Encoding: nonce\0", 12)
  var nonceInfo = buildInfo('nonce', clientPub, serverPub);
  var nonce = await hkdfExpand(cekPrk, nonceInfo, 12);

  // Pad payload: payload || 0x02 (delimiter)
  var paddedPayload = concatUint8(payloadBytes, new Uint8Array([2]));

  // AES-128-GCM encrypt
  var aesKey = await crypto.subtle.importKey('raw', cek, { name: 'AES-GCM' }, false, ['encrypt']);
  var encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128 }, aesKey, paddedPayload);
  var ciphertext = new Uint8Array(encrypted);

  // Build aes128gcm content coding header
  var rs = new Uint8Array(4);
  var rsVal = 4096;
  rs[0] = (rsVal >> 24) & 0xff;
  rs[1] = (rsVal >> 16) & 0xff;
  rs[2] = (rsVal >> 8) & 0xff;
  rs[3] = rsVal & 0xff;
  var idlen = new Uint8Array([serverPub.length]);

  var header = concatUint8(salt, rs, idlen, serverPub);
  var body = concatUint8(header, ciphertext);

  return { body: body, serverPub: serverPub };
}

// Create VAPID JWT
async function createVapidJwt(endpoint, vapidSubject, vapidPrivateKeyB64) {
  var url = new URL(endpoint);
  var audience = url.protocol + '//' + url.hostname;

  var header = { typ: 'JWT', alg: 'ES256' };
  var now = Math.floor(Date.now() / 1000);
  var payload = {
    aud: audience,
    exp: now + 86400,
    sub: vapidSubject
  };

  var headerB64 = uint8ToBase64url(new TextEncoder().encode(JSON.stringify(header)));
  var payloadB64 = uint8ToBase64url(new TextEncoder().encode(JSON.stringify(payload)));
  var unsignedToken = headerB64 + '.' + payloadB64;

  // Import VAPID private key as PKCS8
  var privKeyRaw = base64urlToUint8(vapidPrivateKeyB64);
  var pkcs8Header = new Uint8Array([
    0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06,
    0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07, 0x04, 0x27, 0x30, 0x25, 0x02, 0x01,
    0x01, 0x04, 0x20
  ]);
  var pkcs8 = concatUint8(pkcs8Header, privKeyRaw);

  var signingKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  var sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingKey, new TextEncoder().encode(unsignedToken));

  // Convert DER signature to raw r||s (64 bytes)
  var sigBytes = new Uint8Array(sig);
  var rawSig;
  if (sigBytes.length === 64) {
    rawSig = sigBytes;
  } else {
    rawSig = derToRaw(sigBytes);
  }

  var sigB64 = uint8ToBase64url(rawSig);
  return unsignedToken + '.' + sigB64;
}

function derToRaw(der) {
  var idx = 2;
  if (der[0] !== 0x30) return der.slice(0, 64);
  if (der[1] > 0x80) idx = 3;

  if (der[idx] !== 0x02) return der.slice(0, 64);
  idx++;
  var rLen = der[idx]; idx++;
  var r = der.slice(idx, idx + rLen); idx += rLen;

  if (der[idx] !== 0x02) return der.slice(0, 64);
  idx++;
  var sLen = der[idx]; idx++;
  var s = der.slice(idx, idx + sLen);

  var rPad = new Uint8Array(32);
  var sPad = new Uint8Array(32);
  if (r.length <= 32) rPad.set(r, 32 - r.length);
  else rPad.set(r.slice(r.length - 32));
  if (s.length <= 32) sPad.set(s, 32 - s.length);
  else sPad.set(s.slice(s.length - 32));

  return concatUint8(rPad, sPad);
}

// Send a web push notification
async function sendPush(subscription, payload, env) {
  var encrypted = await encryptPayload(subscription, payload);

  var jwt = await createVapidJwt(subscription.endpoint, env.VAPID_SUBJECT || 'mailto:sc7@example.com', env.VAPID_PRIVATE_KEY);
  var vapidPub = env.VAPID_PUBLIC_KEY;

  var resp = await fetch(subscription.endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Encoding': 'aes128gcm',
      'TTL': '86400',
      'Authorization': 'vapid t=' + jwt + ', k=' + vapidPub
    },
    body: encrypted.body
  });

  return resp;
}

// ═══════════════════════════════════
// VRChat API helpers
// ═══════════════════════════════════

var VRC_API = 'https://api.vrchat.cloud/api/1';

async function vrcFetch(path, authCookie) {
  try {
    var resp = await fetch(VRC_API + path, {
      headers: {
        'User-Agent': 'SC7-PushWorker/1.0 puro@sc7.app',
        'Cookie': 'auth=' + authCookie
      }
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch (e) {
    return null;
  }
}

async function getFriends(authCookie) {
  var online = await vrcFetch('/auth/user/friends?offline=false&n=100', authCookie);
  return online || [];
}

// ═══════════════════════════════════
// Change detection (mirrors client detectChanges)
// ═══════════════════════════════════

function detectChanges(prev, current) {
  var changes = [];
  var prevMap = {};
  if (prev && prev.length) {
    for (var i = 0; i < prev.length; i++) {
      prevMap[prev[i].id] = prev[i];
    }
  }
  var curMap = {};
  for (var i = 0; i < current.length; i++) {
    var f = current[i];
    curMap[f.id] = f;
    var old = prevMap[f.id];

    if (!old) {
      changes.push({ friendId: f.id, name: f.displayName || f.username || f.id, type: 'online', detail: 'came online' });
      continue;
    }

    if (old.status !== f.status) {
      changes.push({ friendId: f.id, name: f.displayName || f.username || f.id, type: 'status', detail: (old.status || '?') + ' → ' + (f.status || '?') });
    }
    if (old.statusDescription !== f.statusDescription) {
      changes.push({ friendId: f.id, name: f.displayName || f.username || f.id, type: 'statusmsg', detail: f.statusDescription || '(cleared)' });
    }
    if (old.currentAvatarImageUrl !== f.currentAvatarImageUrl) {
      changes.push({ friendId: f.id, name: f.displayName || f.username || f.id, type: 'avatar', detail: 'changed avatar' });
    }
    if (old.platform !== f.platform) {
      changes.push({ friendId: f.id, name: f.displayName || f.username || f.id, type: 'platform', detail: (old.platform || '?') + ' → ' + (f.platform || '?') });
    }
    if ((old.bio || '') !== (f.bio || '')) {
      changes.push({ friendId: f.id, name: f.displayName || f.username || f.id, type: 'bio', detail: 'updated bio' });
    }
    if (old.displayName !== f.displayName) {
      changes.push({ friendId: f.id, name: f.displayName || f.username || f.id, type: 'namechange', detail: (old.displayName || '?') + ' → ' + (f.displayName || '?') });
    }
    if (old.currentAvatarThumbnailImageUrl !== f.currentAvatarThumbnailImageUrl) {
      changes.push({ friendId: f.id, name: f.displayName || f.username || f.id, type: 'profilepic', detail: 'changed profile pic' });
    }
    if (old.userIcon !== f.userIcon) {
      changes.push({ friendId: f.id, name: f.displayName || f.username || f.id, type: 'usericon', detail: 'changed user icon' });
    }
    if (JSON.stringify(old.bioLinks || []) !== JSON.stringify(f.bioLinks || [])) {
      changes.push({ friendId: f.id, name: f.displayName || f.username || f.id, type: 'biolinks', detail: 'updated bio links' });
    }
    if (old.state !== f.state) {
      changes.push({ friendId: f.id, name: f.displayName || f.username || f.id, type: 'statechange', detail: (old.state || '?') + ' → ' + (f.state || '?') });
    }
    if (old.location !== f.location && f.location && f.location !== 'offline' && f.location !== 'private') {
      changes.push({ friendId: f.id, name: f.displayName || f.username || f.id, type: 'instancechange', detail: 'moved to ' + (f.location || 'unknown') });
    }
    if (old.travelingToLocation !== f.travelingToLocation && f.travelingToLocation) {
      changes.push({ friendId: f.id, name: f.displayName || f.username || f.id, type: 'traveling', detail: 'traveling to ' + f.travelingToLocation });
    }
  }

  // Check for friends who went offline
  if (prev && prev.length) {
    for (var i = 0; i < prev.length; i++) {
      if (!curMap[prev[i].id]) {
        changes.push({ friendId: prev[i].id, name: prev[i].displayName || prev[i].username || prev[i].id, type: 'offline', detail: 'went offline' });
      }
    }
  }

  return changes;
}

// ═══════════════════════════════════
// KV Storage helpers
// ═══════════════════════════════════

function hashUser(endpoint) {
  var hash = 0;
  for (var i = 0; i < endpoint.length; i++) {
    var c = endpoint.charCodeAt(i);
    hash = ((hash << 5) - hash) + c;
    hash = hash & hash;
  }
  return 'u' + Math.abs(hash).toString(36);
}

// ═══════════════════════════════════
// API Routes
// ═══════════════════════════════════

async function handleSubscribe(request, env) {
  try {
    var body = await request.json();
    if (!body.subscription || !body.subscription.endpoint || !body.subscription.keys) {
      return new Response(JSON.stringify({ error: 'Missing subscription data' }), { status: 400, headers: corsHeaders() });
    }
    if (!body.authCookie) {
      return new Response(JSON.stringify({ error: 'Missing VRC auth cookie' }), { status: 400, headers: corsHeaders() });
    }

    var userKey = hashUser(body.subscription.endpoint);

    await env.SC7_PUSH.put('user:' + userKey, JSON.stringify({
      subscription: body.subscription,
      authCookie: body.authCookie,
      alertConfig: body.alertConfig || {},
      lastPoll: Date.now()
    }));

    return new Response(JSON.stringify({ ok: true, userKey: userKey }), { status: 200, headers: corsHeaders() });
  } catch (e) {
    return new Response(JSON.stringify({ error: e.message }), { status: 500, headers: corsHeaders() });
  }
}

async function handleUnsubscribe(request, env) {
  try {
    var body = await request.json();
    if (!body.endpoint) {
      return new Response(JSON.stringify({ error: 'Missing endpoint' }), { status: 400, headers: corsHeaders() });
    }
    var userKey = hashUser(body.endpoint);
    await env.SC7_PUSH.delete('user:' + userKey);
    await env.SC7_PUSH.delete('state:' + userKey);
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: corsHeaders() });
  } catch (e) {
    return new Response(JSON.stringify({ error: e.message }), { status: 500, headers: corsHeaders() });
  }
}

async function handleUpdateConfig(request, env) {
  try {
    var body = await request.json();
    if (!body.endpoint || !body.alertConfig) {
      return new Response(JSON.stringify({ error: 'Missing endpoint or alertConfig' }), { status: 400, headers: corsHeaders() });
    }
    var userKey = hashUser(body.endpoint);
    var userData = await env.SC7_PUSH.get('user:' + userKey);
    if (!userData) {
      return new Response(JSON.stringify({ error: 'Not subscribed' }), { status: 404, headers: corsHeaders() });
    }
    var data = JSON.parse(userData);
    data.alertConfig = body.alertConfig;
    await env.SC7_PUSH.put('user:' + userKey, JSON.stringify(data));
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: corsHeaders() });
  } catch (e) {
    return new Response(JSON.stringify({ error: e.message }), { status: 500, headers: corsHeaders() });
  }
}

async function handleUpdateAuth(request, env) {
  try {
    var body = await request.json();
    if (!body.endpoint || !body.authCookie) {
      return new Response(JSON.stringify({ error: 'Missing endpoint or authCookie' }), { status: 400, headers: corsHeaders() });
    }
    var userKey = hashUser(body.endpoint);
    var userData = await env.SC7_PUSH.get('user:' + userKey);
    if (!userData) {
      return new Response(JSON.stringify({ error: 'Not subscribed' }), { status: 404, headers: corsHeaders() });
    }
    var data = JSON.parse(userData);
    data.authCookie = body.authCookie;
    await env.SC7_PUSH.put('user:' + userKey, JSON.stringify(data));
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: corsHeaders() });
  } catch (e) {
    return new Response(JSON.stringify({ error: e.message }), { status: 500, headers: corsHeaders() });
  }
}

function corsHeaders() {
  return {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type'
  };
}

// ═══════════════════════════════════
// Cron handler — poll VRChat for all subscribers
// ═══════════════════════════════════

async function handleCron(env) {
  var list = await env.SC7_PUSH.list({ prefix: 'user:' });
  var keys = list.keys || [];

  for (var i = 0; i < keys.length; i++) {
    try {
      var userData = await env.SC7_PUSH.get(keys[i].name);
      if (!userData) continue;
      var data = JSON.parse(userData);

      if (!data.authCookie || !data.subscription) continue;

      var friends = await getFriends(data.authCookie);
      if (!friends || !friends.length) continue;

      var prevData = await env.SC7_PUSH.get('state:' + keys[i].name.replace('user:', ''));
      var prev = null;
      try { prev = prevData ? JSON.parse(prevData) : null; } catch (e) {}

      if (prev) {
        var changes = detectChanges(prev, friends);
        var alertConfig = data.alertConfig || {};

        for (var j = 0; j < changes.length; j++) {
          var c = changes[j];
          var friendCfg = alertConfig[c.friendId];
          if (!friendCfg) continue;
          if (!friendCfg.all && !friendCfg[c.type]) continue;

          try {
            var payload = {
              title: 'SC7 — ' + c.name,
              body: c.detail || c.type,
              tag: 'sc7-' + c.friendId + '-' + c.type,
              friendId: c.friendId,
              type: c.type,
              url: 'https://contraband999.github.io/SC7/'
            };
            var resp = await sendPush(data.subscription, payload, env);

            if (resp.status === 410) {
              await env.SC7_PUSH.delete(keys[i].name);
              await env.SC7_PUSH.delete('state:' + keys[i].name.replace('user:', ''));
              break;
            }
          } catch (pushErr) {
            // Push failed, continue
          }
        }
      }

      await env.SC7_PUSH.put('state:' + keys[i].name.replace('user:', ''), JSON.stringify(friends));

      data.lastPoll = Date.now();
      await env.SC7_PUSH.put(keys[i].name, JSON.stringify(data));

    } catch (userErr) {
      // Skip this user on error
    }
  }
}

// ═══════════════════════════════════
// Worker entry
// ═══════════════════════════════════

export default {
  async fetch(request, env) {
    var url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    if (url.pathname === '/subscribe' && request.method === 'POST') {
      return handleSubscribe(request, env);
    }
    if (url.pathname === '/unsubscribe' && request.method === 'POST') {
      return handleUnsubscribe(request, env);
    }
    if (url.pathname === '/update-config' && request.method === 'POST') {
      return handleUpdateConfig(request, env);
    }
    if (url.pathname === '/update-auth' && request.method === 'POST') {
      return handleUpdateAuth(request, env);
    }
    if (url.pathname === '/status') {
      return new Response(JSON.stringify({ ok: true, version: '1.0.0' }), { headers: corsHeaders() });
    }

    return new Response('SC7 Push Worker v1.0.0', { status: 200, headers: { 'Content-Type': 'text/plain' } });
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(handleCron(env));
  }
};
