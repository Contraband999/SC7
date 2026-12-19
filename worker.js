// SC7 VRChat Proxy Worker — v1.1.0
// Cloudflare Worker that proxies VRChat API calls to handle CORS, and (new in
// 1.1.0) runs a scheduled background job that keeps watching each opted-in
// person's own friends list and logging detailed activity even after they
// close the SC7 tab.
//
// BACKGROUND POLLING SETUP (all manual, one-time):
//   1. Firebase Console → Authentication → Users → Add user. Create ONE
//      dedicated account for this server job (any email/password you choose
//      — nobody signs in with it except this Worker). Copy its UID.
//   2. Firebase Console → Realtime Database → Rules → update to grant that
//      UID read/write across sc7/activity/* and sc7/sessions/* (see the
//      ruleset note left for index.html's FIREBASE_API_KEY section).
//   3. Cloudflare dashboard → this Worker → Settings → Variables → add
//      THREE encrypted secrets:
//        FIREBASE_API_KEY        (same Web API Key used in index.html)
//        FIREBASE_SERVER_EMAIL   (the email from step 1)
//        FIREBASE_SERVER_PASSWORD (the password from step 1)
//   4. Cloudflare dashboard → this Worker → Settings → Triggers → Cron
//      Triggers → add one, e.g. "*/5 * * * *" (every 5 minutes).
// Until all of that is set up, the scheduled() handler below simply no-ops
// if the secrets are missing — nothing breaks in the meantime.
//
// Deploy at: dash.cloudflare.com → Workers & Pages → Create Worker
// Bind to a route, then set SC7_WORKER_URL in index.html to match.

const SC7_VERSION = '1.2.0';
const VRC_BASE = 'https://api.vrchat.cloud/api/1';
const USER_AGENT = 'SC7-ActivityLogger/1.0.0 (VRChat Activity Tracker; github.com/contraband999/SC7)';
const FIREBASE_BASE = 'https://device-scan-8898e-default-rtdb.firebaseio.com'; // must match FIREBASE_BASE in index.html
const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-VRC-Cookie',
  'Access-Control-Expose-Headers': 'X-VRC-Set-Cookie, X-VRC-Retry-After',
  'Access-Control-Max-Age': '86400',
};

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runBackgroundPoll(env));
  },

  async fetch(request, env, ctx) {
    // Handle CORS preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: CORS_HEADERS });
    }

    const url = new URL(request.url);

    // Health check
    if (url.pathname === '/health') {
      return jsonResp({ ok: true, version: SC7_VERSION });
    }

    // [v1.1.1] Discord webhook proxy — avoids CORS
    if (url.pathname === '/discord') {
      if (request.method !== 'POST') {
        return jsonResp({ error: 'POST only' }, 405);
      }
      try {
        const body = await request.json();
        if (!body.webhookUrl || !body.payload) {
          return jsonResp({ error: 'Missing webhookUrl or payload' }, 400);
        }
        // Validate it's actually a Discord webhook URL
        if (!body.webhookUrl.startsWith('https://discord.com/api/webhooks/') &&
            !body.webhookUrl.startsWith('https://discordapp.com/api/webhooks/')) {
          return jsonResp({ error: 'Invalid webhook URL' }, 400);
        }
        const dcResp = await fetch(body.webhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body.payload),
        });
        return jsonResp({ ok: dcResp.ok, status: dcResp.status });
      } catch (e) {
        return jsonResp({ error: 'Discord proxy failed: ' + e.message }, 500);
      }
    }

    // [v1.7.4] Background session sync — cookie stored server-side only
    if (url.pathname === '/bg-session') {
      if (request.method === 'PUT') {
        try {
          const body = await request.json();
          if (!body.vrcUserId) return jsonResp({ error: 'Missing vrcUserId' }, 400);
          const idToken = await serverSignIn(env);
          await fbPut('sc7/sessions/' + body.uid, idToken, {
            vrcCookie: body.vrcCookie || '',
            vrcUserId: body.vrcUserId,
            savedAt: new Date().toISOString()
          });
          return jsonResp({ ok: true });
        } catch (e) {
          return jsonResp({ error: 'Session sync failed: ' + e.message }, 500);
        }
      }
      if (request.method === 'DELETE') {
        try {
          const body = await request.json().catch(function(){ return {}; });
          if (!body.uid) return jsonResp({ error: 'Missing uid' }, 400);
          const idToken = await serverSignIn(env);
          await fbDelete('sc7/sessions/' + body.uid, idToken);
          return jsonResp({ ok: true });
        } catch (e) {
          return jsonResp({ error: 'Session clear failed: ' + e.message }, 500);
        }
      }
      return jsonResp({ error: 'PUT or DELETE only' }, 405);
    }

    // [v1.2.1] Get stored sessions (operator only — requires op code header)
    if (url.pathname === '/sessions' && request.method === 'GET') {
      try {
        const opCode = env.OP_CODE || '';
        const reqCode = request.headers.get('X-Op-Code') || '';
        if (!opCode || reqCode !== opCode) return jsonResp({ error: 'Unauthorized' }, 403);
        const idToken = await serverSignIn(env);
        const data = await fbGet('sc7/sessions', idToken);
        return jsonResp(data || {});
      } catch (e) {
        return jsonResp({ error: 'Failed to fetch sessions: ' + e.message }, 500);
      }
    }

    // [v1.7.4] Operator code verification — checked server-side
    if (url.pathname === '/verify-op') {
      if (request.method !== 'POST') return jsonResp({ error: 'POST only' }, 405);
      try {
        const body = await request.json();
        const opCode = env.OP_CODE || '';
        if (!opCode) return jsonResp({ error: 'Operator code not configured' }, 500);
        return jsonResp({ valid: body.code === opCode });
      } catch (e) {
        return jsonResp({ error: 'Verification failed' }, 500);
      }
    }

    // All VRC proxy calls go through /vrc/*
    if (!url.pathname.startsWith('/vrc/')) {
      return jsonResp({ error: 'Unknown route' }, 404);
    }

    const vrcPath = url.pathname.slice(4); // strip /vrc → keep leading slash: /vrc/auth/user → /auth/user
    const vrcUrl = VRC_BASE + vrcPath + (url.search || '');

    // Build forwarded headers
    const fwdHeaders = new Headers();
    fwdHeaders.set('User-Agent', USER_AGENT);
    fwdHeaders.set('Accept', 'application/json');
    fwdHeaders.set('Content-Type', 'application/json');

    // Forward Authorization header (Basic auth for login)
    const authHeader = request.headers.get('Authorization');
    if (authHeader) fwdHeaders.set('Authorization', authHeader);

    // Forward cookie from X-VRC-Cookie header (sent by client after login)
    const vrcCookie = request.headers.get('X-VRC-Cookie');
    if (vrcCookie) fwdHeaders.set('Cookie', vrcCookie);

    // Forward request body for POST calls
    let body = null;
    if (['POST', 'PUT'].includes(request.method)) {
      body = await request.text();
    }

    let vrcResp;
    try {
      vrcResp = await fetch(vrcUrl, {
        method: request.method,
        headers: fwdHeaders,
        body: body || undefined,
      });
    } catch (e) {
      return jsonResp({ error: 'VRC API unreachable', detail: e.message }, 502);
    }

    // Extract Set-Cookie from VRC response (auth cookie on login)
    const setCookie = vrcResp.headers.get('Set-Cookie');
    const respBody = await vrcResp.text();

    const respHeaders = {
      ...CORS_HEADERS,
      'Content-Type': 'application/json',
    };

    // Pass the cookie string back to the client so they can store and reuse it
    if (setCookie) {
      respHeaders['X-VRC-Set-Cookie'] = setCookie;
    }

    // Pass VRChat's rate-limit reset time back so the client can tell the user
    // how long the block lasts and when to come back.
    const retryAfter = vrcResp.headers.get('Retry-After');
    if (retryAfter) {
      respHeaders['X-VRC-Retry-After'] = retryAfter;
    }

    return new Response(respBody, {
      status: vrcResp.status,
      headers: respHeaders,
    });
  },
};

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { ...CORS_HEADERS, 'Content-Type': 'application/json' },
  });
}

// ══════════════════════════════════════════════════════════════════════
// BACKGROUND POLLING (scheduled, runs with no browser tab open anywhere)
// ══════════════════════════════════════════════════════════════════════

async function serverSignIn(env) {
  const r = await fetch(
    'https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + env.FIREBASE_API_KEY,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: env.FIREBASE_SERVER_EMAIL,
        password: env.FIREBASE_SERVER_PASSWORD,
        returnSecureToken: true,
      }),
    }
  );
  const d = await r.json();
  if (!d.idToken) throw new Error('server sign-in failed: ' + JSON.stringify(d));
  return d.idToken;
}

async function fbGet(path, idToken) {
  const r = await fetch(FIREBASE_BASE + '/' + path + '.json?auth=' + idToken);
  if (!r.ok) return null;
  return r.json();
}

async function fbPut(path, idToken, body) {
  return fetch(FIREBASE_BASE + '/' + path + '.json?auth=' + idToken, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

async function fbDelete(path, idToken) {
  return fetch(FIREBASE_BASE + '/' + path + '.json?auth=' + idToken, { method: 'DELETE' });
}

function vrcHeaders(cookie) {
  return { 'User-Agent': USER_AGENT, Accept: 'application/json', Cookie: cookie };
}

async function fetchFriendsPage(cookie, offline, offset) {
  const r = await fetch(
    VRC_BASE + '/auth/user/friends?n=100&offset=' + offset + (offline ? '&offline=true' : ''),
    { headers: vrcHeaders(cookie) }
  );
  if (r.status !== 200) return { friends: [], status: r.status };
  const data = await r.json();
  if (!Array.isArray(data)) return { friends: [], status: r.status };
  if (data.length === 100) {
    const more = await fetchFriendsPage(cookie, offline, offset + 100);
    return { friends: data.concat(more.friends), status: r.status };
  }
  return { friends: data, status: r.status };
}

async function fetchAllFriends(cookie) {
  const [onlineRes, offlineRes] = await Promise.all([
    fetchFriendsPage(cookie, false, 0),
    fetchFriendsPage(cookie, true, 0),
  ]);
  return { friends: onlineRes.friends.concat(offlineRes.friends), status: onlineRes.status };
}

// Same location format as index.html's parseLocation — kept in sync by hand.
function parseLocation(loc) {
  if (!loc || loc === 'offline' || loc === 'private' || loc === 'traveling') {
    return { special: loc || 'offline' };
  }
  const parts = loc.split('~');
  const head = parts[0].split(':');
  const worldId = head[0];
  const instanceId = head[1] || '';
  const tags = {};
  for (let i = 1; i < parts.length; i++) {
    const m = parts[i].match(/^([a-zA-Z]+)(?:\(([^)]*)\))?$/);
    if (m) tags[m[1]] = m[2] !== undefined ? m[2] : true;
  }
  let type = 'public';
  if (tags.group) type = 'group';
  else if (tags.private) type = 'invite';
  else if (tags.hidden) type = 'friends';
  return { worldId, instanceId, type, groupId: tags.group || null, region: tags.region || null, raw: loc };
}

async function resolveWorldName(worldId, cookie, cache) {
  if (!worldId) return '';
  if (cache.world[worldId]) return cache.world[worldId];
  try {
    const r = await fetch(VRC_BASE + '/worlds/' + encodeURIComponent(worldId), { headers: vrcHeaders(cookie) });
    const d = await r.json();
    const name = r.status === 200 && d && d.name ? d.name : worldId;
    cache.world[worldId] = name;
    return name;
  } catch (e) {
    return worldId;
  }
}

async function resolveGroupName(groupId, cookie, cache) {
  if (!groupId) return '';
  if (cache.group[groupId]) return cache.group[groupId];
  try {
    const r = await fetch(VRC_BASE + '/groups/' + encodeURIComponent(groupId), { headers: vrcHeaders(cookie) });
    const d = await r.json();
    const name = r.status === 200 && d && d.name ? d.name : groupId;
    cache.group[groupId] = name;
    return name;
  } catch (e) {
    return groupId;
  }
}

async function resolveLocation(loc, cookie, cache) {
  const p = parseLocation(loc);
  if (p.special) {
    const labelMap = { offline: 'Offline', private: 'Private instance (hidden)', traveling: 'Traveling between worlds' };
    return { special: p.special, label: labelMap[p.special] || p.special };
  }
  const worldName = await resolveWorldName(p.worldId, cookie, cache);
  const typeLabel = { public: 'Public', friends: 'Friends+', invite: 'Invite', group: 'Group' }[p.type] || p.type;
  const groupName = p.groupId ? await resolveGroupName(p.groupId, cookie, cache) : null;
  const label = worldName + ' #' + (p.instanceId || '?') + ' (' + typeLabel + (groupName ? ': ' + groupName : '') + ')';
  return { label, worldName, worldId: p.worldId, instanceId: p.instanceId, type: p.type, groupName, groupId: p.groupId, raw: loc };
}

function isOnline(f) {
  return !!(f.location && f.location !== 'offline') || f.status === 'online' || f.state === 'online';
}

function companionsAt(friends, loc, excludeId) {
  if (!loc || loc === 'offline' || loc === 'private' || loc === 'traveling') return [];
  return friends
    .filter((f) => f.id !== excludeId && f.location === loc)
    .map((f) => ({ id: f.id, name: f.displayName || f.username || f.id }));
}

// Polls one person's own friends list on their behalf (their saved live
// session cookie), diffs it against the last snapshot, and writes any new
// detailed events to their private activity node.
async function pollOneUser(uid, session, idToken, cache) {
  const cookie = session.vrcCookie;
  if (!cookie) return;

  const { friends, status } = await fetchAllFriends(cookie);
  if (status === 401) {
    // Session is dead (signed out, or VRChat expired it) — stop wasting calls on it.
    await fbDelete('sc7/sessions/' + uid, idToken);
    return;
  }
  if (status !== 200) return; // transient error (429, 5xx) — just try again next run

  const presenceKey = 'sc7/activity/' + uid + '/_presence';
  const prevAll = (await fbGet(presenceKey, idToken)) || {};
  const nextAll = {};
  const writes = [];

  for (const f of friends) {
    const prev = prevAll[f.id];
    const nowOnline = isOnline(f);
    const loc = f.location || '';
    const st = f.status || '';
    const ts = new Date().toISOString();

    if (!prev) {
      const resolved = await resolveLocation(loc, cookie, cache);
      nextAll[f.id] = { online: nowOnline, location: loc, status: st, resolved };
      continue;
    }

    function logEntry(entry) {
      const key = ts.replace(/[.:#$/\[\]]/g, '_');
      writes.push(fbPut('sc7/activity/' + uid + '/' + f.id + '/' + key, idToken, entry));
    }

    if (prev.status !== st && st) {
      logEntry({ icon: '>', type: 'status', text: 'Status changed: ' + (prev.status || '?') + ' → ' + st, statusOld: prev.status || null, statusNew: st, ts });
    }

    if (prev.online !== nowOnline) {
      if (nowOnline) {
        logEntry({ icon: '+', type: 'online', text: 'Came online', ts });
      } else {
        if (prev.resolved && !prev.resolved.special) {
          logEntry({
            icon: '-', type: 'leave', text: 'Left ' + prev.resolved.label + ' (went offline)',
            world: { id: prev.resolved.worldId, name: prev.resolved.worldName },
            instanceId: prev.resolved.instanceId, instanceType: prev.resolved.type,
            group: prev.resolved.groupId ? { id: prev.resolved.groupId, name: prev.resolved.groupName } : null, ts,
          });
        } else {
          logEntry({ icon: '-', type: 'offline', text: 'Went offline', ts });
        }
      }
      nextAll[f.id] = { online: nowOnline, location: loc, status: st, resolved: nowOnline ? prev.resolved : { special: 'offline' } };
      continue;
    }

    if (nowOnline && prev.location !== loc) {
      const resolved = await resolveLocation(loc, cookie, cache);
      if (prev.resolved && !prev.resolved.special) {
        logEntry({
          icon: '-', type: 'leave', text: 'Left ' + prev.resolved.label,
          world: { id: prev.resolved.worldId, name: prev.resolved.worldName },
          instanceId: prev.resolved.instanceId, instanceType: prev.resolved.type,
          group: prev.resolved.groupId ? { id: prev.resolved.groupId, name: prev.resolved.groupName } : null, ts,
        });
      }
      if (!resolved.special) {
        const mates = companionsAt(friends, loc, f.id);
        const withTxt = mates.length ? ' — with ' + mates.map((m) => m.name).join(', ') : '';
        logEntry({
          icon: '~', type: 'join', text: 'Joined ' + resolved.label + withTxt,
          sub: mates.length ? 'With: ' + mates.map((m) => m.name).join(', ') : null,
          world: { id: resolved.worldId, name: resolved.worldName },
          instanceId: resolved.instanceId, instanceType: resolved.type,
          group: resolved.groupId ? { id: resolved.groupId, name: resolved.groupName } : null,
          companions: mates, ts,
        });
      } else {
        logEntry({ icon: '~', type: 'join', text: resolved.label, ts });
      }
      nextAll[f.id] = { online: nowOnline, location: loc, status: st, resolved };
      continue;
    }

    nextAll[f.id] = { online: nowOnline, location: loc, status: st, resolved: prev.resolved };
  }

  writes.push(fbPut(presenceKey, idToken, nextAll));
  await Promise.all(writes.map((p) => p.catch(() => {})));
}

async function runBackgroundPoll(env) {
  if (!env.FIREBASE_API_KEY || !env.FIREBASE_SERVER_EMAIL || !env.FIREBASE_SERVER_PASSWORD) {
    return; // background polling isn't set up yet — no-op, nothing breaks
  }
  let idToken;
  try {
    idToken = await serverSignIn(env);
  } catch (e) {
    return;
  }
  const sessions = (await fbGet('sc7/sessions', idToken)) || {};
  const cache = { world: {}, group: {} };
  const uids = Object.keys(sessions);
  for (const uid of uids) {
    try {
      await pollOneUser(uid, sessions[uid], idToken, cache);
    } catch (e) {
      // one person's session failing shouldn't stop the rest
    }
  }
}
