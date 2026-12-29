// SC7 Discord Bot Worker — v2.4.2
// Cloudflare Worker that handles Discord slash commands for SC7.
// Mirrors all SC7 web app controls via Discord interactions.
//
// SETUP:
//   1. Create a Discord Application at discord.com/developers/applications
//   2. Cloudflare dashboard → this Worker → Settings → Variables → add secrets:
//        DISCORD_APP_ID        (Application ID from Discord)
//        DISCORD_PUBLIC_KEY    (Public Key from Discord)
//        DISCORD_BOT_TOKEN     (Bot token from Discord)
//        DISCORD_GUILD_ID      (home server ID — gates bot access to members)
//        OP_CODE               (operator access code for admin commands; keep this secret)
//      (FIREBASE_URL is not required — the DB URL is a constant in this file.)
//   3. Users link their VRChat account with /login in Discord
//   4. Set the Worker URL as the Interactions Endpoint URL in Discord app settings
//   5. Run the /register-commands route once to register slash commands
//
// CHANGELOG:
//   v2.4.2 — Ease-of-use pass: tap-don't-type. New /menu dashboard with buttons (Online, Friends,
//            Activity, Account, Refresh, How-to) + a friend picker dropdown (from snapshot) so users
//            can view a friend without typing. Buttons handled as MESSAGE_COMPONENT interactions mapped
//            to the same command handlers. /online and /friends now carry "Copy list" / "Refresh" /
//            "Full view" buttons. The "Not Linked" error shows a "How to link" button. /help now points
//            to /menu and /howto first.
//   v2.4.1 — Added /refresh: deletes the bot's own past messages in the DM (best-effort, respects
//            Discord rate limits) and shows the current version. Can't remove user messages or
//            ephemeral replies — Discord API limitation.
//            Added friend-name autocomplete on /friend and /world (suggests the user's friends from
//            their cached snapshot; freeform typing still works).
//            Added a `copy` option to /online and /friends → plain code-block list of names, one per
//            line, for easy copy-paste.
//   v2.4.0 — Reliability pass: defer ALL commands (fixes Discord "did not respond" 3s timeouts on
//            friend/world/analytics calls); fix followUp so deferred success replies actually send;
//            persist operator sessions in Firebase (sc7/discord-ops) so /oplogin survives isolate resets;
//            /activity now reads sc7/logs correctly (nested friendId/key); /logs reads sc7/creds access log;
//            codes + bans aligned to web-app schema (per-key writes, bans keyed by username w/ active:true —
//            so bot bans are actually enforced on the site); 2FA verify requires verified===true and keeps
//            the twoFactorAuth cookie so re-auth skips 2FA.
//   v2.3.1 — Fix cookie extraction (extractAuthCookie for proper auth= parsing), deferred responses for login/verify/relogin, debug logging
//   v2.3.0 — Bot now writes activity events to sc7/logs/{friendId}/ for web app calendar compatibility
//   v2.2.2 — Fix: pending 2FA stored at sc7/pending2fa/ (saveVrcCreds was overwriting it)
//   v2.2.1 — Persist pending 2FA state in Firebase (survives worker restarts/deploys)
//   v2.2.0 — New location verification: /relogin command to retry after confirming VRChat email,
//            smart error detection for "new location" and "too many logins" with clear guidance
//   v2.1.1 — Version bump
//   v2.1.0 — Detailed logging: platform, trust, bio, status text, platform changes, previous locations
//   v2.0.0 — 24/7 activity logging: Cron polls friends every 5 min, logs to Firebase, API for calendar
//   v1.5.0 — VRChat 2FA support: /verify command for email/TOTP verification after /login
//   v1.4.0 — Server-gated access: only members of the home server can use the bot
//   v1.3.0 — DM-only mode: all commands except /help require DMs
//   v1.2.0 — Ephemeral login/logout, /help, /whoami, rate limiting,
//             timeouts, embed footers, improved analytics with world names
//   v1.1.0 — Per-user VRChat login system
//   v1.0.0 — Initial release

const BOT_VERSION = '2.4.2';
const VRC_BASE = 'https://api.vrchat.cloud/api/1';
const USER_AGENT = 'SC7-DiscordBot/2.4.2 (VRChat Activity Tracker; github.com/contraband999/SC7)';
const FIREBASE_BASE = 'https://device-scan-8898e-default-rtdb.firebaseio.com';
const VRC_TIMEOUT = 10000; // 10s timeout for VRC API calls
const RATE_LIMIT_MS = 3000; // 3s cooldown between commands per user

// UTF-8 safe Base64 encode (btoa only handles Latin1)
function b64Encode(str) {
  return btoa(String.fromCharCode(...new TextEncoder().encode(str)));
}

// Discord interaction types
const PING = 1;
const APPLICATION_COMMAND = 2;
const MESSAGE_COMPONENT = 3; // button clicks & select menus
const APPLICATION_COMMAND_AUTOCOMPLETE = 4;

// Message component types
const COMPONENT_ACTION_ROW = 1;
const COMPONENT_BUTTON = 2;
const COMPONENT_STRING_SELECT = 3;
const BUTTON_PRIMARY = 1;
const BUTTON_SECONDARY = 2;
const BUTTON_SUCCESS = 3;

// Discord response types
const PONG = 1;
const CHANNEL_MESSAGE = 4;
const DEFERRED_CHANNEL_MESSAGE = 5;
const AUTOCOMPLETE_RESULT = 8;

// Ephemeral flag — message only visible to the invoking user
const EPHEMERAL = 64;

// ── Slash command definitions ──
const COMMANDS = [
  {
    name: 'help',
    description: 'Show all available bot commands',
  },
  {
    name: 'howto',
    description: 'Detailed guide — learn what every command does and how to use them',
  },
  {
    name: 'menu',
    description: 'Open a tap-to-use menu — buttons for everything, no typing needed',
  },
  {
    name: 'login',
    description: 'Link your VRChat account to use the bot (use in DMs for privacy!)',
    options: [
      { name: 'username', description: 'Your VRChat username', type: 3, required: true },
      { name: 'password', description: 'Your VRChat password', type: 3, required: true },
    ],
  },
  {
    name: 'logout',
    description: 'Unlink your VRChat account from the bot',
  },
  {
    name: 'whoami',
    description: 'Check which VRChat account is linked to your Discord',
  },
  {
    name: 'verify',
    description: 'Enter your VRChat email verification code after /login',
    options: [{ name: 'code', description: 'The 6-digit code from your email', type: 3, required: true }],
  },
  {
    name: 'relogin',
    description: 'Retry login after confirming the VRChat "new location" email',
  },
  {
    name: 'session',
    description: 'Link using your VRChat auth cookie (bypass login if blocked)',
    options: [{ name: 'cookie', description: 'Your auth cookie value from vrchat.com', type: 3, required: true }],
  },
  {
    name: 'online',
    description: 'Show which VRChat friends are currently online',
    options: [{ name: 'copy', description: 'Plain copy-paste list of names only', type: 5, required: false }],
  },
  {
    name: 'friends',
    description: 'Show all VRChat friends with their current status',
    options: [{ name: 'copy', description: 'Plain copy-paste list of names only', type: 5, required: false }],
  },
  {
    name: 'friend',
    description: 'Get detailed info about a specific friend',
    options: [{ name: 'name', description: 'Pick a friend (or type a name)', type: 3, required: true, autocomplete: true }],
  },
  {
    name: 'world',
    description: 'See what world a friend is in',
    options: [{ name: 'name', description: 'Pick a friend (or type a name)', type: 3, required: true, autocomplete: true }],
  },
  {
    name: 'activity',
    description: 'Show recent friend activity (joins, leaves, status changes)',
    options: [{ name: 'count', description: 'Number of events to show (default 10)', type: 4, required: false }],
  },
  {
    name: 'analytics',
    description: 'World visit analytics and trends',
  },
  {
    name: 'codes',
    description: 'List all SC7 dev access codes',
  },
  {
    name: 'addcode',
    description: 'Add a new dev access code',
    options: [
      { name: 'code', description: 'The access code', type: 3, required: true },
      { name: 'nickname', description: 'Nickname for this code', type: 3, required: true },
    ],
  },
  {
    name: 'removecode',
    description: 'Remove a dev access code',
    options: [{ name: 'code', description: 'The code to remove', type: 3, required: true }],
  },
  {
    name: 'bans',
    description: 'List all banned devices/users',
  },
  {
    name: 'ban',
    description: 'Ban a VRChat user from SC7 (blocks them on the site)',
    options: [
      { name: 'username', description: 'VRChat display name to ban', type: 3, required: true },
      { name: 'reason', description: 'Reason for the ban', type: 3, required: false },
    ],
  },
  {
    name: 'unban',
    description: 'Unban a VRChat user',
    options: [{ name: 'username', description: 'VRChat display name to unban', type: 3, required: true }],
  },
  {
    name: 'logs',
    description: 'View recent SC7 operator/access logs',
    options: [{ name: 'count', description: 'Number of log entries (default 10)', type: 4, required: false }],
  },
  {
    name: 'sessions',
    description: 'Show active SC7 sessions',
  },
  {
    name: 'status',
    description: 'SC7 system status and bot info',
  },
  {
    name: 'refresh',
    description: "Clear the bot's messages in this DM and reload the current version",
  },
  {
    name: 'oplogin',
    description: 'Operator login — unlock admin commands',
    options: [{ name: 'code', description: 'Operator access code', type: 3, required: true }],
  },
  {
    name: 'oplogout',
    description: 'End your operator session',
  },
];

// ── Ed25519 signature verification ──
async function verifyDiscordSignature(request, publicKey) {
  const signature = request.headers.get('X-Signature-Ed25519');
  const timestamp = request.headers.get('X-Signature-Timestamp');
  if (!signature || !timestamp) return false;

  const body = await request.text();
  const key = await crypto.subtle.importKey(
    'raw',
    hexToUint8Array(publicKey),
    { name: 'Ed25519', namedCurve: 'Ed25519' },
    false,
    ['verify']
  );

  const verified = await crypto.subtle.verify(
    'Ed25519',
    key,
    hexToUint8Array(signature),
    new TextEncoder().encode(timestamp + body)
  );

  return { verified, body };
}

function hexToUint8Array(hex) {
  const arr = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    arr[i / 2] = parseInt(hex.substring(i, i + 2), 16);
  }
  return arr;
}

// ── Rate limiting (in-memory per user) ──
const _rateLimits = {};

function checkRateLimit(discordUserId) {
  if (!discordUserId) return true;
  const now = Date.now();
  const last = _rateLimits[discordUserId] || 0;
  if (now - last < RATE_LIMIT_MS) return false;
  _rateLimits[discordUserId] = now;
  return true;
}

// ── Fetch with timeout ──
async function fetchWithTimeout(url, options = {}, timeout = VRC_TIMEOUT) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);
  try {
    const resp = await fetch(url, { ...options, signal: controller.signal });
    clearTimeout(id);
    return resp;
  } catch (e) {
    clearTimeout(id);
    if (e.name === 'AbortError') throw new Error('Request timed out after ' + (timeout / 1000) + 's');
    throw e;
  }
}

// ── VRChat auth (per Discord user) ──
// In-memory session cache: { discordUserId: { cookie, expiry } }
const _vrcSessions = {};
const _opSessions = {}; // [v2.4.0] In-memory cache of operator sessions; authoritative copy is in Firebase sc7/discord-ops/{id}

// Extract the auth cookie from VRChat response headers
// Cloudflare Workers: headers.getSetCookie() returns array, headers.get('Set-Cookie') joins with ', '
function extractAuthCookie(response) {
  // Try getSetCookie first (array of individual Set-Cookie values)
  if (typeof response.headers.getSetCookie === 'function') {
    const cookies = response.headers.getSetCookie();
    for (const c of cookies) {
      const val = c.split(';')[0].trim();
      if (val.startsWith('auth=')) return val;
    }
    // No auth= found, return first cookie
    if (cookies.length > 0) return cookies[0].split(';')[0].trim();
  }
  // Fallback: headers.get (may be comma-joined)
  const raw = response.headers.get('Set-Cookie') || '';
  if (!raw) return '';
  // Look for auth= specifically
  const parts = raw.split(',');
  for (const part of parts) {
    const val = part.split(';')[0].trim();
    if (val.startsWith('auth=')) return val;
  }
  return raw.split(';')[0].trim();
}

// Collect every Set-Cookie name=value pair from a response, merged on top of an
// existing cookie string. Used after 2FA so we keep both auth= and twoFactorAuth=.
function mergeCookies(existing, response) {
  const jar = {};
  (existing || '').split(';').forEach((p) => {
    const kv = p.trim();
    if (!kv) return;
    const i = kv.indexOf('=');
    if (i > 0) jar[kv.slice(0, i)] = kv.slice(i + 1);
  });
  let setCookies = [];
  if (typeof response.headers.getSetCookie === 'function') {
    setCookies = response.headers.getSetCookie();
  } else {
    const raw = response.headers.get('Set-Cookie') || '';
    // Split on commas that precede a new "name=" (avoids splitting Expires=... dates)
    if (raw) setCookies = raw.split(/,(?=\s*[^;,=\s]+=)/);
  }
  for (const c of setCookies) {
    const first = (c || '').split(';')[0].trim();
    const i = first.indexOf('=');
    if (i > 0) jar[first.slice(0, i)] = first.slice(i + 1);
  }
  return Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
}

// Ban key matches the web app exactly: username.toLowerCase().replace(/[^a-z0-9_-]/g,'_')
function sanitizeBanKey(username) {
  return String(username).toLowerCase().replace(/[^a-z0-9_-]/g, '_');
}

// Pending 2FA stored at separate top-level path so saveVrcCreds can't overwrite it
async function savePending2FA(discordUserId, cookie, username) {
  const payload = { cookie, username, expiry: Date.now() + 600000 };
  const r = await fbPut('sc7/pending2fa/' + discordUserId, payload);
  // Verify the write succeeded by reading back
  const check = await fbGet('sc7/pending2fa/' + discordUserId);
  if (!check || !check.cookie) {
    console.log('WARNING: savePending2FA write failed for ' + discordUserId + ' — read-back returned: ' + JSON.stringify(check));
  } else {
    console.log('savePending2FA OK for ' + discordUserId + ' — cookie length: ' + check.cookie.length);
  }
}

async function getPending2FA(discordUserId) {
  const p = await fbGet('sc7/pending2fa/' + discordUserId);
  console.log('getPending2FA for ' + discordUserId + ': ' + (p ? 'found (cookie len=' + (p.cookie||'').length + ', expiry=' + p.expiry + ', now=' + Date.now() + ')' : 'null'));
  if (!p || !p.cookie || !p.expiry) return null;
  if (Date.now() > p.expiry) {
    console.log('getPending2FA: expired, clearing');
    await clearPending2FA(discordUserId);
    return null;
  }
  return p;
}

async function clearPending2FA(discordUserId) {
  await fbDelete('sc7/pending2fa/' + discordUserId);
}

// [v2.3.2] No passwords stored — only cookie + username for display
async function getVrcCreds(discordUserId) {
  const creds = await fbGet('sc7/discord-users/' + discordUserId);
  if (!creds || !creds.username) return null;
  return creds;
}

async function saveVrcCreds(discordUserId, username, password, authCookie) {
  // [v2.3.2] SECURITY: Never store password — only username + cookie
  const data = {
    username,
    linkedAt: new Date().toISOString(),
  };
  if (authCookie) data.authCookie = authCookie;
  await fbPut('sc7/discord-users/' + discordUserId, data);
}

async function saveVrcCookie(discordUserId, authCookie) {
  // Update just the cookie without overwriting other data
  await fbPut('sc7/discord-users/' + discordUserId + '/authCookie', authCookie);
}

async function deleteVrcCreds(discordUserId) {
  await fbDelete('sc7/discord-users/' + discordUserId);
  delete _vrcSessions[discordUserId];
}

async function vrcLogin(discordUserId) {
  // 1. Check in-memory cache first
  const cached = _vrcSessions[discordUserId];
  if (cached && Date.now() < cached.expiry) return cached.cookie;

  // 2. Get saved data from Firebase
  const creds = await getVrcCreds(discordUserId);
  if (!creds) throw new Error('You haven\'t linked your VRChat account yet. Use `/login` or `/session` first.');

  // 3. Try stored auth cookie first (avoids Basic auth entirely)
  if (creds.authCookie) {
    try {
      const r = await fetchWithTimeout(VRC_BASE + '/auth/user', {
        headers: { 'User-Agent': USER_AGENT, Accept: 'application/json', Cookie: creds.authCookie },
      });
      if (r.status === 200) {
        const data = await r.json();
        if (data.displayName && !data.requiresTwoFactorAuth) {
          _vrcSessions[discordUserId] = { cookie: creds.authCookie, expiry: Date.now() + 3600000 };
          return creds.authCookie;
        }
      }
    } catch (e) { /* cookie expired or invalid */ }
  }

  // 4. [v2.3.2] No password fallback — session expired, must re-login
  throw new Error('Your VRChat session has expired. Use `/login` or `/session` to re-authenticate.');
}

async function vrcFetch(path, cookie) {
  const r = await fetchWithTimeout(VRC_BASE + path, {
    headers: { 'User-Agent': USER_AGENT, Accept: 'application/json', Cookie: cookie },
  });
  return { data: await r.json(), status: r.status };
}

async function vrcFetchFriends(cookie, offline, offset = 0) {
  const { data, status } = await vrcFetch(
    '/auth/user/friends?n=100&offset=' + offset + (offline ? '&offline=true' : ''),
    cookie
  );
  if (status !== 200 || !Array.isArray(data)) return [];
  if (data.length === 100) {
    const more = await vrcFetchFriends(cookie, offline, offset + 100);
    return data.concat(more);
  }
  return data;
}

async function getAllFriends(cookie) {
  const [online, offline] = await Promise.all([
    vrcFetchFriends(cookie, false),
    vrcFetchFriends(cookie, true),
  ]);
  return online.concat(offline);
}

// ── Firebase helpers ──
async function fbGet(path) {
  const r = await fetchWithTimeout(FIREBASE_BASE + '/' + path + '.json', {}, 8000);
  if (!r.ok) return null;
  return r.json();
}

async function fbPut(path, body) {
  return fetchWithTimeout(FIREBASE_BASE + '/' + path + '.json', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  }, 8000);
}

async function fbDelete(path) {
  return fetchWithTimeout(FIREBASE_BASE + '/' + path + '.json', { method: 'DELETE' }, 8000);
}

// ── Discord embed helpers ──
function embed(title, desc, color = 0x9333ea, fields = []) {
  const e = {
    title,
    description: desc,
    color,
    timestamp: new Date().toISOString(),
    footer: { text: 'SC7 Bot v' + BOT_VERSION + ' • Made by Puro' },
  };
  if (fields.length) e.fields = fields;
  return e;
}

// ── Message component (button / select) builders ──
function button(label, customId, style = BUTTON_SECONDARY) {
  return { type: COMPONENT_BUTTON, style, label, custom_id: customId };
}
function actionRow(...components) {
  return { type: COMPONENT_ACTION_ROW, components };
}

function reply(content, embeds = [], flags = 0, components = []) {
  const data = {};
  if (content) data.content = content;
  if (embeds.length) data.embeds = embeds;
  if (flags) data.flags = flags;
  if (components && components.length) data.components = components;
  return jsonResp({ type: CHANNEL_MESSAGE, data });
}

function ephemeralReply(content, embeds = [], components = []) {
  return reply(content, embeds, EPHEMERAL, components);
}

function deferReply() {
  return jsonResp({ type: DEFERRED_CHANNEL_MESSAGE });
}

function deferEphemeral() {
  return jsonResp({ type: DEFERRED_CHANNEL_MESSAGE, data: { flags: EPHEMERAL } });
}

// Follow up on a deferred interaction by editing the original (deferred) response.
// `data` is the message payload: { content?, embeds? }. The ephemeral flag is already
// fixed at defer time, so it must NOT be re-sent here (Discord rejects flags on edits).
async function followUp(interactionToken, appId, data) {
  const url = 'https://discord.com/api/v10/webhooks/' + appId + '/' + interactionToken + '/messages/@original';
  const body = {};
  if (data && data.content) body.content = data.content;
  if (data && data.embeds && data.embeds.length) body.embeds = data.embeds;
  // Always send components (even empty) so a prior message's buttons are cleared on edit
  body.components = (data && data.components) ? data.components : [];
  // Discord requires a non-empty edit
  if (!body.content && !body.embeds && !body.components.length) body.content = '\u200b';
  try {
    const r = await fetch(url, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!r.ok) {
      console.log('followUp PATCH failed: ' + r.status + ' ' + (await r.text()));
    }
  } catch (e) {
    console.log('followUp error: ' + e.message);
  }
}

// ── Server membership gate ──
// Only users in the home server (DISCORD_GUILD_ID) can use the bot.
// Checked on every DM command — if they leave the server, they lose access.
async function isServerMember(userId, env) {
  if (!env.DISCORD_GUILD_ID || !env.DISCORD_BOT_TOKEN) return true; // skip if not configured
  try {
    const r = await fetchWithTimeout(
      'https://discord.com/api/v10/guilds/' + env.DISCORD_GUILD_ID + '/members/' + userId,
      { headers: { Authorization: 'Bot ' + env.DISCORD_BOT_TOKEN } },
      5000
    );
    return r.status === 200;
  } catch (e) {
    return true; // fail open if Discord API is down — don't lock everyone out
  }
}

// Autocomplete for /friend and /world — returns up to 25 friend-name suggestions
// drawn from the user's cached snapshot (fast; a single Firebase read). The user can
// still type any name freely; these are just suggestions.
async function handleAutocomplete(interaction) {
  const discordUserId = interaction.member ? interaction.member.user.id : (interaction.user ? interaction.user.id : null);
  const options = (interaction.data && interaction.data.options) || [];
  const focused = options.find((o) => o && o.focused) || options.find((o) => o && o.name === 'name') || options[0];
  const query = (focused && typeof focused.value === 'string' ? focused.value : '').toLowerCase().trim();

  let choices = [];
  if (discordUserId) {
    try {
      const snapshot = await fbGet('sc7/snapshots/' + discordUserId);
      if (snapshot && typeof snapshot === 'object') {
        // Collect unique display names
        const seen = new Set();
        const names = [];
        for (const f of Object.values(snapshot)) {
          const n = f && f.name ? String(f.name) : '';
          if (n && !seen.has(n.toLowerCase())) { seen.add(n.toLowerCase()); names.push(n); }
        }
        let matches = query ? names.filter((n) => n.toLowerCase().includes(query)) : names;
        // Prefix matches first, then alphabetical
        matches.sort((a, b) => {
          const ap = a.toLowerCase().startsWith(query) ? 0 : 1;
          const bp = b.toLowerCase().startsWith(query) ? 0 : 1;
          return ap !== bp ? ap - bp : a.localeCompare(b);
        });
        choices = matches.slice(0, 25).map((n) => ({ name: n.slice(0, 100), value: n.slice(0, 100) }));
      }
    } catch (e) {
      console.log('autocomplete error: ' + e.message);
    }
  }
  return jsonResp({ type: AUTOCOMPLETE_RESULT, data: { choices } });
}

// ── Command handlers ──
async function handleCommand(interaction, env) {
  const { name } = interaction.data;
  const opts = {};
  if (interaction.data.options) {
    for (const o of interaction.data.options) opts[o.name] = o.value;
  }
  const discordUserId = interaction.member ? interaction.member.user.id : (interaction.user ? interaction.user.id : null);
  const isGuild = !!interaction.guild_id; // true if used in a server, false if DM

  // DM-only enforcement — only /help and /howto work in servers
  if (isGuild && name !== 'help' && name !== 'howto') {
    return ephemeralReply(null, [embed(
      '🔒 DMs Only',
      'This bot works in **Direct Messages** only.\n\nSend me a DM and use your commands there — it\'s private and secure.\n\n💡 Right-click (or long-press) my name → **Message** to start.',
      0xfbbf24
    )]);
  }

  // Server membership gate — must be in the home server to use any command in DMs
  if (!isGuild && name !== 'help' && name !== 'howto') {
    const isMember = await isServerMember(discordUserId, env);
    if (!isMember) {
      return ephemeralReply(null, [embed(
        '🚫 Access Denied',
        'You need to be a member of the SC7 server to use this bot.\n\nIf you were removed or left, you\'ll need an invite to rejoin.',
        0xff4444
      )]);
    }
  }

  // Rate limit check (exempt help/howto/status/whoami)
  if (!['help', 'howto', 'status', 'whoami', 'oplogin', 'oplogout'].includes(name)) {
    if (!checkRateLimit(discordUserId)) {
      return ephemeralReply(null, [embed('⏳ Slow Down', 'Please wait a few seconds between commands.', 0xfbbf24)]);
    }
  }

  try {
    // [v2.4.0] Operator gate — block admin commands for non-operators
    if (OP_COMMANDS.has(name) && !(await isOperator(discordUserId))) {
      return ephemeralReply(null, [embed('🔒 Operator Required', 'This command requires operator access.\n\nUse `/oplogin <code>` to authenticate.', 0xfbbf24)]);
    }

    switch (name) {
      case 'help':
        return await cmdHelp(isGuild, discordUserId);
      case 'howto':
        return cmdHowto();
      case 'menu':
        return await cmdMenu(discordUserId);
      case 'oplogin':
        return await cmdOpLogin(discordUserId, opts.code, env);
      case 'oplogout':
        return await cmdOpLogout(discordUserId);
      case 'login':
        return await cmdLogin(discordUserId, opts.username, opts.password);
      case 'logout':
        return await cmdLogout(discordUserId);
      case 'verify':
        return await cmdVerify(discordUserId, opts.code);
      case 'relogin':
        return await cmdRelogin(discordUserId);
      case 'session':
        return await cmdSession(discordUserId, opts.cookie);
      case 'whoami':
        return await cmdWhoami(discordUserId);
      case 'online':
        return await cmdOnline(discordUserId, opts.copy);
      case 'friends':
        return await cmdFriends(discordUserId, opts.copy);
      case 'friend':
        return await cmdFriend(opts.name, discordUserId);
      case 'world':
        return await cmdWorld(opts.name, discordUserId);
      case 'activity':
        return await cmdActivity(opts.count || 10, discordUserId);
      case 'analytics':
        return await cmdAnalytics(discordUserId);
      case 'codes':
        return await cmdCodes();
      case 'addcode':
        return await cmdAddCode(opts.code, opts.nickname);
      case 'removecode':
        return await cmdRemoveCode(opts.code);
      case 'bans':
        return await cmdBans();
      case 'ban':
        return await cmdBan(opts.username, opts.reason);
      case 'unban':
        return await cmdUnban(opts.username);
      case 'logs':
        return await cmdLogs(opts.count || 10);
      case 'sessions':
        return await cmdSessions();
      case 'status':
        return await cmdStatus(discordUserId);
      case 'refresh':
        return await cmdRefresh(interaction, env);
      default:
        return reply('Unknown command. Use `/help` to see available commands.');
    }
  } catch (e) {
    const isAuth = e.message && e.message.includes('/login');
    return isAuth
      ? ephemeralReply(null, [embed('🔐 Not Linked', e.message, 0xfbbf24)], [actionRow(button('❓ How to link', 'run:howto'))])
      : reply(null, [embed('❌ Error', e.message || 'Something went wrong. Try again.', 0xff4444)]);
  }
}

// ── [v2.3.2] Operator authentication ──
const OP_COMMANDS = new Set(['codes', 'addcode', 'removecode', 'bans', 'ban', 'unban', 'logs', 'sessions']);

// Firebase-backed so an operator session survives Worker isolate resets between commands.
async function isOperator(discordUserId) {
  if (!discordUserId) return false;
  const cached = _opSessions[discordUserId];
  if (cached && Date.now() < cached.expiry) return true;
  const s = await fbGet('sc7/discord-ops/' + discordUserId);
  if (s && s.expiry && Date.now() < s.expiry) {
    _opSessions[discordUserId] = { expiry: s.expiry };
    return true;
  }
  // Expired or absent — clean up any stale record and cache
  if (s && s.expiry) await fbDelete('sc7/discord-ops/' + discordUserId);
  delete _opSessions[discordUserId];
  return false;
}

async function cmdOpLogin(discordUserId, code, env) {
  const opCode = env.OP_CODE || '';
  if (!opCode) return ephemeralReply(null, [embed('❌ Error', 'Operator code not configured. Set the `OP_CODE` secret on this Worker in the Cloudflare dashboard, then try again.', 0xff4444)]);
  if (code !== opCode) return ephemeralReply(null, [embed('❌ Access Denied', 'Invalid operator code.', 0xff4444)]);
  // 4 hour session — persisted to Firebase so it survives isolate resets
  const expiry = Date.now() + 4 * 3600000;
  _opSessions[discordUserId] = { expiry };
  await fbPut('sc7/discord-ops/' + discordUserId, { expiry });
  return ephemeralReply(null, [embed('🔓 Operator Access Granted', 'You now have access to admin commands for **4 hours**.\n\nUse `/help` to see operator commands.\nUse `/oplogout` to end your session early.', 0x4eff8a)]);
}

async function cmdOpLogout(discordUserId) {
  delete _opSessions[discordUserId];
  await fbDelete('sc7/discord-ops/' + discordUserId);
  return ephemeralReply(null, [embed('🔒 Operator Session Ended', 'Admin commands are now locked. Use `/oplogin` to access them again.', 0xfbbf24)]);
}

// /help — context-aware: in servers it tells people to DM, in DMs it shows full command list
async function cmdHelp(isGuild, discordUserId) {
  // In a server: just tell them to DM the bot
  if (isGuild) {
    return ephemeralReply(null, [embed(
      '📖 SC7 Bot',
      '**This bot works in DMs only** for your privacy and security.\n\n' +
      '**How to use:**\n' +
      '1. Right-click (or long-press) my name\n' +
      '2. Tap **Message**\n' +
      '3. In our DM, run `/menu` for tap-to-use buttons (or `/howto` for a full guide)\n\n' +
      'Each person gets their own private session — your VRChat data stays between you and the bot.',
      0x9333ea
    )]);
  }

  // In DMs: show full command list
  const isOp = await isOperator(discordUserId);
  const sections = [
    {
      name: '🔐 Account',
      value: [
        '`/login` — Link your VRChat account',
        '`/verify <code>` — Complete 2FA verification',
        '`/session <cookie>` — Link via browser cookie (if login is blocked)',
        '`/logout` — Unlink your VRChat account',
        '`/whoami` — Check your linked account',
      ].join('\n'),
    },
    {
      name: '👥 Friends & Social',
      value: [
        '`/online` — Online friends list',
        '`/friends` — All friends with status',
        '`/friend <name>` — Detailed friend info',
        '`/world <name>` — World a friend is in',
      ].join('\n'),
    },
    {
      name: '📊 Activity & Analytics',
      value: [
        '`/activity [count]` — Recent activity log',
        '`/analytics` — Live world & status analytics',
      ].join('\n'),
    },
    {
      name: '🛠️ General',
      value: [
        '`/menu` — 🎛️ Tap-to-use buttons (easiest way to use me!)',
        '`/howto` — Full beginner guide',
        '`/status` — Bot & system info',
        '`/refresh` — Clear my messages here & reload version',
        '`/help` — This message',
        '`/oplogin <code>` — Operator login',
      ].join('\n'),
    },
  ];

  // Show operator commands only if authenticated
  if (isOp) {
    sections.push({
      name: '🔑 Operator — Codes & Moderation',
      value: [
        '`/codes` — List dev codes',
        '`/addcode <code> <nick>` — Add a code',
        '`/removecode <code>` — Remove a code',
        '`/bans` — List bans',
        '`/ban <user> [reason]` — Ban a VRChat user',
        '`/unban <user>` — Unban a VRChat user',
      ].join('\n'),
    });
    sections.push({
      name: '🔧 Operator — System',
      value: [
        '`/logs [count]` — Recent logs',
        '`/sessions` — Active sessions',
        '`/oplogout` — End operator session',
      ].join('\n'),
    });
  }

  const e = embed(
    '📖 SC7 Bot Commands',
    'All commands work here in DMs — your data stays private.',
    0x9333ea,
    sections
  );
  return reply(null, [e]);
}

// /howto — detailed teaching guide for every command. Pure text, works anywhere.
function cmdHowto() {
  const fields = [
    {
      name: '1️⃣ First: link your VRChat account',
      value:
        'Everything runs off your own VRChat account, linked privately to your Discord ID.\n' +
        '• `/login <username> <password>` — start linking. **Always do this in a DM with me.**\n' +
        '• If VRChat asks for a 2FA code, I\'ll say so — check your email/authenticator and run `/verify <code>`.\n' +
        '• If VRChat blocks the login ("too many places"), open vrchat.com in a browser, copy your `auth` cookie, and use `/session <cookie>` instead.\n' +
        '• Your password is **never stored** — only a session cookie is kept so I can refresh friends for you.',
    },
    {
      name: '2️⃣ See who\'s around',
      value:
        '• `/online` — friends online right now, with status and where they are.\n' +
        '• `/friends` — everyone, split into Online and Offline.\n' +
        '• Add `copy: True` to `/online` or `/friends` to get a plain **copy-paste list** of just names, one per line.\n' +
        '• `/friend <name>` — full details on one friend (status, platform, trust, bio). Start typing and **pick from the list** that pops up.\n' +
        '• `/world <name>` — what world a friend is in (same pick-from-list).',
    },
    {
      name: '3️⃣ Track activity',
      value:
        '• `/activity [count]` — recent friend events (came online, changed world, status changes…). Default 10, or pass a number.\n' +
        '• I also log activity in the background every minute once you\'re linked, so the history fills in even when you\'re not looking.',
    },
    {
      name: '4️⃣ Your account & housekeeping',
      value:
        '• `/whoami` — which VRChat account is linked to you.\n' +
        '• `/status` — bot version and connection health.\n' +
        '• `/refresh` — clears my past messages in this DM and reloads the version (I can only delete **my own** messages).\n' +
        '• `/logout` — unlink your VRChat account.\n' +
        '• `/help` — the short command list. `/howto` — this guide.',
    },
    {
      name: '5️⃣ Operator commands (admins only)',
      value:
        'Locked until you authenticate with `/oplogin <code>` (lasts 4 hours).\n' +
        '• `/codes`, `/addcode <code> <nick>`, `/removecode <code>` — manage SC7 web-app access codes.\n' +
        '• `/bans`, `/ban <user> [reason]`, `/unban <user>` — ban/unban a VRChat user (enforced on the site).\n' +
        '• `/logs` — recent site access log. `/sessions` — active sessions. `/oplogout` — end operator session.',
    },
    {
      name: '💡 Good to know',
      value:
        '• I only work in **DMs** (except `/help` and `/howto`), and you must be a member of the SC7 server.\n' +
        '• Most replies are **ephemeral** — only you see them, and they clear when you reload Discord.\n' +
        '• Wait a second or two between commands (there\'s a small rate limit).',
    },
  ];
  return reply(null, [embed('📖 SC7 Bot — How To Use', 'A full walkthrough of everything I can do. Start at step 1 if you haven\'t linked yet.', 0x9333ea, fields)]);
}

// /menu — a tap-to-use dashboard of buttons + a friend picker (no typing needed).
async function cmdMenu(discordUserId) {
  const rows = [
    actionRow(
      button('🟢 Online', 'run:online', BUTTON_SUCCESS),
      button('👥 Friends', 'run:friends', BUTTON_PRIMARY),
      button('📋 Activity', 'run:activity', BUTTON_SECONDARY),
    ),
    actionRow(
      button('👤 Account', 'run:whoami', BUTTON_SECONDARY),
      button('🔄 Refresh', 'run:refresh', BUTTON_SECONDARY),
      button('❓ How to use', 'run:howto', BUTTON_SECONDARY),
    ),
  ];

  // Friend picker populated from the cached snapshot (online first), up to 25.
  let hasPicker = false;
  try {
    const snap = await fbGet('sc7/snapshots/' + discordUserId);
    if (snap && typeof snap === 'object') {
      const friends = Object.values(snap).filter((f) => f && f.name);
      friends.sort((a, b) => {
        const ao = a.status && a.status !== 'offline' ? 0 : 1;
        const bo = b.status && b.status !== 'offline' ? 0 : 1;
        return ao !== bo ? ao - bo : String(a.name).localeCompare(String(b.name));
      });
      const options = [];
      const seen = new Set();
      for (const f of friends) {
        const n = String(f.name);
        if (seen.has(n.toLowerCase())) continue;
        seen.add(n.toLowerCase());
        const on = f.status && f.status !== 'offline';
        options.push({
          label: n.slice(0, 100),
          value: n.slice(0, 100),
          description: (on ? '🟢 Online' : '⚫ Offline') + (on && f.status ? ' • ' + f.status : ''),
        });
        if (options.length >= 25) break;
      }
      if (options.length) {
        rows.push(actionRow({ type: COMPONENT_STRING_SELECT, custom_id: 'pick:friend', placeholder: '🔎 View a friend…', options }));
        hasPicker = true;
      }
    }
  } catch (e) { /* snapshot optional */ }

  const body = 'Tap a button — no typing needed.' +
    (hasPicker ? '\nOr pick a friend from the menu below for full details.' : '\n\n*Link your account with `/login` and the friend picker will appear here.*');
  return ephemeralReply(null, [embed('🎛️ SC7 Menu', body, 0x9333ea)], rows);
}

// Map a clicked button / selected menu option to a command dispatch {name, options}.
function mapComponent(interaction) {
  const data = interaction.data || {};
  const cid = data.custom_id || '';
  if (cid === 'pick:friend') {
    const name = (data.values && data.values[0]) || '';
    return { name: 'friend', options: name ? [{ name: 'name', type: 3, value: name }] : [] };
  }
  if (cid.indexOf('run:') === 0) {
    const parts = cid.split(':'); // ['run', <cmd>, optional 'copy']
    const options = [];
    if (parts[2] === 'copy') options.push({ name: 'copy', type: 5, value: true });
    return { name: parts[1], options };
  }
  return null;
}

// /login — EPHEMERAL so credentials aren't visible in the channel
async function cmdLogin(discordUserId, username, password) {
  if (!discordUserId) return ephemeralReply(null, [embed('❌ Error', 'Could not identify your Discord account.', 0xff4444)]);

  try {
    const authStr = b64Encode(username + ':' + password);
    const r = await fetchWithTimeout(VRC_BASE + '/auth/user', {
      headers: { 'User-Agent': USER_AGENT, Authorization: 'Basic ' + authStr, Accept: 'application/json' },
    });

    const data = await r.json();

    // 2FA required — VRChat sends an email code
    if (data.requiresTwoFactorAuth) {
      const cookie = extractAuthCookie(r);
      if (!cookie) {
        return ephemeralReply(null, [embed('❌ Login Error', 'VRChat did not return a session cookie. Try again or use `/session` with a browser cookie.', 0xff4444)]);
      }
      // Store pending state in Firebase so /verify works even after worker restart
      await savePending2FA(discordUserId, cookie, username);

      // Save username now (valid, just needs 2FA) — no password stored
      await saveVrcCreds(discordUserId, username, null);
      delete _vrcSessions[discordUserId];

      // Figure out which 2FA methods are available
      const methods = data.requiresTwoFactorAuth || [];
      const hasEmail = methods.includes('emailOtp');
      const hasTotp = methods.includes('totp');

      let instructions = '**' + username + '** requires two-factor authentication.\n\n';
      if (hasEmail) instructions += '📧 A verification code has been sent to your email.\n';
      if (hasTotp) instructions += '🔑 Use the code from your authenticator app.\n';
      instructions += '\nUse `/verify <code>` to complete login.\n\n⏱️ You have **10 minutes** before the code expires.';

      return ephemeralReply(null, [embed('🔐 Verification Required', instructions, 0xfbbf24)]);
    }

    // No 2FA — direct login
    if (r.status !== 200) {
      const errMsg = data.error ? (data.error.message || JSON.stringify(data.error)) : (data.message || 'Unknown error');
      const errLower = errMsg.toLowerCase();

      // Detect "new location" verification emails
      if (errLower.includes('new location') || errLower.includes('unusual location') || errLower.includes('verify your email') || errLower.includes('check your email') || errLower.includes('email verification')) {
        // Save username so /relogin can retry — no password stored
        await saveVrcCreds(discordUserId, username, null);
        return ephemeralReply(null, [embed(
          '📧 Email Verification Required',
          'VRChat detected a login from a **new location** and sent a confirmation email.\n\n' +
          '**Steps:**\n' +
          '1️⃣ Check your email and click the **confirmation link**\n' +
          '2️⃣ Wait a few seconds\n' +
          '3️⃣ Run `/relogin` to retry the login\n\n' +
          '⚠️ Don\'t spam `/login` — VRChat will block you with "too many places" if you try too many times.\n\n' +
          '💡 *If `/relogin` still fails, use `/session` with your browser cookie instead.*',
          0xfbbf24
        )]);
      }

      // Detect "too many places" / rate limiting
      if (errLower.includes('too many') || errLower.includes('rate limit') || errLower.includes('too frequently')) {
        return ephemeralReply(null, [embed(
          '🚫 Too Many Login Attempts',
          'VRChat says: **' + errMsg + '**\n\n' +
          'VRChat has temporarily blocked login attempts from your account.\n\n' +
          '**What to do:**\n' +
          '⏳ Wait **15–30 minutes** before trying `/login` again\n' +
          '🌐 Or use `/session` to bypass login entirely — copy your auth cookie from [vrchat.com](https://vrchat.com) browser and paste it.\n\n' +
          '💡 *To get your cookie: Open vrchat.com → F12 → Console → type `document.cookie` → copy the `auth=...` part.*',
          0xff6b6b
        )]);
      }

      return ephemeralReply(null, [embed('❌ Login Failed', 'VRChat says: **' + errMsg + '** (HTTP ' + r.status + ')\n\nDouble-check your username and password.', 0xff4444)]);
    }

    // Success without 2FA
    const cookie = extractAuthCookie(r);
    await saveVrcCreds(discordUserId, username, null, cookie);
    _vrcSessions[discordUserId] = { cookie, expiry: Date.now() + 3600000 };
    await clearPending2FA(discordUserId);

    return ephemeralReply(null, [embed(
      '✅ VRChat Linked',
      '**' + username + '** is now linked to your Discord account.\n\nYou can now use all VRC commands. Use `/logout` to unlink anytime.\n\n💡 *This message is only visible to you.*',
      0x4eff8a
    )]);

  } catch (e) {
    return ephemeralReply(null, [embed('❌ Login Failed', 'Could not reach VRChat API: ' + e.message, 0xff4444)]);
  }
}

// /verify — complete 2FA after /login
async function cmdVerify(discordUserId, code) {
  if (!discordUserId) return ephemeralReply(null, [embed('❌ Error', 'Could not identify your Discord account.', 0xff4444)]);

  const pending = await getPending2FA(discordUserId);
  if (!pending) {
    return ephemeralReply(null, [embed('⏱️ Expired', 'No pending verification found or it expired.\nUse `/login` again to start over.', 0xff6b6b)]);
  }

  // Try emailOtp first, then totp
  const endpoints = [
    '/auth/twofactorauth/emailotp/verify',
    '/auth/twofactorauth/totp/verify',
  ];

  let success = false;
  let lastError = '';

  for (const endpoint of endpoints) {
    try {
      const r = await fetchWithTimeout(VRC_BASE + endpoint, {
        method: 'POST',
        headers: {
          'User-Agent': USER_AGENT,
          'Content-Type': 'application/json',
          Cookie: pending.cookie,
        },
        body: JSON.stringify({ code: code.trim() }),
      });

      const data = await r.json();
      // Require an explicit success — a 200 with verified:false (e.g. wrong code, or
      // an emailOtp code posted to the totp endpoint) must NOT be treated as linked.
      if (r.status === 200 && data && data.verified === true) {
        // Keep the auth cookie and fold in the twoFactorAuth cookie so later re-auth skips 2FA.
        const finalCookie = mergeCookies(pending.cookie, r);

        _vrcSessions[discordUserId] = { cookie: finalCookie, expiry: Date.now() + 3600000 };
        await clearPending2FA(discordUserId);
        success = true;
        // Persist cookie to Firebase
        await saveVrcCookie(discordUserId, finalCookie);

        return ephemeralReply(null, [embed(
          '✅ Verified & Linked',
          '**' + pending.username + '** is now fully linked to your Discord account.\n\nAll VRC commands are ready to use!\n\n💡 *This message is only visible to you.*',
          0x4eff8a
        )]);
      }

      lastError = data.error || data.message || 'Invalid code';
    } catch (e) {
      lastError = e.message;
    }
  }

  if (!success) {
    return ephemeralReply(null, [embed('❌ Verification Failed', 'Code was rejected: ' + lastError + '\n\nCheck the code and try `/verify` again, or `/login` to start over.', 0xff4444)]);
  }
}

// [v2.3.2] /relogin — deprecated, passwords no longer stored
async function cmdRelogin(discordUserId) {
  if (!discordUserId) return ephemeralReply(null, [embed('❌ Error', 'Could not identify your Discord account.', 0xff4444)]);
  // Passwords are no longer stored — relogin via stored creds is not possible
  return ephemeralReply(null, [embed(
    '🔒 Command Updated',
    '`/relogin` is no longer available for security reasons — passwords are no longer stored.\n\n' +
    'Use `/login` to sign in again, or `/session` to paste your browser cookie.',
    0xfbbf24
  )]);
}

// /session — bypass login by pasting auth cookie from browser
async function cmdSession(discordUserId, cookie) {
  if (!discordUserId) return ephemeralReply(null, [embed('❌ Error', 'Could not identify your Discord account.', 0xff4444)]);

  // Clean up the cookie value — user might paste the whole thing or just the token
  let authCookie = cookie.trim();
  if (!authCookie.startsWith('auth=')) authCookie = 'auth=' + authCookie;

  // Verify the cookie actually works by hitting /auth/user
  try {
    const r = await fetchWithTimeout(VRC_BASE + '/auth/user', {
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json', Cookie: authCookie },
    });

    if (r.status !== 200) {
      return ephemeralReply(null, [embed('❌ Invalid Cookie', 'That cookie didn\'t work (HTTP ' + r.status + ').\n\nMake sure you copied the full `auth` cookie value from vrchat.com.', 0xff4444)]);
    }

    const data = await r.json();
    const displayName = data.displayName || 'Unknown';

    // Cache in memory and persist to Firebase
    _vrcSessions[discordUserId] = { cookie: authCookie, expiry: Date.now() + 3600000 };
    await clearPending2FA(discordUserId);

    // Save cookie to Firebase so it survives worker restarts
    await fbPut('sc7/discord-users/' + discordUserId, {
      username: displayName,
      authCookie: authCookie,
      linkedAt: new Date().toISOString(),
    });

    return ephemeralReply(null, [embed(
      '✅ Session Linked',
      '**' + displayName + '** is now linked to your Discord account.\n\nAll VRC commands are ready to use! Your session cookie is saved — the bot will reuse it automatically.\n\nIf it expires, just grab a fresh cookie and `/session` again.\n\n💡 *This message is only visible to you.*',
      0x4eff8a
    )]);

  } catch (e) {
    return ephemeralReply(null, [embed('❌ Error', 'Could not verify cookie: ' + e.message, 0xff4444)]);
  }
}

// /logout — EPHEMERAL
async function cmdLogout(discordUserId) {
  if (!discordUserId) return ephemeralReply(null, [embed('❌ Error', 'Could not identify your Discord account.', 0xff4444)]);

  const creds = await getVrcCreds(discordUserId);
  if (!creds) return ephemeralReply(null, [embed('ℹ️ Not Linked', 'You don\'t have a VRChat account linked. Use `/login` to link one.', 0x666666)]);

  await deleteVrcCreds(discordUserId);
  return ephemeralReply(null, [embed('👋 Unlinked', 'Your VRChat account (**' + creds.username + '**) has been unlinked and credentials removed.\n\n💡 *This message is only visible to you.*', 0xfbbf24)]);
}

// /whoami — EPHEMERAL
async function cmdWhoami(discordUserId) {
  if (!discordUserId) return ephemeralReply(null, [embed('❌ Error', 'Could not identify your Discord account.', 0xff4444)]);

  const creds = await getVrcCreds(discordUserId);
  if (!creds) {
    return ephemeralReply(null, [embed('🔗 Not Linked', 'You haven\'t linked a VRChat account yet.\nUse `/login` to get started.', 0x666666)]);
  }

  const cached = _vrcSessions[discordUserId];
  const sessionStatus = cached && Date.now() < cached.expiry
    ? '✅ Active session (expires <t:' + Math.floor(cached.expiry / 1000) + ':R>)'
    : '💤 No active session (will auto-login on next command)';

  const fields = [
    { name: 'VRChat Username', value: '**' + creds.username + '**', inline: true },
    { name: 'Linked Since', value: creds.linkedAt ? '<t:' + Math.floor(new Date(creds.linkedAt).getTime() / 1000) + ':R>' : 'Unknown', inline: true },
    { name: 'Session', value: sessionStatus, inline: false },
  ];

  return ephemeralReply(null, [embed('👤 Your Account', '', 0x9333ea, fields)]);
}

// /online
async function cmdOnline(discordUserId, copy) {
  const cookie = await vrcLogin(discordUserId);
  const online = await vrcFetchFriends(cookie, false);
  if (!online.length) return reply(null, [embed('🟢 Online Friends', 'No friends currently online.', 0x666666)]);

  // Plain copy-paste list of names only
  if (copy) {
    const names = online.map((f) => f.displayName).filter(Boolean).sort((a, b) => a.localeCompare(b));
    return reply(null, nameListEmbeds('🟢 Online Friends', names, 0x4eff8a), 0,
      [actionRow(button('🔄 Refresh', 'run:online:copy'), button('📄 Full view', 'run:online'))]);
  }

  const lines = online.map((f) => {
    const status = f.status || 'online';
    const statusEmoji = { online: '🟢', 'join me': '🔵', 'ask me': '🟠', busy: '🔴' }[status] || '⚪';
    const loc = f.location;
    let where = '';
    if (!loc || loc === 'offline') where = '';
    else if (loc === 'private') where = ' — 🔒 Private';
    else if (loc === 'traveling') where = ' — ✈️ Traveling';
    else where = ' — 🌍 In world';
    return statusEmoji + ' **' + f.displayName + '**' + where;
  });

  // Discord embeds have a 4096 char limit — split if needed
  const chunks = chunkLines(lines, 4000);
  const embeds = chunks.map((chunk, i) =>
    embed(
      '🟢 Online Friends (' + online.length + ')' + (chunks.length > 1 ? ' [' + (i + 1) + '/' + chunks.length + ']' : ''),
      chunk,
      0x4eff8a
    )
  );
  return reply(null, embeds.slice(0, 10), 0,
    [actionRow(button('📋 Copy list', 'run:online:copy'), button('🔄 Refresh', 'run:online'))]);
}

// /friends
async function cmdFriends(discordUserId, copy) {
  const cookie = await vrcLogin(discordUserId);
  const all = await getAllFriends(cookie);

  // Plain copy-paste list of all friend names
  if (copy) {
    const names = all.map((f) => f.displayName).filter(Boolean).sort((a, b) => a.localeCompare(b));
    return reply(null, nameListEmbeds('👥 All Friends', names, 0x9333ea), 0,
      [actionRow(button('🔄 Refresh', 'run:friends:copy'), button('📄 Full view', 'run:friends'))]);
  }

  const online = all.filter((f) => f.location && f.location !== 'offline');
  const offline = all.filter((f) => !f.location || f.location === 'offline');

  const onLines = online.map((f) => '🟢 **' + f.displayName + '** — ' + (f.status || 'online'));
  const offLines = offline.slice(0, 30).map((f) => '⚫ ' + f.displayName);
  const extra = offline.length > 30 ? '\n*…and ' + (offline.length - 30) + ' more offline*' : '';

  const desc =
    '**Online (' + online.length + '):**\n' +
    (onLines.length ? onLines.join('\n') : '_None_') +
    '\n\n**Offline (' + offline.length + '):**\n' +
    (offLines.length ? offLines.join('\n') + extra : '_None_');

  const chunks = chunkLines(desc.split('\n'), 4000);
  return reply(null, [embed('👥 All Friends (' + all.length + ')', chunks[0], 0x9333ea)], 0,
    [actionRow(button('📋 Copy list', 'run:friends:copy'), button('🔄 Refresh', 'run:friends'))]);
}

// /friend <name>
async function cmdFriend(search, discordUserId) {
  const cookie = await vrcLogin(discordUserId);
  const all = await getAllFriends(cookie);
  const lc = search.toLowerCase();
  const match = all.find((f) => f.displayName && f.displayName.toLowerCase().includes(lc));
  if (!match) return reply(null, [embed('🔍 Not Found', 'No friend matching "' + search + '"\n\n*Tip: Use a partial name — it matches anywhere in the display name.*', 0xff6b6b)]);

  const isOn = match.location && match.location !== 'offline';
  const statusEmoji = { online: '🟢', 'join me': '🔵', 'ask me': '🟠', busy: '🔴', offline: '⚫' };
  const fields = [
    { name: 'Status', value: (statusEmoji[match.status] || '⚪') + ' ' + (match.status || 'unknown'), inline: true },
    { name: 'Platform', value: match.last_platform || 'unknown', inline: true },
    { name: 'State', value: isOn ? 'Online' : 'Offline', inline: true },
  ];

  if (match.statusDescription) fields.push({ name: 'Bio Status', value: match.statusDescription, inline: false });

  if (match.location && match.location !== 'offline' && match.location !== 'private') {
    fields.push({ name: 'Location', value: '`' + match.location + '`', inline: false });
  } else if (match.location === 'private') {
    fields.push({ name: 'Location', value: '🔒 Private instance', inline: false });
  }

  const e = embed(
    (isOn ? '🟢' : '⚫') + ' ' + match.displayName,
    match.bio ? match.bio.substring(0, 200) : '_No bio_',
    isOn ? 0x4eff8a : 0x666666,
    fields
  );
  if (match.currentAvatarThumbnailImageUrl) e.thumbnail = { url: match.currentAvatarThumbnailImageUrl };
  return reply(null, [e]);
}

// /world <name>
async function cmdWorld(search, discordUserId) {
  const cookie = await vrcLogin(discordUserId);
  const all = await getAllFriends(cookie);
  const lc = search.toLowerCase();
  const match = all.find((f) => f.displayName && f.displayName.toLowerCase().includes(lc));
  if (!match) return reply(null, [embed('🔍 Not Found', 'No friend matching "' + search + '"', 0xff6b6b)]);

  if (!match.location || match.location === 'offline') {
    return reply(null, [embed('⚫ ' + match.displayName, 'Currently offline — no world info.', 0x666666)]);
  }
  if (match.location === 'private') {
    return reply(null, [embed('🔒 ' + match.displayName, 'In a private instance (hidden).', 0xfbbf24)]);
  }
  if (match.location === 'traveling') {
    return reply(null, [embed('✈️ ' + match.displayName, 'Currently traveling between worlds.', 0x818cf8)]);
  }

  // Parse world ID from location string
  const worldId = match.location.split(':')[0].split('~')[0];
  let worldInfo;
  try {
    const { data } = await vrcFetch('/worlds/' + encodeURIComponent(worldId), cookie);
    worldInfo = data;
  } catch (e) {
    worldInfo = null;
  }

  const fields = [];
  if (worldInfo && worldInfo.name) {
    fields.push({ name: 'World', value: worldInfo.name, inline: true });
    if (worldInfo.authorName) fields.push({ name: 'Author', value: worldInfo.authorName, inline: true });
    if (worldInfo.capacity) fields.push({ name: 'Capacity', value: '' + worldInfo.capacity, inline: true });
    if (worldInfo.occupants != null) fields.push({ name: 'Occupants', value: '' + worldInfo.occupants, inline: true });
    if (worldInfo.visits != null) fields.push({ name: 'Total Visits', value: worldInfo.visits.toLocaleString(), inline: true });
    if (worldInfo.favorites != null) fields.push({ name: 'Favorites', value: worldInfo.favorites.toLocaleString(), inline: true });
    if (worldInfo.description) fields.push({ name: 'Description', value: worldInfo.description.substring(0, 200), inline: false });
  }
  fields.push({ name: 'Raw Location', value: '`' + match.location + '`', inline: false });

  const e = embed('🌍 ' + match.displayName + ' — World Info', '', 0x818cf8, fields);
  if (worldInfo && worldInfo.thumbnailImageUrl) e.thumbnail = { url: worldInfo.thumbnailImageUrl };
  return reply(null, [e]);
}

// /activity — friend activity events.
// sc7/logs is nested: { friendId: { key: event } } (shared by web app calendar + bot cron).
async function cmdActivity(count, discordUserId) {
  const data = await fbGet('sc7/logs');
  if (!data || typeof data !== 'object') return reply(null, [embed('📋 Activity', 'No activity logs found.', 0x666666)]);

  // Flatten two levels: friendId -> key -> event
  const entries = [];
  for (const fid of Object.keys(data)) {
    const perFriend = data[fid];
    if (!perFriend || typeof perFriend !== 'object') continue;
    for (const key of Object.keys(perFriend)) {
      const e = perFriend[key];
      if (e && typeof e === 'object' && (e.ts || e.timestamp)) {
        if (!e.friendName && e.name) e.friendName = e.name;
        entries.push(e);
      }
    }
  }

  entries.sort((a, b) => (b.ts || b.timestamp || '').localeCompare(a.ts || a.timestamp || ''));
  const recent = entries.slice(0, Math.min(count, 25));

  if (!recent.length) return reply(null, [embed('📋 Activity', 'No recent activity.', 0x666666)]);

  const lines = recent.map((e) => {
    const time = e.ts || e.timestamp || '';
    const short = time.length >= 16 ? time.substring(11, 16) : (time || '?');
    const icon = e.icon || '•';
    const who = e.friendName ? ' **' + e.friendName + '**' : '';
    const what = e.text || e.type || 'event';
    return '`' + short + '` ' + icon + who + ' — ' + what;
  });

  return reply(null, [embed('📋 Recent Activity (' + recent.length + ')', lines.join('\n'), 0xc084fc)]);
}

// /analytics — improved with world name resolution
async function cmdAnalytics(discordUserId) {
  const cookie = await vrcLogin(discordUserId);
  const online = await vrcFetchFriends(cookie, false);

  // Count per-world
  const worldCounts = {};
  for (const f of online) {
    if (f.location && f.location !== 'offline' && f.location !== 'private' && f.location !== 'traveling') {
      const wid = f.location.split(':')[0].split('~')[0];
      if (!worldCounts[wid]) worldCounts[wid] = { count: 0, friends: [], name: null };
      worldCounts[wid].count++;
      worldCounts[wid].friends.push(f.displayName);
    }
  }

  // Status breakdown
  const statusCounts = { online: 0, 'join me': 0, 'ask me': 0, busy: 0 };
  const privateCt = online.filter((f) => f.location === 'private').length;
  for (const f of online) {
    const s = f.status || 'online';
    statusCounts[s] = (statusCounts[s] || 0) + 1;
  }

  const fields = [
    { name: 'Total Online', value: '' + online.length, inline: true },
    { name: 'Unique Worlds', value: '' + Object.keys(worldCounts).length, inline: true },
    { name: 'In Private', value: '' + privateCt, inline: true },
  ];

  const statusEmojis = { online: '🟢', 'join me': '🔵', 'ask me': '🟠', busy: '🔴' };
  const statusLine = Object.entries(statusCounts)
    .filter(([, v]) => v > 0)
    .map(([k, v]) => (statusEmojis[k] || '⚪') + ' ' + k + ': **' + v + '**')
    .join(' · ');
  if (statusLine) fields.push({ name: 'Status Breakdown', value: statusLine, inline: false });

  // Top worlds — resolve names for the top 5
  const sorted = Object.entries(worldCounts).sort((a, b) => b[1].count - a[1].count).slice(0, 5);
  if (sorted.length) {
    // Resolve world names in parallel
    const worldNames = await Promise.all(
      sorted.map(async ([wid, info]) => {
        try {
          const { data } = await vrcFetch('/worlds/' + encodeURIComponent(wid), cookie);
          info.name = data && data.name ? data.name : wid;
        } catch (e) {
          info.name = wid.substring(0, 20) + '…';
        }
        return info;
      })
    );

    const topLines = worldNames.map((info) =>
      '**' + info.count + '** 👤 — ' + info.name + '\n> ' + info.friends.join(', ')
    );
    fields.push({ name: '🏆 Most Populated Worlds', value: topLines.join('\n'), inline: false });
  }

  return reply(null, [embed('📊 Analytics — Live Snapshot', 'Real-time overview of your VRChat social network.', 0xe879f9, fields)]);
}

// /codes — web app stores sc7/codes as { <code>: { active, added, nickname? } } (keyed BY the code).
async function cmdCodes() {
  const codes = await fbGet('sc7/codes');
  if (!codes || typeof codes !== 'object' || !Object.keys(codes).length) {
    return reply(null, [embed('🔑 Dev Codes', 'No codes found.', 0x666666)]);
  }

  const entries = Object.entries(codes);
  const lines = entries.map(([key, v], i) => {
    let code = key;
    try { code = decodeURIComponent(key); } catch (e) { /* key wasn't encoded */ }
    const nick = (v && typeof v === 'object' && (v.nickname || v.nick)) ? ' — ' + (v.nickname || v.nick) : '';
    const disabled = (v && typeof v === 'object' && v.active === false) ? ' ~~(disabled)~~' : '';
    return '`' + (i + 1) + '.` **' + code + '**' + nick + disabled;
  });

  return reply(null, [embed('🔑 Dev Codes (' + entries.length + ')', lines.join('\n'), 0xfbbf24)]);
}

// /addcode — single-key write that matches the web app's fbSetCode shape (keeps other codes intact).
async function cmdAddCode(code, nickname) {
  const key = encodeURIComponent(code);
  await fbPut('sc7/codes/' + key, { active: true, nickname: nickname || '', added: new Date().toISOString() });
  return reply(null, [embed('✅ Code Added', '**' + code + '**' + (nickname ? ' — ' + nickname : ''), 0x4eff8a)]);
}

// /removecode — single-key delete (matches the web app's fbDeleteCode).
async function cmdRemoveCode(code) {
  const key = encodeURIComponent(code);
  const existing = await fbGet('sc7/codes/' + key);
  if (existing == null) {
    return reply(null, [embed('❌ Not Found', 'Code "' + code + '" not found.', 0xff6b6b)]);
  }
  await fbDelete('sc7/codes/' + key);
  return reply(null, [embed('🗑️ Code Removed', '**' + code + '** has been removed.', 0xff6b6b)]);
}

// /bans — web app stores sc7/bans as { <sanitizedUsername>: { name, reason, ts, bannedBy, active } }.
async function cmdBans() {
  const bans = await fbGet('sc7/bans');
  if (!bans || typeof bans !== 'object' || !Object.keys(bans).length) {
    return reply(null, [embed('🚫 Bans', 'No bans found.', 0x666666)]);
  }

  const entries = Object.entries(bans);
  const lines = entries.map(([key, info]) => {
    const name = (info && typeof info === 'object' && info.name) ? info.name : key;
    const reason = (info && typeof info === 'object' && info.reason) ? ' — ' + info.reason : '';
    const inactive = (info && typeof info === 'object' && info.active === false) ? ' ~~(inactive)~~' : '';
    return '**' + name + '**' + reason + inactive;
  });

  return reply(null, [embed('🚫 Bans (' + entries.length + ')', lines.join('\n'), 0xff4444)]);
}

// /ban — bans a VRChat user the same way the web app does, so the site's login check enforces it.
async function cmdBan(username, reason) {
  if (!username) return reply(null, [embed('❌ Error', 'A VRChat username is required.', 0xff4444)]);
  const key = sanitizeBanKey(username);
  await fbPut('sc7/bans/' + encodeURIComponent(key), {
    name: username,
    reason: reason || 'Banned via Discord bot',
    ts: new Date().toISOString(),
    bannedBy: 'discord-bot',
    active: true,
  });
  return reply(null, [embed('🚫 Banned', '**' + username + '**' + (reason ? '\nReason: ' + reason : ''), 0xff4444)]);
}

// /unban
async function cmdUnban(username) {
  if (!username) return reply(null, [embed('❌ Error', 'A VRChat username is required.', 0xff4444)]);
  const key = sanitizeBanKey(username);
  const existing = await fbGet('sc7/bans/' + encodeURIComponent(key));
  await fbDelete('sc7/bans/' + encodeURIComponent(key));
  if (existing == null) return reply(null, [embed('ℹ️ Not Banned', '**' + username + '** was not in the ban list.', 0xfbbf24)]);
  return reply(null, [embed('✅ Unbanned', '**' + username + '** has been unbanned.', 0x4eff8a)]);
}

// /logs — SC7 access log (who opened the app, with which code + where from).
// Web app writes these to sc7/creds/{key} = { accessCode, username, displayName, ts, device{ip,city,country} }.
async function cmdLogs(count) {
  const creds = await fbGet('sc7/creds');
  if (!creds || typeof creds !== 'object') return reply(null, [embed('📜 Access Logs', 'No access logs found.', 0x666666)]);

  const entries = Object.values(creds).filter((e) => e && typeof e === 'object' && e.ts);
  entries.sort((a, b) => (b.ts || '').localeCompare(a.ts || ''));
  const recent = entries.slice(0, Math.min(count, 25));

  if (!recent.length) return reply(null, [embed('📜 Access Logs', 'No log entries.', 0x666666)]);

  const lines = recent.map((e) => {
    const time = (e.ts || '').substring(0, 16).replace('T', ' ');
    const code = '`' + (e.accessCode || '?') + '`';
    const name = e.displayName || e.username || 'unknown';
    const geoParts = e.device ? [e.device.city, e.device.country].filter(Boolean) : [];
    const geo = geoParts.length ? ' · ' + geoParts.join(', ') : '';
    return '`' + time + '` ' + code + ' ' + name + geo;
  });

  return reply(null, [embed('📜 Access Logs (' + recent.length + ')', lines.join('\n'), 0xa78bfa)]);
}

// /sessions
async function cmdSessions() {
  const sessions = await fbGet('sc7/sessions');
  if (!sessions || !Object.keys(sessions).length) {
    return reply(null, [embed('📡 Sessions', 'No active sessions.', 0x666666)]);
  }

  const entries = Object.entries(sessions);
  const lines = entries.map(([uid, s]) => {
    const last = s.lastSeen || s.ts || '?';
    const short = typeof last === 'string' ? last.substring(0, 16).replace('T', ' ') : '?';
    return '`' + uid.substring(0, 8) + '…` — last seen `' + short + '`';
  });

  return reply(null, [embed('📡 Active Sessions (' + entries.length + ')', lines.join('\n'), 0x818cf8)]);
}

// /status
async function cmdStatus(discordUserId) {
  const creds = discordUserId ? await getVrcCreds(discordUserId) : null;
  const cached = discordUserId ? _vrcSessions[discordUserId] : null;
  const vrcStatus = creds
    ? (cached && Date.now() < cached.expiry ? '✅ Logged in as **' + creds.username + '**' : '🔗 Linked as **' + creds.username + '**')
    : '❌ Not linked — use `/login`';
  const fields = [
    { name: 'Bot Version', value: 'v' + BOT_VERSION, inline: true },
    { name: 'VRC Account', value: vrcStatus, inline: true },
    { name: 'Firebase', value: FIREBASE_BASE ? '✅ Connected' : '❌', inline: true },
    { name: 'Commands', value: '' + COMMANDS.length + ' available', inline: true },
  ];
  return reply(null, [embed('⚙️ SC7 Bot Status', 'All systems operational.', 0x9333ea, fields)]);
}

// /refresh — delete the bot's own past messages in this DM, then show the current version.
// Discord only lets a bot delete its OWN messages; the user's messages and ephemeral replies
// (including this confirmation) can't be removed via the API.
async function cmdRefresh(interaction, env) {
  const channelId = interaction.channel_id || (interaction.channel && interaction.channel.id) || null;
  const appId = env.DISCORD_APP_ID;
  let deleted = 0;
  let scanned = 0;
  if (channelId && env.DISCORD_BOT_TOKEN) {
    const authHeaders = { Authorization: 'Bot ' + env.DISCORD_BOT_TOKEN };
    try {
      // Fetch recent channel history (DMs can't bulk-delete, so we delete one by one)
      const r = await fetch('https://discord.com/api/v10/channels/' + channelId + '/messages?limit=100', { headers: authHeaders });
      if (r.ok) {
        const msgs = await r.json();
        scanned = Array.isArray(msgs) ? msgs.length : 0;
        const mine = (Array.isArray(msgs) ? msgs : []).filter((m) => m && m.author && (m.author.id === appId || m.author.bot === true));
        for (const m of mine) {
          const delUrl = 'https://discord.com/api/v10/channels/' + channelId + '/messages/' + m.id;
          let dr = await fetch(delUrl, { method: 'DELETE', headers: authHeaders });
          if (dr.status === 429) {
            const info = await dr.json().catch(() => ({}));
            await new Promise((res) => setTimeout(res, Math.ceil(((info && info.retry_after) || 1) * 1000) + 100));
            dr = await fetch(delUrl, { method: 'DELETE', headers: authHeaders });
          }
          if (dr.ok || dr.status === 204) deleted++;
        }
      }
    } catch (e) {
      console.log('refresh error: ' + e.message);
    }
  }

  const note = deleted > 0
    ? 'Cleared **' + deleted + '** of my past messages from this DM.'
    : (channelId ? "No older messages of mine to clear here." : "Couldn't access this channel to clear messages.");
  return reply(null, [embed(
    '🔄 Refreshed',
    note + '\n\n**SC7 Bot** reloaded — running **v' + BOT_VERSION + '**.\nType `/help` for commands.' +
      '\n\n_I can only delete my own messages; your messages and ephemeral replies (like this one) stay._',
    0x4eff8a,
  )]);
}

// ── Utility ──
// Render a plain list of names as code-block embed(s) — one name per line, no icons,
// so it's easy to select/copy. Discord shows a copy button on the code block (desktop).
function nameListEmbeds(titleBase, names, color) {
  if (!names.length) return [embed(titleBase, '_None_', color)];
  const chunks = chunkLines(names, 3800);
  return chunks.slice(0, 10).map((chunk, i) =>
    embed(
      titleBase + ' (' + names.length + ')' + (chunks.length > 1 ? ' [' + (i + 1) + '/' + chunks.length + ']' : ''),
      '```\n' + chunk + '\n```',
      color
    )
  );
}

function chunkLines(lines, maxLen) {
  const linesArr = Array.isArray(lines) ? lines : lines.split('\n');
  const chunks = [];
  let cur = '';
  for (const line of linesArr) {
    if ((cur + '\n' + line).length > maxLen) {
      if (cur) chunks.push(cur);
      cur = line;
    } else {
      cur = cur ? cur + '\n' + line : line;
    }
  }
  if (cur) chunks.push(cur);
  return chunks.length ? chunks : [''];
}

function jsonResp(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json', ...extraHeaders },
  });
}

// ── Worker entry ──
// ── Trust rank parser ──
function parseTrust(tags) {
  if (!tags || !Array.isArray(tags)) return '';
  if (tags.includes('system_legend')) return 'Legendary';
  if (tags.includes('system_trust_legend')) return 'Veteran';
  if (tags.includes('system_trust_veteran')) return 'Trusted';
  if (tags.includes('system_trust_trusted')) return 'Known';
  if (tags.includes('system_trust_known')) return 'User';
  if (tags.includes('system_trust_basic')) return 'New';
  return 'Visitor';
}

// ── Activity Logging (Cron-driven) ──
// Polls all linked users' VRC friends every 5 min, logs status changes to Firebase.
// Firebase path: sc7/activity/{discordUserId}/{YYYY-MM-DD}/{timestamp}
// Also writes to sc7/logs/{friendId}/{key} for web app calendar compatibility

function formatEventText(event) {
  switch (event.type) {
    case 'online': return 'Came online';
    case 'offline': return 'Went offline';
    case 'status_change': return 'Status → ' + (event.to || '(cleared)');
    case 'bio_change': return 'Status message: ' + (event.to ? '"' + event.to + '"' : '(cleared)');
    case 'world_change': return 'Moved to new world';
    case 'platform_change': return 'Platform: ' + (event.from || '?') + ' → ' + (event.to || '?');
    default: return event.type;
  }
}

function eventIcon(type) {
  switch (type) {
    case 'online': return '+';
    case 'offline': return '-';
    case 'status_change': return '>';
    case 'bio_change': return '💬';
    case 'world_change': return '🌍';
    case 'platform_change': return '💻';
    default: return '•';
  }
}

async function pollAllUsers() {
  // Get all linked Discord users
  const users = await fbGet('sc7/discord-users');
  if (!users) return { polled: 0, events: 0 };

  let totalEvents = 0;
  let polled = 0;

  for (const [discordUserId, userData] of Object.entries(users)) {
    if (!userData.authCookie && !userData.password) continue;

    try {
      const events = await pollUserFriends(discordUserId, userData);
      totalEvents += events;
      polled++;
    } catch (e) {
      // Skip users whose auth is broken — don't crash the whole poll
      console.log('Poll failed for ' + discordUserId + ': ' + e.message);
    }
  }

  return { polled, events: totalEvents };
}

async function pollUserFriends(discordUserId, userData) {
  // Get a valid session cookie
  let cookie;
  try {
    cookie = await vrcLogin(discordUserId);
  } catch (e) {
    return 0; // Can't auth — skip
  }

  // Fetch current friends list
  const friends = await vrcFetchFriends(cookie, false);
  const offlineFriends = await vrcFetchFriends(cookie, true);
  const allFriends = friends.concat(offlineFriends);

  // Build current snapshot with maximum detail
  const current = {};
  for (const f of allFriends) {
    current[f.id] = {
      name: f.displayName,
      status: f.status || 'offline',
      location: f.location || '',
      statusDesc: f.statusDescription || '',
      platform: f.last_platform || f.platform || '',
      avatar: f.currentAvatarThumbnailImageUrl || '',
      bio: (f.bio || '').substring(0, 200),
      trust: parseTrust(f.tags),
      userIcon: f.userIcon || '',
    };
  }

  // Get previous snapshot from Firebase
  const prevSnapshot = await fbGet('sc7/snapshots/' + discordUserId);
  const prev = prevSnapshot || {};

  // Compare and log changes
  const now = Date.now();
  const dateStr = new Date(now).toISOString().split('T')[0]; // YYYY-MM-DD
  const events = [];

  for (const [friendId, cur] of Object.entries(current)) {
    const old = prev[friendId];

    if (!old) {
      // New friend — log if they're online
      if (cur.status !== 'offline') {
        events.push({
          t: now,
          type: 'online',
          friendId,
          name: cur.name,
          status: cur.status,
          statusDesc: cur.statusDesc,
          location: cur.location,
          platform: cur.platform,
          trust: cur.trust,
          bio: cur.bio,
        });
      }
      continue;
    }

    const wasOnline = old.status !== 'offline';
    const isOnline = cur.status !== 'offline';

    if (!wasOnline && isOnline) {
      // Came online
      events.push({
        t: now,
        type: 'online',
        friendId,
        name: cur.name,
        status: cur.status,
        statusDesc: cur.statusDesc,
        location: cur.location,
        platform: cur.platform,
        trust: cur.trust,
        bio: cur.bio,
      });
    } else if (wasOnline && !isOnline) {
      // Went offline
      events.push({
        t: now,
        type: 'offline',
        friendId,
        name: cur.name,
        prevStatus: old.status,
        prevStatusDesc: old.statusDesc,
        prevLocation: old.location,
        prevPlatform: old.platform,
        trust: cur.trust || old.trust,
        onlineSince: old.onlineSince || '',
      });
    } else if (wasOnline && isOnline) {
      // Status change while online
      if (old.status !== cur.status) {
        events.push({
          t: now,
          type: 'status_change',
          friendId,
          name: cur.name,
          from: old.status,
          to: cur.status,
          fromDesc: old.statusDesc,
          toDesc: cur.statusDesc,
          platform: cur.platform,
          location: cur.location,
        });
      }
      // Status description change (custom status text)
      if (old.statusDesc !== cur.statusDesc && cur.statusDesc) {
        events.push({
          t: now,
          type: 'bio_change',
          friendId,
          name: cur.name,
          from: old.statusDesc,
          to: cur.statusDesc,
          platform: cur.platform,
        });
      }
      // World/location change
      if (old.location !== cur.location && cur.location) {
        events.push({
          t: now,
          type: 'world_change',
          friendId,
          name: cur.name,
          location: cur.location,
          prevLocation: old.location,
          platform: cur.platform,
        });
      }
      // Platform change (switched from VR to Desktop, etc.)
      if (old.platform !== cur.platform && cur.platform) {
        events.push({
          t: now,
          type: 'platform_change',
          friendId,
          name: cur.name,
          from: old.platform,
          to: cur.platform,
        });
      }
    }
  }

  // Check for friends who disappeared from the list
  for (const [friendId, old] of Object.entries(prev)) {
    if (!current[friendId] && old.status !== 'offline') {
      events.push({
        t: now,
        type: 'offline',
        friendId,
        name: old.name,
        prevStatus: old.status,
        prevStatusDesc: old.statusDesc,
        prevLocation: old.location,
        prevPlatform: old.platform,
        trust: old.trust,
      });
    }
  }

  // Save events to Firebase under the date
  if (events.length > 0) {
    for (const event of events) {
      await fbPut('sc7/activity/' + discordUserId + '/' + dateStr + '/' + event.t + '_' + event.friendId, event);
      // Also write to per-friend path in web-app-compatible format for calendar view
      var isoTs = new Date(event.t).toISOString();
      var webKey = isoTs.replace(/[.:#$/\[\]]/g, '_');
      var webEntry = {
        ts: isoTs,
        type: event.type === 'status_change' ? 'status' : event.type === 'bio_change' ? 'statusmsg' : event.type === 'world_change' ? 'join' : event.type === 'platform_change' ? 'platform' : event.type,
        text: formatEventText(event),
        icon: eventIcon(event.type),
        _src: 'bot'
      };
      if (event.name) webEntry.friendName = event.name;
      await fbPut('sc7/logs/' + event.friendId + '/' + webKey, webEntry);
    }
  }

  // Update snapshot
  await fbPut('sc7/snapshots/' + discordUserId, current);

  // Update the day index (so the calendar knows which days have data)
  if (events.length > 0) {
    await fbPut('sc7/activity-days/' + discordUserId + '/' + dateStr, {
      count: (await fbGet('sc7/activity-days/' + discordUserId + '/' + dateStr + '/count') || 0) + events.length,
      lastUpdate: now,
    });
  }

  return events.length;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // Register slash commands (hit this once manually)
    if (url.pathname === '/register-commands') {
      const r = await fetch('https://discord.com/api/v10/applications/' + env.DISCORD_APP_ID + '/commands', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bot ' + env.DISCORD_BOT_TOKEN,
        },
        body: JSON.stringify(COMMANDS),
      });
      const data = await r.json();
      return jsonResp({ ok: r.ok, status: r.status, commands: data });
    }

    // Health check
    if (url.pathname === '/health') {
      return jsonResp({ ok: true, version: BOT_VERSION, commands: COMMANDS.length });
    }

    // Activity API — calendar data
    // GET /api/activity/days?user=DISCORD_USER_ID — list of dates with activity
    if (url.pathname === '/api/activity/days') {
      const userId = url.searchParams.get('user');
      if (!userId) return jsonResp({ error: 'user param required' }, 400);
      const days = await fbGet('sc7/activity-days/' + userId);
      return jsonResp({ days: days || {} }, 200, { 'Access-Control-Allow-Origin': '*' });
    }

    // GET /api/activity/day?user=DISCORD_USER_ID&date=YYYY-MM-DD — events for a specific day
    if (url.pathname === '/api/activity/day') {
      const userId = url.searchParams.get('user');
      const date = url.searchParams.get('date');
      if (!userId || !date) return jsonResp({ error: 'user and date params required' }, 400);
      const events = await fbGet('sc7/activity/' + userId + '/' + date);
      return jsonResp({ date, events: events || {} }, 200, { 'Access-Control-Allow-Origin': '*' });
    }

    // GET /api/activity/snapshot?user=DISCORD_USER_ID — current friend statuses
    if (url.pathname === '/api/activity/snapshot') {
      const userId = url.searchParams.get('user');
      if (!userId) return jsonResp({ error: 'user param required' }, 400);
      const snapshot = await fbGet('sc7/snapshots/' + userId);
      return jsonResp({ snapshot: snapshot || {} }, 200, { 'Access-Control-Allow-Origin': '*' });
    }

    // Discord interactions endpoint
    if (request.method !== 'POST') {
      return jsonResp({ error: 'POST only' }, 405);
    }

    // Verify signature
    const { verified, body } = await verifyDiscordSignature(request, env.DISCORD_PUBLIC_KEY);
    if (!verified) {
      return new Response('Invalid signature', { status: 401 });
    }

    const interaction = JSON.parse(body);

    // Handle PING (Discord verification handshake)
    if (interaction.type === PING) {
      return jsonResp({ type: PONG });
    }

    // Autocomplete — suggest the user's friends as they type /friend or /world.
    // Must answer within 3s and cannot be deferred, so it reads the cached snapshot only.
    if (interaction.type === APPLICATION_COMMAND_AUTOCOMPLETE) {
      return await handleAutocomplete(interaction);
    }

    // Handle slash commands AND button/menu clicks.
    // Everything is deferred: nearly all handlers do network I/O (VRChat API and/or Firebase),
    // and Discord kills the interaction if the initial response takes more than 3 seconds.
    // Deferring ACKs instantly, then we edit the (ephemeral) original with the real result.
    // A button/menu click is mapped to the same command handlers, so taps == typing.
    if (interaction.type === APPLICATION_COMMAND || interaction.type === MESSAGE_COMPONENT) {
      if (interaction.type === MESSAGE_COMPONENT) {
        const mapped = mapComponent(interaction);
        if (!mapped || !mapped.name) return deferEphemeral(); // unknown component — ack quietly
        interaction.data = { name: mapped.name, options: mapped.options };
      }
      const cmdName = interaction.data ? interaction.data.name : '';
      ctx.waitUntil((async () => {
        try {
          const result = await handleCommand(interaction, env);
          // Extract the message payload from the handler's Response
          const respBody = await result.clone().json();
          const d = respBody.data || {};
          await followUp(interaction.token, env.DISCORD_APP_ID, { content: d.content, embeds: d.embeds, components: d.components });
        } catch (e) {
          console.log('Deferred command error (' + cmdName + '): ' + e.message);
          await followUp(interaction.token, env.DISCORD_APP_ID, {
            embeds: [{ title: '❌ Error', description: e.message || 'Something went wrong.', color: 0xff4444, footer: { text: 'SC7 Bot v' + BOT_VERSION + ' • Made by Puro' } }],
          });
        }
      })());
      return deferEphemeral();
    }

    return jsonResp({ error: 'Unknown interaction type' }, 400);
  },

  // Cron trigger — runs every 5 minutes to poll VRC friend activity
  async scheduled(event, env, ctx) {
    // Make FIREBASE_BASE available (it's a constant, not a secret)
    const result = await pollAllUsers();
    console.log('Activity poll: ' + result.polled + ' users, ' + result.events + ' events');
  },
};
