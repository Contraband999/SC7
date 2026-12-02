// SC7 Discord Bot Worker — v2.3.1
// Cloudflare Worker that handles Discord slash commands for SC7.
// Mirrors all SC7 web app controls via Discord interactions.
//
// SETUP:
//   1. Create a Discord Application at discord.com/developers/applications
//   2. Cloudflare dashboard → this Worker → Settings → Variables → add secrets:
//        DISCORD_APP_ID        (Application ID from Discord)
//        DISCORD_PUBLIC_KEY    (Public Key from Discord)
//        DISCORD_BOT_TOKEN     (Bot token from Discord)
//        FIREBASE_URL          (Firebase Realtime DB URL)
//   3. Users link their VRChat account with /login in Discord
//   4. Set the Worker URL as the Interactions Endpoint URL in Discord app settings
//   5. Run the /register-commands route once to register slash commands
//
// CHANGELOG:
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

const BOT_VERSION = '2.3.1';
const VRC_BASE = 'https://api.vrchat.cloud/api/1';
const USER_AGENT = 'SC7-DiscordBot/2.2.2 (VRChat Activity Tracker; github.com/contraband999/SC7)';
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

// Discord response types
const PONG = 1;
const CHANNEL_MESSAGE = 4;
const DEFERRED_CHANNEL_MESSAGE = 5;

// Ephemeral flag — message only visible to the invoking user
const EPHEMERAL = 64;

// ── Slash command definitions ──
const COMMANDS = [
  {
    name: 'help',
    description: 'Show all available bot commands',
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
  },
  {
    name: 'friends',
    description: 'Show all VRChat friends with their current status',
  },
  {
    name: 'friend',
    description: 'Get detailed info about a specific friend',
    options: [{ name: 'name', description: 'Friend display name (partial match)', type: 3, required: true }],
  },
  {
    name: 'world',
    description: 'See what world a friend is in',
    options: [{ name: 'name', description: 'Friend display name (partial match)', type: 3, required: true }],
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
    description: 'Ban a device fingerprint',
    options: [
      { name: 'fingerprint', description: 'Device fingerprint to ban', type: 3, required: true },
      { name: 'reason', description: 'Reason for the ban', type: 3, required: false },
    ],
  },
  {
    name: 'unban',
    description: 'Unban a device fingerprint',
    options: [{ name: 'fingerprint', description: 'Device fingerprint to unban', type: 3, required: true }],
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

// Pending 2FA stored at separate top-level path so saveVrcCreds can't overwrite it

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

async function getVrcCreds(discordUserId) {
  const creds = await fbGet('sc7/discord-users/' + discordUserId);
  if (!creds || !creds.username || !creds.password) return null;
  return creds;
}

async function saveVrcCreds(discordUserId, username, password, authCookie) {
  const data = {
    username,
    password,
    linkedAt: new Date().toISOString(),
  };
  if (authCookie) data.authCookie = authCookie;
  await fbPut('sc7/discord-users/' + discordUserId, data);
}

async function saveVrcCookie(discordUserId, authCookie) {
  // Update just the cookie without overwriting creds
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
    } catch (e) { /* cookie expired or invalid — fall through to Basic auth */ }
  }

  // 4. Fall back to Basic auth (username + password)
  if (!creds.username || !creds.password) {
    throw new Error('Your session expired. Use `/login` or `/session` to re-authenticate.');
  }

  const authStr = b64Encode(creds.username + ':' + creds.password);
  const r = await fetchWithTimeout(VRC_BASE + '/auth/user', {
    headers: {
      'User-Agent': USER_AGENT,
      Authorization: 'Basic ' + authStr,
      Accept: 'application/json',
    },
  });

  const data = await r.json();

  if (data.requiresTwoFactorAuth) {
    throw new Error('Your VRChat session expired and requires 2FA verification. Use `/login` to re-authenticate, then `/verify` with the code.');
  }

  if (r.status !== 200) {
    const errMsg = data.error ? data.error.message || data.error : (data.message || 'Unknown');
    throw new Error('VRC login failed: ' + errMsg + '. Use `/login` or `/session` to re-authenticate.');
  }

  const cookie = extractAuthCookie(r);
  _vrcSessions[discordUserId] = { cookie, expiry: Date.now() + 3600000 };
  // Persist the new cookie
  await saveVrcCookie(discordUserId, cookie);
  return cookie;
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

function reply(content, embeds = [], flags = 0) {
  const data = {};
  if (content) data.content = content;
  if (embeds.length) data.embeds = embeds;
  if (flags) data.flags = flags;
  return jsonResp({ type: CHANNEL_MESSAGE, data });
}

function ephemeralReply(content, embeds = []) {
  return reply(content, embeds, EPHEMERAL);
}

function deferReply() {
  return jsonResp({ type: DEFERRED_CHANNEL_MESSAGE });
}

function deferEphemeral() {
  return jsonResp({ type: DEFERRED_CHANNEL_MESSAGE, data: { flags: EPHEMERAL } });
}

// Follow up on a deferred interaction by editing the original response
async function followUp(interactionToken, appId, embeds) {
  const url = 'https://discord.com/api/v10/webhooks/' + appId + '/' + interactionToken + '/messages/@original';
  try {
    const r = await fetch(url, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ embeds: embeds, flags: EPHEMERAL }),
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

// ── Command handlers ──
async function handleCommand(interaction, env) {
  const { name } = interaction.data;
  const opts = {};
  if (interaction.data.options) {
    for (const o of interaction.data.options) opts[o.name] = o.value;
  }
  const discordUserId = interaction.member ? interaction.member.user.id : (interaction.user ? interaction.user.id : null);
  const isGuild = !!interaction.guild_id; // true if used in a server, false if DM

  // DM-only enforcement — only /help works in servers
  if (isGuild && name !== 'help') {
    return ephemeralReply(null, [embed(
      '🔒 DMs Only',
      'This bot works in **Direct Messages** only.\n\nSend me a DM and use your commands there — it\'s private and secure.\n\n💡 Right-click (or long-press) my name → **Message** to start.',
      0xfbbf24
    )]);
  }

  // Server membership gate — must be in the home server to use any command in DMs
  if (!isGuild && name !== 'help') {
    const isMember = await isServerMember(discordUserId, env);
    if (!isMember) {
      return ephemeralReply(null, [embed(
        '🚫 Access Denied',
        'You need to be a member of the SC7 server to use this bot.\n\nIf you were removed or left, you\'ll need an invite to rejoin.',
        0xff4444
      )]);
    }
  }

  // Rate limit check (exempt help/status/whoami)
  if (!['help', 'status', 'whoami'].includes(name)) {
    if (!checkRateLimit(discordUserId)) {
      return ephemeralReply(null, [embed('⏳ Slow Down', 'Please wait a few seconds between commands.', 0xfbbf24)]);
    }
  }

  try {
    switch (name) {
      case 'help':
        return cmdHelp(isGuild);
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
        return await cmdOnline(discordUserId);
      case 'friends':
        return await cmdFriends(discordUserId);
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
        return await cmdBan(opts.fingerprint, opts.reason);
      case 'unban':
        return await cmdUnban(opts.fingerprint);
      case 'logs':
        return await cmdLogs(opts.count || 10);
      case 'sessions':
        return await cmdSessions();
      case 'status':
        return await cmdStatus(discordUserId);
      default:
        return reply('Unknown command. Use `/help` to see available commands.');
    }
  } catch (e) {
    const isAuth = e.message && e.message.includes('/login');
    return isAuth
      ? ephemeralReply(null, [embed('🔐 Not Linked', e.message, 0xfbbf24)])
      : reply(null, [embed('❌ Error', e.message || 'Something went wrong. Try again.', 0xff4444)]);
  }
}

// /help — context-aware: in servers it tells people to DM, in DMs it shows full command list
function cmdHelp(isGuild) {
  // In a server: just tell them to DM the bot
  if (isGuild) {
    return ephemeralReply(null, [embed(
      '📖 SC7 Bot',
      '**This bot works in DMs only** for your privacy and security.\n\n' +
      '**How to use:**\n' +
      '1. Right-click (or long-press) my name\n' +
      '2. Tap **Message**\n' +
      '3. Use `/help` in our DM to see all commands\n\n' +
      'Each person gets their own private session — your VRChat data stays between you and the bot.',
      0x9333ea
    )]);
  }

  // In DMs: show full command list
  const sections = [
    {
      name: '🔐 Account',
      value: [
        '`/login` — Link your VRChat account',
        '`/verify <code>` — Complete 2FA verification',
        '`/relogin` — Retry login after confirming email',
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
      name: '🔑 Codes & Moderation',
      value: [
        '`/codes` — List dev codes',
        '`/addcode <code> <nick>` — Add a code',
        '`/removecode <code>` — Remove a code',
        '`/bans` — List bans',
        '`/ban <fp> [reason]` — Ban a device',
        '`/unban <fp>` — Unban a device',
      ].join('\n'),
    },
    {
      name: '🛠️ System',
      value: [
        '`/logs [count]` — Recent logs',
        '`/sessions` — Active sessions',
        '`/status` — Bot & system info',
        '`/help` — This message',
      ].join('\n'),
    },
  ];

  const e = embed(
    '📖 SC7 Bot Commands',
    'All commands work here in DMs — your data stays private.',
    0x9333ea,
    sections
  );
  return reply(null, [e]);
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

      // Save creds now (they're valid, just need 2FA)
      await saveVrcCreds(discordUserId, username, password);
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
        // Save creds so /relogin can retry
        await saveVrcCreds(discordUserId, username, password);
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
    await saveVrcCreds(discordUserId, username, password, cookie);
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
      if (data.verified === true || r.status === 200) {
        // Update cookie if a new one was set
        const newCookie = extractAuthCookie(r);
        const finalCookie = newCookie || pending.cookie;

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

// /relogin — retry login after confirming VRChat's "new location" email
async function cmdRelogin(discordUserId) {
  if (!discordUserId) return ephemeralReply(null, [embed('❌ Error', 'Could not identify your Discord account.', 0xff4444)]);

  // Get saved creds from Firebase
  const creds = await getVrcCreds(discordUserId);
  if (!creds || !creds.username || !creds.password) {
    return ephemeralReply(null, [embed('❌ No Saved Credentials', 'No saved login found. Use `/login` first.', 0xff4444)]);
  }

  try {
    const authStr = b64Encode(creds.username + ':' + creds.password);
    const r = await fetchWithTimeout(VRC_BASE + '/auth/user', {
      headers: { 'User-Agent': USER_AGENT, Authorization: 'Basic ' + authStr, Accept: 'application/json' },
    });

    const data = await r.json();

    // 2FA required
    if (data.requiresTwoFactorAuth) {
      const cookie = extractAuthCookie(r);
      if (!cookie) {
        return ephemeralReply(null, [embed('❌ Login Error', 'VRChat did not return a session cookie. Try again or use `/session`.', 0xff4444)]);
      }
      await savePending2FA(discordUserId, cookie, creds.username);

      const methods = data.requiresTwoFactorAuth || [];
      const hasEmail = methods.includes('emailOtp');
      const hasTotp = methods.includes('totp');
      let instructions = '**' + creds.username + '** requires two-factor authentication.\n\n';
      if (hasEmail) instructions += '📧 A verification code has been sent to your email.\n';
      if (hasTotp) instructions += '🔑 Use the code from your authenticator app.\n';
      instructions += '\nUse `/verify <code>` to complete login.\n\n⏱️ You have **10 minutes** before the code expires.';

      return ephemeralReply(null, [embed('🔐 Verification Required', instructions, 0xfbbf24)]);
    }

    if (r.status !== 200) {
      const errMsg = data.error ? (data.error.message || JSON.stringify(data.error)) : (data.message || 'Unknown error');
      const errLower = errMsg.toLowerCase();

      if (errLower.includes('new location') || errLower.includes('unusual location') || errLower.includes('verify your email') || errLower.includes('check your email')) {
        return ephemeralReply(null, [embed(
          '📧 Still Needs Verification',
          'VRChat is still asking for email confirmation.\n\n' +
          '**Make sure you:**\n' +
          '1️⃣ Clicked the link in the **latest** email (check spam too)\n' +
          '2️⃣ Waited at least **30 seconds** after clicking\n' +
          '3️⃣ Then try `/relogin` again\n\n' +
          '💡 *If this keeps failing, use `/session` with your browser cookie instead.*',
          0xfbbf24
        )]);
      }

      if (errLower.includes('too many') || errLower.includes('rate limit')) {
        return ephemeralReply(null, [embed(
          '🚫 Too Many Attempts',
          'VRChat blocked further login attempts temporarily.\n\n' +
          '⏳ Wait **15–30 minutes** then try `/relogin` again.\n' +
          '🌐 Or use `/session` with your browser cookie to bypass this completely.',
          0xff6b6b
        )]);
      }

      return ephemeralReply(null, [embed('❌ Login Failed', 'VRChat says: **' + errMsg + '**\n\nTry `/login` again or use `/session`.', 0xff4444)]);
    }

    // Success!
    const cookie = extractAuthCookie(r);
    await saveVrcCreds(discordUserId, creds.username, creds.password, cookie);
    _vrcSessions[discordUserId] = { cookie, expiry: Date.now() + 3600000 };
    await clearPending2FA(discordUserId);

    const displayName = data.displayName || creds.username;
    return ephemeralReply(null, [embed(
      '✅ Login Successful',
      '**' + displayName + '** is now linked!\n\nThe new location was verified and login went through. All VRC commands are ready.\n\n💡 *This message is only visible to you.*',
      0x4eff8a
    )]);

  } catch (e) {
    return ephemeralReply(null, [embed('❌ Error', 'Could not reach VRChat API: ' + e.message, 0xff4444)]);
  }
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
async function cmdOnline(discordUserId) {
  const cookie = await vrcLogin(discordUserId);
  const online = await vrcFetchFriends(cookie, false);
  if (!online.length) return reply(null, [embed('🟢 Online Friends', 'No friends currently online.', 0x666666)]);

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
  return reply(null, embeds.slice(0, 10));
}

// /friends
async function cmdFriends(discordUserId) {
  const cookie = await vrcLogin(discordUserId);
  const all = await getAllFriends(cookie);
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
  return reply(null, [embed('👥 All Friends (' + all.length + ')', chunks[0], 0x9333ea)]);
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

// /activity
async function cmdActivity(count, discordUserId) {
  // Pull from Firebase activity logs
  const data = await fbGet('sc7/logs');
  if (!data) return reply(null, [embed('📋 Activity', 'No activity logs found.', 0x666666)]);

  // Flatten and sort
  const entries = [];
  if (Array.isArray(data)) {
    data.forEach((e) => { if (e) entries.push(e); });
  } else {
    Object.values(data).forEach((e) => { if (e) entries.push(e); });
  }

  entries.sort((a, b) => (b.ts || b.timestamp || '').localeCompare(a.ts || a.timestamp || ''));
  const recent = entries.slice(0, Math.min(count, 25));

  if (!recent.length) return reply(null, [embed('📋 Activity', 'No recent activity.', 0x666666)]);

  const lines = recent.map((e) => {
    const time = e.ts || e.timestamp || '?';
    const short = time.length > 16 ? time.substring(11, 16) : time;
    const icon = e.icon || '•';
    return '`' + short + '` ' + icon + ' ' + (e.text || e.type || 'event');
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

// /codes
async function cmdCodes() {
  const codes = await fbGet('sc7/codes');
  if (!codes || (!Array.isArray(codes) && !Object.keys(codes).length)) {
    return reply(null, [embed('🔑 Dev Codes', 'No codes found.', 0x666666)]);
  }

  const list = Array.isArray(codes) ? codes : Object.values(codes);
  const lines = list.map((c, i) => {
    const code = typeof c === 'string' ? c : (c.code || c.id || '?');
    const nick = c.nickname || c.nick || '';
    const disabled = c.disabled ? ' ~~(disabled)~~' : '';
    return '`' + (i + 1) + '.` **' + code + '**' + (nick ? ' — ' + nick : '') + disabled;
  });

  return reply(null, [embed('🔑 Dev Codes (' + list.length + ')', lines.join('\n'), 0xfbbf24)]);
}

// /addcode
async function cmdAddCode(code, nickname) {
  const existing = (await fbGet('sc7/codes')) || [];
  const list = Array.isArray(existing) ? existing : Object.values(existing);
  list.push({ code, nickname, disabled: false });
  await fbPut('sc7/codes', list);
  return reply(null, [embed('✅ Code Added', '**' + code + '** — ' + nickname, 0x4eff8a)]);
}

// /removecode
async function cmdRemoveCode(code) {
  const existing = (await fbGet('sc7/codes')) || [];
  const list = Array.isArray(existing) ? existing : Object.values(existing);
  const filtered = list.filter((c) => (typeof c === 'string' ? c : c.code) !== code);
  if (filtered.length === list.length) {
    return reply(null, [embed('❌ Not Found', 'Code "' + code + '" not found.', 0xff6b6b)]);
  }
  await fbPut('sc7/codes', filtered);
  return reply(null, [embed('🗑️ Code Removed', '**' + code + '** has been removed.', 0xff6b6b)]);
}

// /bans
async function cmdBans() {
  const bans = await fbGet('sc7/bans');
  if (!bans || !Object.keys(bans).length) {
    return reply(null, [embed('🚫 Bans', 'No bans found.', 0x666666)]);
  }

  const entries = Object.entries(bans);
  const lines = entries.map(([fp, info]) => {
    const reason = (typeof info === 'object' && info.reason) ? ' — ' + info.reason : '';
    const ts = (typeof info === 'object' && info.ts) ? ' `' + info.ts.substring(0, 10) + '`' : '';
    return '`' + fp.substring(0, 12) + '…`' + reason + ts;
  });

  return reply(null, [embed('🚫 Bans (' + entries.length + ')', lines.join('\n'), 0xff4444)]);
}

// /ban
async function cmdBan(fingerprint, reason) {
  await fbPut('sc7/bans/' + fingerprint, {
    reason: reason || 'Banned via Discord bot',
    ts: new Date().toISOString(),
    source: 'discord-bot',
  });
  return reply(null, [embed('🚫 Banned', '`' + fingerprint + '`' + (reason ? '\nReason: ' + reason : ''), 0xff4444)]);
}

// /unban
async function cmdUnban(fingerprint) {
  await fbDelete('sc7/bans/' + fingerprint);
  return reply(null, [embed('✅ Unbanned', '`' + fingerprint + '` has been unbanned.', 0x4eff8a)]);
}

// /logs
async function cmdLogs(count) {
  const logs = await fbGet('sc7/logs');
  if (!logs) return reply(null, [embed('📜 Logs', 'No logs found.', 0x666666)]);

  const entries = [];
  if (Array.isArray(logs)) {
    logs.forEach((e) => { if (e) entries.push(e); });
  } else {
    Object.values(logs).forEach((e) => { if (e) entries.push(e); });
  }

  entries.sort((a, b) => (b.ts || b.timestamp || '').localeCompare(a.ts || a.timestamp || ''));
  const recent = entries.slice(0, Math.min(count, 25));

  if (!recent.length) return reply(null, [embed('📜 Logs', 'No log entries.', 0x666666)]);

  const lines = recent.map((e) => {
    const time = (e.ts || e.timestamp || '').substring(0, 16).replace('T', ' ');
    const type = e.type || e.action || 'log';
    const msg = e.text || e.message || e.detail || '';
    return '`' + time + '` [' + type + '] ' + msg;
  });

  return reply(null, [embed('📜 Recent Logs (' + recent.length + ')', lines.join('\n'), 0xa78bfa)]);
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

// ── Utility ──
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

    // Handle slash commands
    if (interaction.type === APPLICATION_COMMAND) {
      const cmdName = interaction.data ? interaction.data.name : '';
      // Defer slow commands (VRChat API calls) to avoid Discord 3s timeout
      if (['login', 'verify', 'relogin'].includes(cmdName)) {
        ctx.waitUntil((async () => {
          try {
            const result = await handleCommand(interaction, env);
            // Extract content/embeds from the response body
            const respBody = await result.clone().json();
            const d = respBody.data || {};
            const payload = { flags: EPHEMERAL };
            if (d.content) payload.content = d.content;
            if (d.embeds && d.embeds.length) payload.embeds = d.embeds;
            await followUp(interaction.token, env.DISCORD_APP_ID, payload);
          } catch (e) {
            console.log('Deferred command error (' + cmdName + '): ' + e.message);
            await followUp(interaction.token, env.DISCORD_APP_ID, [
              { title: '❌ Error', description: e.message || 'Something went wrong.', color: 0xff4444, footer: { text: 'Made by Puro' } }
            ]);
          }
        })());
        return deferEphemeral();
      }
      return await handleCommand(interaction, env);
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
