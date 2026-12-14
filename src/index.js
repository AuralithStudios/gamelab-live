/* =====================================================================
   GameLab live backend  (Cloudflare Worker + Durable Object)

   Supabase is used ONLY for: login sessions, profiles, coins, inventory,
   board-game records and all-time leaderboards.  Everything live (rooms,
   presence, positions, pokes) lives in memory inside the Room Durable Object
   and is never written to Supabase.

   Routes
     GET  /                 health check
     GET  /ws/<room>?key=   WebSocket. The session token travels in the
                            Sec-WebSocket-Protocol header as  "gg.<token>"
                            and is verified against Supabase BEFORE the socket
                            is handed to a room.
     GET  /times?game=&track=   best times (cached 30 s, so Supabase is barely touched)
     POST /times            save a finished-race time (one Supabase insert, username
                            comes from the verified token, never from the client)
     POST /poke             tell other players "something changed, refetch"

   Secrets (Cloudflare dashboard > Worker > Settings > Variables and Secrets):
     SUPABASE_SERVICE_ROLE_KEY   (Secret)
   Plain var (already in wrangler.jsonc):
     SUPABASE_URL
   ===================================================================== */
import { DurableObject } from 'cloudflare:workers';

/* ---------- CORS: open on purpose so the game works inside sandboxed iframes (Google Sites) ---------- */
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'content-type',
  'Access-Control-Max-Age': '86400',
};
const json = (obj, status = 200, extra = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { ...CORS, 'Content-Type': 'application/json', ...extra } });

const ROOM_RE = /^[A-Za-z0-9_:-]{1,64}$/;
const KEY_RE = /^[A-Za-z0-9_-]{1,40}$/;
const NAME_RE = /^[a-z0-9_]{3,16}$/;
const TIME_RULES = {                       // same limits the game's own SQL/JS checks use
  apex: { tracks: 4, min: 75000 },
  onlyup: { tracks: 1, min: 45000 },
};
const MAX_TIME_MS = 3600000;

/* ---------- Supabase REST helper (server side only, service role) ---------- */
function sbFetch(env, path, init = {}) {
  const key = env.SUPABASE_SERVICE_ROLE_KEY || '';
  const headers = { apikey: key, ...(init.headers || {}) };
  if (key.startsWith('eyJ')) headers.Authorization = 'Bearer ' + key;     // legacy JWT keys; new sb_secret_ keys use apikey only
  return fetch(String(env.SUPABASE_URL).replace(/\/+$/, '') + '/rest/v1/' + path, { ...init, headers });
}
async function sha256Hex(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/* ---------- token check: your custom sessions table (token_hash -> player) ---------- */
const authCache = new Map();               // per-isolate, 2 minutes: one Supabase lookup per login, not per message
async function verifyToken(env, token) {
  if (typeof token !== 'string' || !/^[a-f0-9]{64}$/.test(token)) return null;
  const hash = await sha256Hex(token);
  const hit = authCache.get(hash);
  if (hit && hit.exp > Date.now()) return hit.user;
  const r1 = await sbFetch(env, `sessions?token_hash=eq.${hash}&select=player_id&limit=1`);
  if (!r1.ok) throw new Error('session lookup failed ' + r1.status);
  const s = (await r1.json())[0];
  if (!s) { authCache.delete(hash); return null; }
  const r2 = await sbFetch(env, `players?id=eq.${encodeURIComponent(s.player_id)}&select=id,username,username_lc,banned&limit=1`);
  if (!r2.ok) throw new Error('player lookup failed ' + r2.status);
  const p = (await r2.json())[0];
  if (!p || p.banned) { authCache.delete(hash); return null; }
  const user = { id: p.id, username: p.username, lc: p.username_lc };
  if (authCache.size > 2000) authCache.clear();
  authCache.set(hash, { user, exp: Date.now() + 120000 });
  return user;
}

/* ---------- small per-isolate rate limiters ---------- */
const buckets = new Map();
function limited(name, who, max, windowMs) {
  const k = name + ':' + who, now = Date.now();
  let b = buckets.get(k);
  if (!b || now - b.t > windowMs) { b = { t: now, n: 0 }; buckets.set(k, b); if (buckets.size > 5000) buckets.clear(); }
  return ++b.n > max;
}

/* =====================================================================
   HTTP entry point
   ===================================================================== */
export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    const url = new URL(request.url);
    try {
      if (url.pathname === '/') return json({ ok: true, service: 'gamelab-live' });
      if (url.pathname.startsWith('/ws/')) return await handleSocket(request, env, url);
      if (url.pathname === '/times' && request.method === 'GET') return await getTimes(url, env);
      if (url.pathname === '/times' && request.method === 'POST') return await postTime(request, env);
      if (url.pathname === '/poke' && request.method === 'POST') return await postPoke(request, env);
      // TEMPORARY DEBUG ROUTE: delete this block once online rooms work.
      if (url.pathname === '/debug') {
        const k = String(env.SUPABASE_SERVICE_ROLE_KEY || '');
        let status = 'not tested';
        try { status = (await sbFetch(env, 'sessions?select=token_hash&limit=1')).status; } catch (e) { status = 'error: ' + (e && e.message); }
        return json({ hasUrl: !!env.SUPABASE_URL, project: String(env.SUPABASE_URL || '').replace(/^https?:\/\//, '').split('.')[0], keyLength: k.length, keyStart: k.slice(0, 7), supabaseStatus: status });
      }
      return json({ ok: false, error: 'Not found.' }, 404);
    } catch (e) {
      console.error('worker error', e && e.stack || e);
      return json({ ok: false, error: 'Something went wrong. Try again.' }, 500);
    }
  },
};

async function readBody(request) {
  try { return JSON.parse(await request.text()); } catch (e) { return null; }
}

/* ---------- WebSocket: verify the token, then hand the socket to the room ---------- */
async function handleSocket(request, env, url) {
  if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') return json({ ok: false, error: 'WebSocket only.' }, 426);
  let room;
  try { room = decodeURIComponent(url.pathname.slice(4)); } catch (e) { return new Response('Bad room', { status: 400 }); }
  const key = url.searchParams.get('key') || '';
  if (!ROOM_RE.test(room) || !KEY_RE.test(key)) return new Response('Bad room', { status: 400 });

  const proto = (request.headers.get('Sec-WebSocket-Protocol') || '').split(',').map((s) => s.trim()).find((s) => s.startsWith('gg.'));
  let user = null;
  try { user = proto ? await verifyToken(env, proto.slice(3)) : null; }
  catch (e) { console.error('verify failed', e && e.message); return new Response('Login check unavailable', { status: 503 }); }
  if (!user) return new Response('Please log in again.', { status: 401 });
  if (room.startsWith('u-') && room !== 'u-' + user.lc) return new Response('Not your hub', { status: 403 });

  const stub = env.ROOM.get(env.ROOM.idFromName(room));
  const req = new Request(request);
  req.headers.set('X-GG-User', user.username);          // set by us, so a client can never spoof it
  req.headers.set('X-GG-Room', room);
  req.headers.set('X-GG-Key', key);
  req.headers.set('X-GG-Proto', proto);
  return stub.fetch(req);
}

/* ---------- leaderboard times ---------- */
const timesCache = new Map();
async function getTimes(url, env) {
  const game = url.searchParams.get('game') || '';
  const track = parseInt(url.searchParams.get('track') || '0', 10);
  const rule = TIME_RULES[game];
  if (!rule || !(track >= 0 && track < rule.tracks)) return json({ ok: false, error: 'Bad request.' }, 400);
  const k = game + ':' + track, hit = timesCache.get(k);
  if (hit && hit.exp > Date.now()) return json({ ok: true, rows: hit.rows }, 200, { 'Cache-Control': 'public, max-age=20' });
  const r = await sbFetch(env, `times?game=eq.${game}&track=eq.${track}&select=username,time_ms&order=time_ms.asc&limit=60`);
  if (!r.ok) return json({ ok: false, error: 'Could not load times.' }, 502);
  const rows = await r.json();
  timesCache.set(k, { rows, exp: Date.now() + 30000 });
  return json({ ok: true, rows }, 200, { 'Cache-Control': 'public, max-age=20' });
}

/* The ONE Supabase write for a finished race / climb. The username is the verified one. */
async function postTime(request, env) {
  const b = await readBody(request);
  if (!b) return json({ ok: false, error: 'Bad request.' }, 400);
  let user;
  try { user = await verifyToken(env, b.token); } catch (e) { return json({ ok: false, error: 'Login check unavailable. Try again.' }, 503); }
  if (!user) return json({ ok: false, error: 'Please log in again.', auth: true }, 401);
  const game = String(b.game || ''), rule = TIME_RULES[game];
  if (!rule) return json({ ok: false, error: 'Unknown game.' }, 400);
  const track = Math.trunc(Number(b.track) || 0), car = Math.max(0, Math.min(3, Math.trunc(Number(b.car) || 0)));
  const ms = Math.round(Number(b.time_ms));
  if (!(track >= 0 && track < rule.tracks)) return json({ ok: false, error: 'Bad track.' }, 400);
  if (!(ms >= rule.min && ms <= MAX_TIME_MS)) return json({ ok: false, error: 'That time is not valid, so it was not saved.' }, 400);
  if (limited('time', user.lc, 6, 60000)) return json({ ok: false, error: 'Slow down a little.' }, 429);
  const r = await sbFetch(env, 'times', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Prefer: 'return=minimal' },
    body: JSON.stringify({ game, track, username: user.username, car, time_ms: ms }),
  });
  if (!r.ok) { console.error('times insert failed', r.status, await r.text()); return json({ ok: false, error: 'Could not save your time.' }, 502); }
  timesCache.delete(game + ':' + track);
  return json({ ok: true });
}

/* ---------- poke: "your game / lobby changed, refetch" (replaces 2.5 s database polling) ---------- */
async function postPoke(request, env) {
  const b = await readBody(request);
  if (!b) return json({ ok: false, error: 'Bad request.' }, 400);
  let user;
  try { user = await verifyToken(env, b.token); } catch (e) { return json({ ok: false, error: 'Login check unavailable.' }, 503); }
  if (!user) return json({ ok: false, error: 'Please log in again.', auth: true }, 401);
  if (limited('poke', user.lc, 90, 60000)) return json({ ok: false, error: 'Too many.' }, 429);
  const targets = [...new Set((Array.isArray(b.to) ? b.to : []).slice(0, 4).map((n) => String(n || '').toLowerCase()).filter((n) => NAME_RE.test(n) && n !== user.lc))];
  const payload = JSON.stringify({ from: user.username, id: String(b.id || '').slice(0, 64), id2: String(b.id2 || '').slice(0, 64), kind: String(b.kind || '').slice(0, 24) });
  await Promise.all(targets.map((n) => env.ROOM.get(env.ROOM.idFromName('u-' + n)).fetch('https://room/poke', { method: 'POST', body: payload }).catch(() => null)));
  return json({ ok: true });
}

/* =====================================================================
   Room Durable Object
   One instance per room name (apex-ABC12, arena-XYZ, gl-arc-kart-K4F2P, u-<username> ...).
   Uses the WebSocket Hibernation API: while a room is quiet the object is evicted from memory and
   costs nothing; sockets stay connected and wake it only when a message arrives.
   All live state is here in memory (per-socket attachment); nothing touches Supabase.
   ===================================================================== */
const ROOM_CAP = (room) => room.startsWith('apex-') ? 8 : room.startsWith('arena-') ? 6 : room.startsWith('u-') ? 6 : 12;
const STAMP_K = new Set(['pos', 'fin', 'dead', 'u']);   // events whose payload.k is "the sender's key"

function cleanMeta(m, att) {
  const out = {};
  if (m && typeof m === 'object' && !Array.isArray(m)) {
    let n = 0;
    for (const k of Object.keys(m)) {
      if (++n > 24) break;
      if (!/^[A-Za-z0-9_]{1,16}$/.test(k)) continue;
      const v = m[k];
      if (typeof v === 'number' && isFinite(v)) out[k] = v;
      else if (typeof v === 'boolean') out[k] = v;
      else if (typeof v === 'string') out[k] = v.slice(0, 40);
    }
  }
  out.name = att.user;                       // verified name, never the client's claim
  if ('t' in out) out.t = att.joined;        // server clock decides who is the host (earliest joiner)
  if ('at' in out) out.at = att.joined;
  return out;
}

export class Room extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.rate = new Map();
    // keep-alive pings are answered by the runtime without waking the object
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/poke' && request.method === 'POST') {
      let payload = {};
      try { payload = JSON.parse(await request.text()); } catch (e) { /* ignore */ }
      this.relay({ t: 'bc', ev: 'poke', payload }, null);
      return new Response('ok');
    }
    if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') return new Response('Expected a WebSocket', { status: 426 });

    const room = request.headers.get('X-GG-Room') || '';
    const user = request.headers.get('X-GG-User') || '';
    const key = request.headers.get('X-GG-Key') || '';
    const proto = request.headers.get('X-GG-Proto') || '';
    if (!user || !key) return new Response('Unauthorized', { status: 401 });

    // same key reconnecting: drop the stale socket first
    let others = 0;
    for (const w of this.ctx.getWebSockets()) {
      const a = w.deserializeAttachment();
      if (a && a.key === key) { try { w.close(4000, 'replaced'); } catch (e) { /* already closed */ } }
      else if (w.readyState === 1) others++;
    }
    if (others >= ROOM_CAP(room)) return new Response('Room is full', { status: 409 });

    const pair = new WebSocketPair();
    const client = pair[0], server = pair[1];
    this.ctx.acceptWebSocket(server);        // hibernation API
    server.serializeAttachment({ key, user, joined: Date.now(), meta: null });
    return new Response(null, { status: 101, webSocket: client, headers: proto ? { 'Sec-WebSocket-Protocol': proto } : {} });
  }

  async webSocketMessage(ws, message) {
    if (typeof message !== 'string' || message.length > 6000) return;
    const now = Date.now();
    let r = this.rate.get(ws);
    if (!r || now - r.t >= 1000) { r = { t: now, n: 0 }; this.rate.set(ws, r); }
    if (++r.n > 60) return;                  // 60 msgs/sec/socket is far above what any game here sends
    let m;
    try { m = JSON.parse(message); } catch (e) { return; }
    if (!m || typeof m !== 'object') return;
    const att = ws.deserializeAttachment();
    if (!att) return;

    if (m.t === 'track') {                   // my "presence" info (name, car, team...)
      att.meta = cleanMeta(m.meta, att);
      if (JSON.stringify(att).length > 1900) att.meta = { name: att.user };
      ws.serializeAttachment(att);
      this.relayPresence(null);
    } else if (m.t === 'bc') {               // broadcast to everyone else in the room
      const ev = String(m.ev || '');
      if (!/^[A-Za-z0-9_]{1,16}$/.test(ev)) return;
      let payload = m.payload;
      if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
        if ('name' in payload) payload.name = att.user;
        if ('from' in payload) payload.from = att.key;
        if (STAMP_K.has(ev) && 'k' in payload) payload.k = att.key;
      }
      this.relay({ t: 'bc', ev, payload }, ws);
    }
  }

  async webSocketClose(ws, code) {
    this.rate.delete(ws);
    try { ws.close(code >= 1000 && code < 5000 && code !== 1005 && code !== 1006 ? code : 1000, 'bye'); } catch (e) { /* already closed */ }
    this.relayPresence(ws);
  }

  async webSocketError(ws) {
    this.rate.delete(ws);
    try { ws.close(1011, 'error'); } catch (e) { /* ignore */ }
    this.relayPresence(ws);
  }

  presence(skip) {
    const st = {};
    for (const w of this.ctx.getWebSockets()) {
      if (w === skip || w.readyState !== 1) continue;
      const a = w.deserializeAttachment();
      if (a && a.meta) st[a.key] = [a.meta];   // same shape Supabase presenceState() used, so the game code is unchanged
    }
    return st;
  }
  relayPresence(skip) { this.relay({ t: 'presence', state: this.presence(skip) }, skip); }
  relay(obj, skip) {
    const s = JSON.stringify(obj);
    for (const w of this.ctx.getWebSockets()) {
      if (w === skip || w.readyState !== 1) continue;
      try { w.send(s); } catch (e) { /* socket closing */ }
    }
  }
}
