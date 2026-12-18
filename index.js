// DRIFTPLATE — «ночной гараж номеров». Vercel Serverless Function: сайт + API.
// База данных: Turso (LibSQL) через @libsql/client. Таблицы (dp_*) создаются автоматически.
//
// Аккаунты игроков (ник, пароль PBKDF2-SHA256 + соль, сессии, весь прогресс) хранятся в Turso.
// В браузере лежит только токен сессии и настройки.
//
// Переменные окружения (Vercel → Project → Settings → Environment Variables):
//   TURSO_DATABASE_URL, TURSO_AUTH_TOKEN — подключение к базе (обязательно)
//   ADMIN_FULL_USER / ADMIN_FULL_PASS — полный доступ     (по умолчанию: pitboss / Asphalt!Neon-7731)
//   ADMIN_VIEW_USER / ADMIN_VIEW_PASS — только просмотр   (по умолчанию: spotter / Spot-2048-view)
//   IP_SALT — соль для хэша IP (анти-мультиаккаунт, рефералы)
// Вход в админку: открыть сайт с адресом /#pit
// Пароли админов не хэшируются в базе: сравниваются с env через SHA-256 за постоянное время.
// ВАЖНО: в продакшене обязательно задайте свои значения.

import { createClient } from '@libsql/client/web';
import { webcrypto } from 'node:crypto';

const crypto = globalThis.crypto || webcrypto;

// ---------- адаптер Turso (LibSQL) → интерфейс Cloudflare D1 ----------
// prepare(sql).bind(...).first() / .all() / .run(), db.batch([...]) — как в D1.
// .all()/.run() и элементы batch возвращают { results: [...], meta: { changes, last_row_id } }.
let _client = null;
function getClient() {
  const url = process.env.TURSO_DATABASE_URL;
  if (!url) return null;
  if (!_client) {
    _client = createClient({
      // HTTP-транспорт без постоянного соединения — лучший вариант для serverless
      url: url.replace(/^libsql:/i, 'https:'),
      authToken: process.env.TURSO_AUTH_TOKEN || undefined,
    });
  }
  return _client;
}

const toPlain = (rs) => {
  const cols = rs.columns || [];
  const results = (rs.rows || []).map((row) => {
    const o = {};
    for (let i = 0; i < cols.length; i++) {
      let v = row[i];
      if (typeof v === 'bigint') v = Number(v);
      o[cols[i]] = v;
    }
    return o;
  });
  return {
    results,
    success: true,
    meta: {
      changes: Number(rs.rowsAffected || 0),
      last_row_id: rs.lastInsertRowid != null ? Number(rs.lastInsertRowid) : null,
    },
  };
};

class Stmt {
  constructor(client, sql, args) {
    this.c = client;
    this.sql = sql;
    this.args = args || [];
  }
  bind(...args) {
    return new Stmt(this.c, this.sql, args.map((a) => (a === undefined ? null : a)));
  }
  _q() {
    return { sql: this.sql, args: this.args };
  }
  async all() {
    return toPlain(await this.c.execute(this._q()));
  }
  async run() {
    return toPlain(await this.c.execute(this._q()));
  }
  async first(col) {
    const r = (await this.all()).results[0];
    if (!r) return null;
    return col ? r[col] : r;
  }
}

function makeDb(client) {
  return {
    prepare: (sql) => new Stmt(client, sql, []),
    // Транзакционный batch, как в D1: либо всё, либо ничего; changes() работает между операторами.
    async batch(stmts) {
      if (!stmts.length) return [];
      const readOnly = stmts.every((s) => /^\s*(select|pragma)\b/i.test(s.sql));
      const rs = await client.batch(stmts.map((s) => s._q()), readOnly ? 'read' : 'write');
      return rs.map(toPlain);
    },
  };
}

const ONLINE_MS = 75 * 1000;
const RESET_TTL = 24 * 3600 * 1000;
const CAP = 1e15; // максимум баксов у игрока (защита от Infinity/переполнения)
const MAX_BODY = 4096;
const MAX_BIG_BODY = 520000; // ping с прогрессом игрока
const MAX_STATE = 400000;
const SESSION_TTL = 90 * 86400000;
const PBKDF2_ITER = 100000; // не менять: иначе перестанут проходить уже сохранённые пароли
const EV_IDS = ['lucky', 'coins', 'rain'];
const NICK_RE = /^[a-z0-9а-яё_.\-]{3,20}$/;
const REF_MAX = 5, REF_BONUS = 300, REF_NEED = 3, REF_DAYS = 7, BONUS_CD = 22 * 3600000, NICK_PRICE = 25000, RENAME_CD = 3 * 86400000;
const refReward = (n) => 400 * 2 ** (Math.min(n, 5) - 1);
const DEF_ADMIN = { fu: 'pitboss', fp: 'Asphalt!Neon-7731', vu: 'spotter', vp: 'Spot-2048-view' };

const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
};
const json = (o, status = 200) =>
  new Response(JSON.stringify(o), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...SEC_HEADERS },
  });

// ---------- валидация ----------
const err = (code, status) => json({ error: code }, status);
const num = (v) => {
  if (typeof v !== 'number' && typeof v !== 'string') return 0;
  v = Number(v);
  if (!Number.isFinite(v)) return 0;
  return Math.min(CAP, Math.max(0, Math.round(v)));
};
const cleanNick = (v) => {
  if (typeof v !== 'string') return '';
  const n = v.trim().toLowerCase();
  return NICK_RE.test(n) ? n : '';
};
const validPass = (p) => typeof p === 'string' && p.length >= 6 && p.length <= 64;
const reservedNicks = (env) =>
  new Set([
    'admin', 'root', 'pitboss', 'spotter',
    String(env.ADMIN_FULL_USER || DEF_ADMIN.fu).toLowerCase(),
    String(env.ADMIN_VIEW_USER || DEF_ADMIN.vu).toLowerCase(),
  ]);

const enc = new TextEncoder();
async function digest(s) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(String(s))));
}
const hex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');
const fromHex = (h) => Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16)));
const randHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
async function same(a, b) {
  const [x, y] = await Promise.all([digest(a), digest(b)]);
  let r = 0;
  for (let i = 0; i < 32; i++) r |= x[i] ^ y[i];
  return r === 0;
}
async function pbkdf2(pass, saltHex) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: fromHex(saltHex), iterations: PBKDF2_ITER, hash: 'SHA-256' }, key, 256);
  return hex(new Uint8Array(bits));
}
async function ipHash(request, env) {
  const ip = (request.headers.get('x-real-ip') || String(request.headers.get('x-forwarded-for') || '').split(',')[0] || '').trim();
  return ip ? hex(await digest(ip + '|' + (env.IP_SALT || 'dpl'))).slice(0, 16) : '';
}
const lum = (h) => { const n = parseInt(h.slice(1), 16); return (0.299 * ((n >> 16) & 255) + 0.587 * ((n >> 8) & 255) + 0.114 * (n & 255)) / 255; };
const kvGet = async (db, k) => { const r = await db.prepare('SELECT v FROM dp_kv WHERE k=?').bind(k).first(); return r ? r.v : ''; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function adminRole(env, u, p) {
  if (typeof u !== 'string' || typeof p !== 'string' || u.length > 100 || p.length > 200) return null;
  const [a, b, c, d] = await Promise.all([
    same(u, env.ADMIN_FULL_USER || DEF_ADMIN.fu),
    same(p, env.ADMIN_FULL_PASS || DEF_ADMIN.fp),
    same(u, env.ADMIN_VIEW_USER || DEF_ADMIN.vu),
    same(p, env.ADMIN_VIEW_PASS || DEF_ADMIN.vp),
  ]);
  if (a && b) return 'full';
  if (c && d) return 'view';
  return null;
}

// Проверка и разбор прогресса игрока. Формат инвентаря: [id, редкость, текст, регион, k, цена].
function checkState(s) {
  if (typeof s !== 'string' || s.length > MAX_STATE) return null;
  let o;
  try { o = JSON.parse(s); } catch { return null; }
  if (!o || typeof o !== 'object' || o.v !== 1) return null;
  const bal = o.bal;
  if (typeof bal !== 'number' || !Number.isFinite(bal) || bal < 0 || bal > CAP) return null;
  if (!Array.isArray(o.inv) || o.inv.length > 3000) return null;
  let inv = 0;
  for (const x of o.inv) {
    if (!Array.isArray(x) || x.length !== 6 || !Number.isInteger(x[1]) || x[1] < 0 || x[1] > 6 ||
        typeof x[2] !== 'string' || x[2].length > 24 || !Number.isFinite(x[5]) || x[5] < 1) return null;
    inv += x[5];
  }
  return { bal: Math.round(bal), inv: Math.min(CAP, Math.round(inv)), opened: Math.max(0, Math.floor(Number(o.opened)) || 0) };
}

// ---------- база ----------
let initP = null;
function init(db) {
  if (!initP) {
    initP = (async () => {
      await db.batch([
        db.prepare('CREATE TABLE IF NOT EXISTS dp_presence (id TEXT PRIMARY KEY, ts INTEGER NOT NULL)'),
        db.prepare('CREATE INDEX IF NOT EXISTS dp_presence_ts ON dp_presence(ts)'),
        db.prepare("CREATE TABLE IF NOT EXISTS dp_players (nick TEXT PRIMARY KEY, bal INTEGER NOT NULL DEFAULT 0, inv INTEGER NOT NULL DEFAULT 0, ts INTEGER NOT NULL, created INTEGER NOT NULL, key TEXT NOT NULL DEFAULT '', pass_hash TEXT, pass_salt TEXT, state TEXT, rev INTEGER NOT NULL DEFAULT 0, writer TEXT)"),
        db.prepare('CREATE INDEX IF NOT EXISTS dp_players_bal ON dp_players(bal DESC)'),
        db.prepare('CREATE TABLE IF NOT EXISTS dp_cmds (id INTEGER PRIMARY KEY AUTOINCREMENT, nick TEXT NOT NULL, kind TEXT NOT NULL, amount INTEGER NOT NULL, ts INTEGER NOT NULL)'),
        db.prepare('CREATE INDEX IF NOT EXISTS dp_cmds_nick ON dp_cmds(nick)'),
        db.prepare('CREATE TABLE IF NOT EXISTS dp_events (id TEXT PRIMARY KEY, power REAL NOT NULL, ends INTEGER NOT NULL)'),
        db.prepare('CREATE TABLE IF NOT EXISTS dp_resets (nick TEXT PRIMARY KEY, hash TEXT NOT NULL, ts INTEGER NOT NULL)'),
        db.prepare('CREATE TABLE IF NOT EXISTS dp_sessions (th TEXT PRIMARY KEY, nick TEXT NOT NULL, ts INTEGER NOT NULL)'),
        db.prepare('CREATE INDEX IF NOT EXISTS dp_sessions_nick ON dp_sessions(nick)'),
        db.prepare('CREATE TABLE IF NOT EXISTS dp_fails (nick TEXT PRIMARY KEY, n INTEGER NOT NULL, ts INTEGER NOT NULL)'),
        db.prepare('CREATE TABLE IF NOT EXISTS dp_refs (nick TEXT PRIMARY KEY, code TEXT UNIQUE NOT NULL, refby TEXT, cnt INTEGER NOT NULL DEFAULT 0, paid INTEGER NOT NULL DEFAULT 0)'),
        db.prepare('CREATE TABLE IF NOT EXISTS dp_kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)'),
      ]);
      // Автомиграция старой таблицы dp_players: данные не удаляются, недостающие колонки добавляются.
      const cols = [['pass_hash', 'TEXT'], ['pass_salt', 'TEXT'], ['state', 'TEXT'], ['rev', 'INTEGER NOT NULL DEFAULT 0'], ['writer', 'TEXT'],
        ['badge', 'INTEGER NOT NULL DEFAULT 0'], ['color', 'TEXT'], ['banned', 'INTEGER NOT NULL DEFAULT 0'], ['last_bonus', 'INTEGER NOT NULL DEFAULT 0'],
        ['streak', 'INTEGER NOT NULL DEFAULT 0'], ['nick_ts', 'INTEGER NOT NULL DEFAULT 0'], ['ip_hash', 'TEXT']];
      const have = new Set(((await db.prepare('PRAGMA table_info(dp_players)').all()).results || []).map((r) => String(r.name).toLowerCase()));
      for (const [name, type] of cols) {
        if (have.has(name)) continue;
        try {
          await db.prepare('ALTER TABLE dp_players ADD COLUMN ' + name + ' ' + type).run();
        } catch (e) {
          if (!/duplicate column/i.test(String((e && e.message) || e))) throw e;
        }
      }
    })().catch((e) => {
      initP = null;
      throw e;
    });
  }
  return initP;
}

const evMap = (rows, now) => {
  const o = { lucky: null, coins: null, rain: null };
  for (const r of rows || []) if (r.id in o) o[r.id] = { p: r.power, left: Math.max(0, r.ends - now) };
  return o;
};

async function snapshot(db, now, role) {
  const [on, pl, ev, tot] = await db.batch([
    db.prepare('SELECT COUNT(*) AS c FROM dp_presence WHERE ts>?').bind(now - ONLINE_MS),
    db.prepare('SELECT nick,bal,inv,ts,created,badge,banned,(pass_hash IS NULL) AS legacy FROM dp_players ORDER BY bal DESC, nick ASC LIMIT 1000'),
    db.prepare("SELECT id,power,ends FROM dp_events WHERE id!='reload' AND ends>?").bind(now),
    db.prepare('SELECT COUNT(*) AS c FROM dp_players'),
  ]);
  const players = pl.results.map((r) => {
    const ago = Math.max(0, now - r.ts);
    return { nick: r.nick, bal: r.bal, inv: r.inv, created: r.created, ago, on: ago <= ONLINE_MS, legacy: !!r.legacy, badge: !!r.badge, banned: !!r.banned };
  });
  return { role, online: on.results[0].c, total: tot.results[0].c, players, now, notice: await kvGet(db, 'notice'), ...evMap(ev.results, now) };
}

async function readBody(request, limit) {
  const len = Number(request.headers.get('content-length')) || 0;
  if (len > limit) return { status: 413 };
  let txt;
  try { txt = await request.text(); } catch { return { status: 400 }; }
  if (txt.length > limit) return { status: 413 };
  try {
    const b = JSON.parse(txt);
    if (!b || typeof b !== 'object' || Array.isArray(b)) return { status: 400 };
    return { b };
  } catch {
    return { status: 400 };
  }
}

// ---------- сессии ----------
async function newSession(db, nick, now) {
  const token = randHex(32);
  const th = hex(await digest(token));
  await db.batch([
    db.prepare('INSERT INTO dp_sessions(th,nick,ts) VALUES(?,?,?)').bind(th, nick, now),
    db.prepare('DELETE FROM dp_sessions WHERE nick=? AND th NOT IN (SELECT th FROM dp_sessions WHERE nick=? ORDER BY ts DESC LIMIT 10)').bind(nick, nick),
  ]);
  return token;
}
async function sessionNick(db, token, now) {
  if (typeof token !== 'string' || !/^[a-f0-9]{64}$/.test(token)) return '';
  const th = hex(await digest(token));
  const r = await db.prepare('SELECT nick,ts FROM dp_sessions WHERE th=?').bind(th).first();
  if (!r || now - r.ts > SESSION_TTL) return '';
  if (now - r.ts > 3600000) await db.prepare('UPDATE dp_sessions SET ts=? WHERE th=?').bind(now, th).run();
  return r.nick;
}
async function payload(db, nick, token) {
  const [row, cm] = await db.batch([
    db.prepare('SELECT state,rev,created FROM dp_players WHERE nick=?').bind(nick),
    db.prepare('SELECT id,kind,amount FROM dp_cmds WHERE nick=? ORDER BY id LIMIT 50').bind(nick),
  ]);
  const r = row.results[0];
  return json({ ok: true, nick, token, state: r.state || null, rev: r.rev || 0, created: r.created, cmds: cm.results });
}

// ---------- API ----------
async function handle(request, env, action) {
  const rb = await readBody(request, action === 'ping' || action === 'redeem' ? MAX_BIG_BODY : MAX_BODY);
  if (!rb.b) return err(rb.status === 413 ? 'too_large' : 'bad_json', rb.status);
  const b = rb.b;

  if (!env.DB) {
    // Понятная ошибка вместо «загадочного 503»: клиент и админка показывают, что именно не настроено.
    if (action === 'ping') return json({ online: 1, nodb: true, cmds: [], lucky: null, coins: null, rain: null, rl: 0 });
    if (action === 'top') return json({ top: [], rank: null, total: 0, nodb: true });
    return json({ error: 'nodb', message: 'База данных Turso не подключена: задайте TURSO_DATABASE_URL и TURSO_AUTH_TOKEN в Vercel' }, 503);
  }
  const db = env.DB, now = Date.now();
  try {
    await init(db);
  } catch (e) {
    return json({ error: 'dbinit', message: 'Не удалось подготовить базу Turso' }, 503);
  }

  switch (action) {
    case 'register': b._ih = await ipHash(request, env); return register(db, env, b, now);
    case 'login': return login(db, env, b, now);
    case 'logout': return logout(db, b);
    case 'session': return session(db, b, now);
    case 'ping': return ping(db, b, now);
    case 'top': return top(db, b, now);
    case 'redeem': return redeem(db, env, b, now);
    case 'admin': return admin(db, env, b, now);
    case 'bonus': return bonus(db, b, now);
    case 'ref': b._ih = await ipHash(request, env); return ref(db, b, now);
    case 'rename': return rename(db, env, b, now);
    default: return err('not_found', 404);
  }
}

async function register(db, env, b, now) {
  const nick = cleanNick(b.nick);
  if (!nick || reservedNicks(env).has(nick)) return err('bad_nick', 400);
  if (!validPass(b.pass)) return err('short_pass', 400);
  if (await db.prepare('SELECT 1 AS x FROM dp_players WHERE nick=?').bind(nick).first()) return err('taken', 409);
  if (b._ih && (await db.prepare('SELECT COUNT(*) AS c FROM dp_players WHERE ip_hash=? AND created>?').bind(b._ih, now - 86400000).first()).c >= 3) return err('too_many', 429);
  const salt = randHex(16), hash = await pbkdf2(b.pass, salt);
  try {
    await db.batch([
      db.prepare('DELETE FROM dp_refs WHERE nick=?').bind(nick),
      db.prepare('DELETE FROM dp_sessions WHERE nick=?').bind(nick),
      db.prepare('DELETE FROM dp_cmds WHERE nick=?').bind(nick),
      db.prepare('DELETE FROM dp_resets WHERE nick=?').bind(nick),
      db.prepare("INSERT INTO dp_players(nick,bal,inv,ts,created,key,pass_hash,pass_salt,state,rev,writer,ip_hash) VALUES(?,100,0,?,?,'',?,?,NULL,0,NULL,?)").bind(nick, now, now, hash, salt, b._ih || null),
    ]);
  } catch (e) {
    return err('taken', 409);
  }
  return payload(db, nick, await newSession(db, nick, now));
}

async function login(db, env, b, now) {
  const nick = cleanNick(b.nick);
  if (!nick || reservedNicks(env).has(nick)) return err('bad_nick', 400);
  if (typeof b.pass !== 'string' || b.pass.length > 64) return err('bad_pass', 401);
  const row = await db.prepare('SELECT pass_hash,pass_salt,banned FROM dp_players WHERE nick=?').bind(nick).first();
  if (!row) { await sleep(300); return err('not_found', 404); }
  const f = await db.prepare('SELECT n,ts FROM dp_fails WHERE nick=?').bind(nick).first();
  if (f && f.n >= 8 && now - f.ts < 600000) return err('locked', 429);
  if (!row.pass_hash || !row.pass_salt) return err('legacy', 409);
  if (!(await same(await pbkdf2(b.pass, row.pass_salt), row.pass_hash))) {
    await db.prepare('INSERT INTO dp_fails(nick,n,ts) VALUES(?,1,?) ON CONFLICT(nick) DO UPDATE SET n=CASE WHEN ?-ts>600000 THEN 1 ELSE n+1 END, ts=?').bind(nick, now, now, now).run();
    await sleep(500);
    return err('bad_pass', 401);
  }
  if (row.banned) return err('banned', 403);
  await db.prepare('DELETE FROM dp_fails WHERE nick=?').bind(nick).run();
  return payload(db, nick, await newSession(db, nick, now));
}

async function logout(db, b) {
  if (typeof b.token === 'string' && /^[a-f0-9]{64}$/.test(b.token)) {
    await db.prepare('DELETE FROM dp_sessions WHERE th=?').bind(hex(await digest(b.token))).run();
  }
  return json({ ok: true });
}

async function session(db, b, now) {
  const nick = await sessionNick(db, b.token, now);
  if (!nick) return err('bad_token', 401);
  return payload(db, nick, b.token);
}

async function ping(db, b, now) {
  const id = typeof b.id === 'string' ? b.id : '';
  if (!/^[a-z0-9]{8,64}$/i.test(id)) return err('bad_id', 400);
  const bye = b.bye === true;
  let nick = '';
  if (b.token !== undefined && b.token !== '') {
    nick = await sessionNick(db, b.token, now);
    if (!nick) return err('bad_token', 401);
  }

  let cmds = [], row = null;
  if (nick) {
    const ack = Math.max(0, Math.min(Number.MAX_SAFE_INTEGER, Math.floor(Number(b.ack) || 0)));
    if (ack > 0) await db.prepare('DELETE FROM dp_cmds WHERE nick=? AND id<=?').bind(nick, ack).run();
    cmds = (await db.prepare('SELECT id,kind,amount FROM dp_cmds WHERE nick=? ORDER BY id LIMIT 50').bind(nick).all()).results || [];
    row = await db.prepare('SELECT rev,writer,state FROM dp_players WHERE nick=?').bind(nick).first();
    if (!row) return err('bad_token', 401);
  }

  const st = [
    bye
      ? db.prepare('DELETE FROM dp_presence WHERE id=?').bind(id)
      : db.prepare('INSERT INTO dp_presence(id,ts) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET ts=excluded.ts').bind(id, now),
  ];
  let rev = row ? row.rev : 0, conflict = null, wrote = false, opened = 0;
  if (nick) {
    if (typeof b.state === 'string' && !cmds.length) {
      // Непринятые админ-команды есть → прогресс клиента не записываем, чтобы не затереть изменённый баланс.
      const c = checkState(b.state);
      if (!c) return err('bad_state', 400);
      const wid = typeof b.wid === 'string' && /^[a-z0-9]{8,32}$/i.test(b.wid) ? b.wid : '';
      if (Number(b.rev) === row.rev || (wid && row.writer === wid)) {
        rev = row.rev + 1;
        wrote = true;
        opened = c.opened;
        st.push(db.prepare('UPDATE dp_players SET state=?,bal=?,inv=?,ts=?,rev=?,writer=? WHERE nick=?').bind(b.state, c.bal, c.inv, now, rev, wid || null, nick));
      } else {
        conflict = { state: row.state, rev: row.rev }; // прогресс уже записан другим устройством
        st.push(db.prepare('UPDATE dp_players SET ts=? WHERE nick=?').bind(now, nick));
      }
    } else {
      st.push(db.prepare('UPDATE dp_players SET ts=? WHERE nick=?').bind(now, nick));
    }
  }
  if (nick && !bye && typeof b.color === 'string') {
    const col = b.color === 'rainbow' ? 'rainbow' : /^#[0-9a-f]{6}$/.test(b.color) && lum(b.color) >= 0.15 ? b.color : '';
    st.push(db.prepare("UPDATE dp_players SET color=? WHERE nick=? AND (?<>'rainbow' OR badge=1)").bind(col || null, nick, col));
  }
  if (bye) {
    await db.batch(st);
    return json({ ok: true, rev });
  }
  if (Math.random() < 0.02) st.push(db.prepare('DELETE FROM dp_presence WHERE ts<?').bind(now - 86400000));
  st.push(db.prepare('SELECT badge,color,last_bonus,streak FROM dp_players WHERE nick=?').bind(nick));
  st.push(db.prepare("SELECT v FROM dp_kv WHERE k='notice'"));
  st.push(db.prepare('SELECT COUNT(*) AS c FROM dp_presence WHERE ts>?').bind(now - ONLINE_MS));
  st.push(db.prepare("SELECT id,power,ends FROM dp_events WHERE id!='reload' AND ends>?").bind(now));
  st.push(db.prepare("SELECT ends FROM dp_events WHERE id='reload'"));
  const res = await db.batch(st);
  const n = res.length;
  const rl = res[n - 1].results[0], pl = res[n - 5].results[0], nt = res[n - 4].results[0];
  if (wrote && opened >= REF_NEED) await payRef(db, nick, now);
  return json({
    badge: pl ? pl.badge : 0,
    bonus: { left: pl ? Math.max(0, BONUS_CD - (now - pl.last_bonus)) : 0, streak: pl ? pl.streak : 0 },
    notice: nt ? nt.v : '',
    online: res[n - 3].results[0].c,
    cmds,
    rev,
    saved: wrote,
    ...evMap(res[n - 2].results, now),
    rl: rl ? rl.ends : 0,
    ...(conflict ? { conflict } : {}),
  });
}

async function top(db, b, now) {
  const nick = await sessionNick(db, b.token, now);
  const [list, tot] = await db.batch([
    db.prepare('SELECT nick,bal,badge,color FROM dp_players WHERE banned=0 ORDER BY bal DESC, nick ASC LIMIT 10'),
    db.prepare('SELECT COUNT(*) AS c FROM dp_players'),
  ]);
  let rank = null;
  if (nick) {
    const me = await db.prepare('SELECT bal FROM dp_players WHERE nick=?').bind(nick).first();
    if (me) rank = (await db.prepare('SELECT COUNT(*) AS c FROM dp_players WHERE bal>? AND nick!=?').bind(me.bal, nick).first()).c + 1;
  }
  return json({ top: list.results.map((x) => ({ nick: x.nick, bal: x.bal, b: x.badge ? 1 : 0, c: x.color || '' })), rank, total: tot.results[0].c });
}

// Сброс пароля: админ выдаёт временный пароль, игрок вводит его вместе с НОВЫМ паролем.
async function redeem(db, env, b, now) {
  const nick = cleanNick(b.nick);
  const temp = typeof b.temp === 'string' && b.temp.length <= 64 ? b.temp : '';
  if (!validPass(b.pass)) return err('short_pass', 400);
  const r = nick && temp ? await db.prepare('SELECT hash,ts FROM dp_resets WHERE nick=?').bind(nick).first() : null;
  const ok = r && now - r.ts <= RESET_TTL && (await same(hex(await digest(temp)), r.hash));
  const pl = ok ? await db.prepare('SELECT state FROM dp_players WHERE nick=?').bind(nick).first() : null;
  if (!ok || !pl) {
    await sleep(700);
    return err('bad_temp', 401);
  }
  const salt = randHex(16), hash = await pbkdf2(b.pass, salt);
  const st = [
    db.prepare('UPDATE dp_players SET pass_hash=?,pass_salt=?,ts=? WHERE nick=?').bind(hash, salt, now, nick),
    db.prepare('DELETE FROM dp_resets WHERE nick=?').bind(nick),
    db.prepare('DELETE FROM dp_sessions WHERE nick=?').bind(nick),
    db.prepare('DELETE FROM dp_fails WHERE nick=?').bind(nick),
  ];
  // Старый аккаунт без серверного прогресса: можно один раз перенести локальный прогресс из браузера.
  if (!pl.state && typeof b.state === 'string') {
    const c = checkState(b.state);
    if (c) st.push(db.prepare('UPDATE dp_players SET state=?,bal=?,inv=?,rev=1 WHERE nick=?').bind(b.state, c.bal, c.inv, nick));
  }
  await db.batch(st);
  return payload(db, nick, await newSession(db, nick, now));
}

// ---------- ежедневный бонус (время считает сервер, выдача через очередь команд) ----------
async function bonus(db, b, now) {
  const nick = await sessionNick(db, b.token, now);
  if (!nick) return err('bad_token', 401);
  const p = await db.prepare('SELECT last_bonus,streak FROM dp_players WHERE nick=?').bind(nick).first();
  if (!p) return err('bad_token', 401);
  if (now - p.last_bonus < BONUS_CD) return json({ error: 'cooldown', left: BONUS_CD - (now - p.last_bonus) }, 429);
  const streak = p.last_bonus && now - p.last_bonus < 48 * 3600000 ? p.streak + 1 : 1;
  const ev = await db.prepare("SELECT power FROM dp_events WHERE id='coins' AND ends>?").bind(now).first();
  const amount = Math.round((200 + 60 * Math.min(streak - 1, 14)) * (ev ? Math.max(1, ev.power) : 1));
  const rs = await db.batch([
    db.prepare('UPDATE dp_players SET last_bonus=?,streak=?,bal=MIN(?,bal+?) WHERE nick=? AND last_bonus=?').bind(now, streak, CAP, amount, nick, p.last_bonus),
    db.prepare("INSERT INTO dp_cmds(nick,kind,amount,ts) SELECT ?,'give',?,? WHERE changes()>0").bind(nick, amount, now),
  ]);
  if (!rs[0].meta || rs[0].meta.changes !== 1) return err('conflict', 409);
  return json({ ok: true, amount, streak, left: BONUS_CD });
}

// ---------- рефералы: награда только после активации реферала ----------
const mkCode = () => { const al = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789', rb = crypto.getRandomValues(new Uint8Array(7)); return [...rb].map((x) => al[x % al.length]).join(''); };
async function refRow(db, nick) {
  let r = await db.prepare('SELECT code,refby,cnt,paid FROM dp_refs WHERE nick=?').bind(nick).first();
  for (let i = 0; !r && i < 6; i++) {
    await db.prepare('INSERT OR IGNORE INTO dp_refs(nick,code,refby,cnt,paid) VALUES(?,?,NULL,0,0)').bind(nick, mkCode()).run();
    r = await db.prepare('SELECT code,refby,cnt,paid FROM dp_refs WHERE nick=?').bind(nick).first();
  }
  return r;
}
async function ref(db, b, now) {
  const nick = await sessionNick(db, b.token, now);
  if (!nick) return err('bad_token', 401);
  const me = await refRow(db, nick);
  if (b.mode === 'use') {
    const p = await db.prepare('SELECT created,ip_hash FROM dp_players WHERE nick=?').bind(nick).first();
    if (me.refby) return err('used', 409);
    if (now - p.created > REF_DAYS * 86400000) return err('too_old', 409);
    const code = String(b.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12);
    const ow = code ? await db.prepare('SELECT nick FROM dp_refs WHERE code=?').bind(code).first() : null;
    if (!ow) { await sleep(500); return err('none', 404); }
    if (ow.nick === nick) return err('self', 400);
    const op = await db.prepare('SELECT ip_hash FROM dp_players WHERE nick=?').bind(ow.nick).first();
    if (p.ip_hash && op && op.ip_hash === p.ip_hash) return err('same_net', 409); // против мультиаккаунтов из одной сети
    const rs = await db.batch([
      db.prepare('UPDATE dp_refs SET refby=? WHERE nick=? AND refby IS NULL AND (SELECT cnt FROM dp_refs WHERE nick=?)<?').bind(ow.nick, nick, ow.nick, REF_MAX),
      db.prepare('UPDATE dp_refs SET cnt=cnt+1 WHERE nick=? AND changes()>0').bind(ow.nick),
    ]);
    if (!rs[0].meta || rs[0].meta.changes !== 1) return err('full', 409);
    return json({ ok: true, used: true });
  }
  return json({ ok: true, code: me.code, cnt: me.cnt, max: REF_MAX, used: !!me.refby, paid: !!me.paid, need: REF_NEED, bonus: REF_BONUS });
}
async function payRef(db, nick, now) {
  const rf = await db.prepare('SELECT refby,paid FROM dp_refs WHERE nick=?').bind(nick).first();
  if (!rf || !rf.refby || rf.paid) return;
  const pl = await db.prepare('SELECT created FROM dp_players WHERE nick=?').bind(nick).first();
  if (!pl || now - pl.created < 86400000) return; // аккаунт реферала должен прожить сутки
  const n = (await db.prepare('SELECT COUNT(*) AS c FROM dp_refs WHERE refby=? AND paid=1').bind(rf.refby).first()).c, reward = refReward(n + 1);
  await db.batch([
    db.prepare('UPDATE dp_refs SET paid=1 WHERE nick=? AND paid=0').bind(nick),
    db.prepare('UPDATE dp_players SET bal=MIN(?,bal+?) WHERE nick=? AND changes()>0').bind(CAP, REF_BONUS, nick),
    db.prepare("INSERT INTO dp_cmds(nick,kind,amount,ts) SELECT ?,'give',?,? WHERE changes()>0").bind(nick, REF_BONUS, now),
    db.prepare('UPDATE dp_players SET bal=MIN(?,bal+?) WHERE nick=? AND changes()>0').bind(CAP, reward, rf.refby),
    db.prepare("INSERT INTO dp_cmds(nick,kind,amount,ts) SELECT ?,'give',?,? WHERE changes()>0").bind(rf.refby, reward, now),
  ]);
}

// ---------- смена ника ----------
async function rename(db, env, b, now) {
  const nick = await sessionNick(db, b.token, now), to = cleanNick(b.to);
  if (!nick) return err('bad_token', 401);
  if (!to || to === nick) return err('bad_nick', 400);
  if (reservedNicks(env).has(to) || (await db.prepare('SELECT 1 AS x FROM dp_players WHERE nick=?').bind(to).first())) return err('taken', 409);
  const p = await db.prepare('SELECT bal,nick_ts FROM dp_players WHERE nick=?').bind(nick).first();
  if (!p) return err('bad_token', 401);
  if (p.nick_ts && now - p.nick_ts < RENAME_CD) return json({ error: 'cooldown', left: RENAME_CD - (now - p.nick_ts) }, 429);
  if (p.bal < NICK_PRICE) return err('no_funds', 402);
  const gone = 'NOT EXISTS(SELECT 1 FROM dp_players WHERE nick=?)'; // старый ник исчез — значит переименование прошло
  try {
    const rs = await db.batch([
      db.prepare('UPDATE dp_players SET nick=?,bal=bal-?,nick_ts=? WHERE nick=? AND bal>=?').bind(to, NICK_PRICE, now, nick, NICK_PRICE),
      db.prepare('UPDATE dp_sessions SET nick=? WHERE nick=? AND ' + gone).bind(to, nick, nick),
      db.prepare('UPDATE dp_cmds SET nick=? WHERE nick=? AND ' + gone).bind(to, nick, nick),
      db.prepare('UPDATE dp_refs SET nick=? WHERE nick=? AND ' + gone).bind(to, nick, nick),
      db.prepare('UPDATE dp_refs SET refby=? WHERE refby=? AND ' + gone).bind(to, nick, nick),
      db.prepare('DELETE FROM dp_resets WHERE nick=?').bind(nick),
      db.prepare("INSERT INTO dp_cmds(nick,kind,amount,ts) SELECT ?,'take',?,? WHERE EXISTS(SELECT 1 FROM dp_players WHERE nick=?)").bind(to, NICK_PRICE, now, to),
    ]);
    if (!rs[0].meta || rs[0].meta.changes !== 1) return err('no_funds', 402);
  } catch (e) { return err('taken', 409); }
  return json({ ok: true, nick: to, price: NICK_PRICE });
}

async function admin(db, env, b, now) {
  const role = await adminRole(env, b.u, b.p);
  if (!role) {
    await sleep(700);
    return err('denied', 401);
  }
  const act = typeof b.act === 'string' ? b.act : '';
  if (!act || act === 'list') return json(await snapshot(db, now, role));
  if (role !== 'full') return err('forbidden', 403);

  if (act === 'reload_all') {
    await db.prepare("INSERT INTO dp_events(id,power,ends) VALUES('reload',0,?) ON CONFLICT(id) DO UPDATE SET ends=excluded.ends").bind(now).run();
    return json(await snapshot(db, now, role));
  }
  if (act === 'ev_stop') {
    if (typeof b.ev === 'string' && EV_IDS.includes(b.ev)) await db.prepare('DELETE FROM dp_events WHERE id=?').bind(b.ev).run();
    else await db.prepare("DELETE FROM dp_events WHERE id!='reload'").run();
    return json(await snapshot(db, now, role));
  }
  if (act === 'ev_start') {
    if (typeof b.ev !== 'string' || !EV_IDS.includes(b.ev)) return err('bad_event', 400);
    const power = b.ev === 'rain' ? 1 : Number(b.power), minutes = Math.round(Number(b.minutes));
    if (!Number.isFinite(power) || !Number.isFinite(minutes) || power < 1 || minutes < 1) return err('bad_params', 400);
    const pw = Math.min(100, Math.round(power * 100) / 100), mn = Math.min(1440, minutes);
    await db.prepare('INSERT INTO dp_events(id,power,ends) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET power=excluded.power,ends=excluded.ends').bind(b.ev, pw, now + mn * 60000).run();
    return json(await snapshot(db, now, role));
  }

  if (act === 'notice_set' || act === 'notice_clear') {
    const t = act === 'notice_set' ? String(b.text || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, 200) : '';
    if (t) await db.prepare('INSERT INTO dp_kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind('notice', t).run();
    else await db.prepare("DELETE FROM dp_kv WHERE k='notice'").run();
    return json(await snapshot(db, now, role));
  }
  if (!['give', 'take', 'zero', 'delete', 'reset', 'ban', 'unban', 'badge_give', 'badge_take'].includes(act)) return err('bad_act', 400);
  const nick = cleanNick(b.nick);
  if (!nick) return err('bad_nick', 400);
  const ex = await db.prepare('SELECT nick FROM dp_players WHERE nick=?').bind(nick).first();
  if (!ex) return err('no_player', 404);

  if (act === 'ban' || act === 'unban') {
    await db.batch([db.prepare('UPDATE dp_players SET banned=? WHERE nick=?').bind(act === 'ban' ? 1 : 0, nick), ...(act === 'ban' ? [db.prepare('DELETE FROM dp_sessions WHERE nick=?').bind(nick)] : [])]);
    return json(await snapshot(db, now, role));
  }
  if (act === 'badge_give' || act === 'badge_take') {
    const on = act === 'badge_give' ? 1 : 0;
    await db.prepare("UPDATE dp_players SET badge=?, color=CASE WHEN ?=0 AND color='rainbow' THEN NULL ELSE color END WHERE nick=?").bind(on, on, nick).run();
    return json(await snapshot(db, now, role));
  }
  if (act === 'reset') {
    const al = 'abcdefghjkmnpqrstuvwxyz23456789', rb = crypto.getRandomValues(new Uint8Array(10));
    const pass = [...rb].map((x) => al[x % al.length]).join('');
    const hash = hex(await digest(pass));
    await db.prepare('INSERT INTO dp_resets(nick,hash,ts) VALUES(?,?,?) ON CONFLICT(nick) DO UPDATE SET hash=excluded.hash,ts=excluded.ts').bind(nick, hash, now).run();
    const snap = await snapshot(db, now, role);
    snap.temp = { nick, pass };
    return json(snap);
  }
  if (act === 'delete') {
    await db.batch([
      db.prepare('DELETE FROM dp_players WHERE nick=?').bind(nick),
      db.prepare('DELETE FROM dp_cmds WHERE nick=?').bind(nick),
      db.prepare('DELETE FROM dp_resets WHERE nick=?').bind(nick),
      db.prepare('DELETE FROM dp_sessions WHERE nick=?').bind(nick),
      db.prepare('DELETE FROM dp_fails WHERE nick=?').bind(nick),
      db.prepare('DELETE FROM dp_refs WHERE nick=?').bind(nick),
    ]);
    return json(await snapshot(db, now, role));
  }
  const amount = act === 'zero' ? 0 : num(b.amount);
  if (act !== 'zero' && amount <= 0) return err('bad_amount', 400);
  const upd =
    act === 'give' ? db.prepare('UPDATE dp_players SET bal=MIN(?,bal+?) WHERE nick=?').bind(CAP, amount, nick)
    : act === 'take' ? db.prepare('UPDATE dp_players SET bal=MAX(0,bal-?) WHERE nick=?').bind(amount, nick)
    : db.prepare('UPDATE dp_players SET bal=0 WHERE nick=?').bind(nick);
  await db.batch([upd, db.prepare('INSERT INTO dp_cmds(nick,kind,amount,ts) VALUES(?,?,?,?)').bind(nick, act, amount, now)]);
  return json(await snapshot(db, now, role));
}

// ---------- страница ----------
const CSS = `:root{
  --asph:#08090d;--asph2:#11131a;--asph3:#191c26;--line:#2a2f40;--ink:#eaedf7;--dim:#8b92aa;
  --neon:#00e5ff;--pink:#ff2bd6;--acid:#e6ff00;--hot:#ff5a1f;--ok:#3dffa0;--bad:#ff3d5a;
  --r0:#8d96a3;--r1:#3fa9ff;--r2:#1fe0c4;--r3:#7cff4f;--r4:#ffc400;--r5:#ff3fa4;--r6:#ff4b1f;
  --f-head:'Russo One','Arial Black',Impact,sans-serif;--f-body:'Rubik','Segoe UI',Arial,sans-serif;--f-plate:'Oswald','Arial Narrow',Impact,sans-serif;
  --hz:repeating-linear-gradient(-45deg,var(--acid) 0 9px,#0b0b0b 9px 18px);
}
*{box-sizing:border-box;margin:0;padding:0}
html{-webkit-text-size-adjust:100%}
body{min-height:100vh;background:
  radial-gradient(900px 500px at 85% -10%,#ff2bd61f,transparent 60%),
  radial-gradient(800px 500px at 0% 0%,#00e5ff18,transparent 60%),
  repeating-linear-gradient(0deg,#ffffff04 0 1px,transparent 1px 3px),var(--asph);
  color:var(--ink);font:500 15px/1.45 var(--f-body);padding-bottom:84px}
body::after{content:"";position:fixed;left:0;right:0;bottom:0;height:6px;background:repeating-linear-gradient(90deg,var(--acid) 0 38px,transparent 38px 76px);opacity:.35;pointer-events:none;z-index:1}
button,input,select{font:inherit;color:inherit}
button{cursor:pointer;border:0;background:none}
h1,h2,h3{font-family:var(--f-head);font-weight:400;letter-spacing:.02em}
a{color:var(--neon)}
.wrap{max-width:1100px;margin:0 auto;padding:0 14px}
/* header */
.hd{position:sticky;top:0;z-index:20;background:#090a0fee;backdrop-filter:blur(8px);border-bottom:4px solid transparent;border-image:var(--hz) 4}
.hd .wrap{display:flex;align-items:center;gap:12px;height:58px}
.logo{font-family:var(--f-head);font-size:20px;letter-spacing:.04em}
.logo span{color:var(--acid);text-shadow:0 0 14px #e6ff0088}
.sp{flex:1}
.pill{display:inline-flex;align-items:center;gap:7px;padding:6px 12px;border:1px solid var(--line);background:var(--asph2);border-radius:3px;font-weight:700;white-space:nowrap}
.pill.bal{color:var(--acid);border-color:#e6ff0055;font-family:var(--f-head);font-size:15px}
.dot{width:8px;height:8px;border-radius:50%;background:var(--ok);box-shadow:0 0 8px var(--ok)}
.nick{max-width:120px;overflow:hidden;text-overflow:ellipsis}
.nav{position:fixed;left:0;right:0;bottom:6px;z-index:20;background:#0b0c12f2;border-top:1px solid var(--line);display:flex;justify-content:center;gap:2px;padding:6px}
.nav button{flex:1;max-width:150px;padding:10px 4px;border-radius:3px;font-family:var(--f-head);font-size:12px;color:var(--dim);letter-spacing:.04em}
.nav button.on{color:#000;background:var(--acid);box-shadow:0 0 18px #e6ff0066}
.nav button.lk{opacity:.35}
@media(min-width:760px){.nav{position:sticky;top:62px;bottom:auto;border:0;background:none;justify-content:flex-start;padding:10px 14px;max-width:1100px;margin:0 auto}.nav button{flex:0 0 auto;padding:10px 18px;font-size:13px;border:1px solid var(--line);background:var(--asph2)}body{padding-bottom:30px}}
#evbar{display:flex;gap:8px;flex-wrap:wrap;justify-content:center;padding:0 14px}
.evc{margin-top:8px;padding:5px 12px;font:700 12px var(--f-head);letter-spacing:.05em;border:1px solid;border-radius:3px;animation:pulse 2s infinite}
.evc.lucky{color:var(--ok);border-color:var(--ok);background:#3dffa014}
.evc.coins{color:var(--acid);border-color:var(--acid);background:#e6ff0012}
.evc.rain{color:var(--neon);border-color:var(--neon);background:#00e5ff12}
main{padding-top:16px}
/* common */
.sec-h{margin:8px 0 16px}.sec-h h2{font-size:26px}.sec-h p{color:var(--dim);margin-top:4px}
.card{background:linear-gradient(180deg,var(--asph3),var(--asph2));border:1px solid var(--line);border-radius:4px;padding:16px;position:relative}
.card::before{content:"";position:absolute;left:-1px;top:-1px;width:18px;height:18px;border-left:3px solid var(--neon);border-top:3px solid var(--neon)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:11px 20px;font-family:var(--f-head);font-size:14px;letter-spacing:.04em;color:#000;background:var(--acid);clip-path:polygon(0 0,calc(100% - 10px) 0,100% 10px,100% 100%,10px 100%,0 calc(100% - 10px));transition:filter .15s,transform .1s}
.btn:hover:not(:disabled){filter:brightness(1.12)}.btn:active:not(:disabled){transform:translateY(1px)}
.btn:disabled{opacity:.4;cursor:not-allowed}
.btn.big{padding:15px 28px;font-size:17px}
.btn.alt{background:var(--neon)}.btn.pink{background:var(--pink);color:#fff}.btn.ghost{background:var(--asph3);color:var(--ink);box-shadow:inset 0 0 0 1px var(--line)}
.btn.bad{background:var(--bad);color:#fff}.btn.sm{padding:7px 12px;font-size:12px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.grid{display:grid;gap:12px}
.back{color:var(--dim);margin-bottom:10px;font-weight:700}.back:hover{color:var(--ink)}
input[type=text],input[type=password],input[type=number],select{background:#07080c;border:1px solid var(--line);border-radius:3px;padding:10px 12px;width:100%;outline:none}
input:focus,select:focus{border-color:var(--neon);box-shadow:0 0 0 2px #00e5ff33}
label.f{display:block;color:var(--dim);font-size:12px;margin:10px 0 4px;letter-spacing:.06em;text-transform:uppercase}
.chk{display:inline-flex;align-items:center;gap:8px;color:var(--dim);cursor:pointer;user-select:none}.chk input{accent-color:var(--acid);width:18px;height:18px}
.muted{color:var(--dim)}.acid{color:var(--acid)}.err{color:var(--bad);min-height:20px;margin-top:8px}
.empty{padding:36px 10px;text-align:center;color:var(--dim)}
/* plates */
.plate{--pbg:#f2f2ec;--pfg:#101010;--pbd:#101010;--glow:transparent;position:relative;display:inline-flex;align-items:center;gap:.5em;font-family:var(--f-plate);font-size:22px;line-height:1;background:var(--pbg);color:var(--pfg);border:.1em solid var(--pbd);border-radius:.3em;padding:.2em .5em .2em .55em;box-shadow:0 0 0 .07em #000a,0 0 1.2em var(--glow);overflow:hidden;white-space:nowrap}
.plate .main{display:inline-flex;align-items:baseline;gap:.1em;font-weight:700;letter-spacing:.05em;font-size:1.5em}
.plate .main b{font-weight:700;margin:0 .08em}.plate .main i{font-style:normal}
.plate .reg{display:flex;flex-direction:column;align-items:center;border-left:.07em solid var(--pbd);padding-left:.45em;font-weight:700}
.plate .reg em{font-style:normal}.plate .reg small{font-size:.36em;letter-spacing:.2em;font-weight:500}
.plate.van .main{letter-spacing:.14em;font-size:1.4em}
.plate.sm{font-size:14px}.plate.lg{font-size:30px}.plate.xl{font-size:38px}
.plate.r1{--pbg:#dcecff;--pfg:#0c2a52;--pbd:#1c4f8f;--glow:#3fa9ff55}
.plate.r2{--pbg:linear-gradient(135deg,#eafffb,#8ff0e1 50%,#eafffb);--pfg:#043a33;--pbd:#0b7d6e;--glow:#1fe0c488}
.plate.r3{--pbg:#07140a;--pfg:#a6ff7a;--pbd:#7cff4f;--glow:#7cff4fa0;text-shadow:0 0 .5em #7cff4f}
.plate.r4{--pbg:linear-gradient(135deg,#fff1b8,#ffc400 45%,#fff1b8);--pfg:#2b1d00;--pbd:#7a5600;--glow:#ffc400bb}
.plate.r5{--pbg:linear-gradient(135deg,#2b0020,#7a0a5a 50%,#2b0020);--pfg:#fff;--pbd:#ff3fa4;--glow:#ff3fa4cc;text-shadow:0 0 .45em #ff3fa4}
.plate.r6{--pbg:#07070a;--pfg:#fff;--pbd:#ff4b1f;--glow:#ff4b1fcc;animation:hue 5s linear infinite}
.plate.r6 .main{background:linear-gradient(90deg,#ff4b1f,#ffe600,#2bff9a,#00e5ff,#ff2bd6,#ff4b1f);background-size:200% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:flow 3s linear infinite}
.plate.r4::after,.plate.r5::after,.plate.r6::after{content:"";position:absolute;inset:0;background:linear-gradient(110deg,transparent 35%,#ffffff88 50%,transparent 65%);transform:translateX(-130%);animation:shine 3.2s infinite}
.rc{color:var(--rc)}.r0{--rc:var(--r0)}.r1{--rc:var(--r1)}.r2{--rc:var(--r2)}.r3{--rc:var(--r3)}.r4{--rc:var(--r4)}.r5{--rc:var(--r5)}.r6{--rc:var(--r6)}
/* packs */
.packs{grid-template-columns:repeat(auto-fill,minmax(250px,1fr))}
.pack{cursor:pointer;text-align:left;display:flex;flex-direction:column;gap:12px;transition:transform .15s,border-color .15s}
.pack:hover{transform:translateY(-3px);border-color:var(--hc,var(--neon))}
.pack .art{display:flex;flex-direction:column;gap:6px;align-items:flex-start;min-height:74px}
.pack h3{font-size:18px}.pack .tag{font-size:12px;color:var(--dim)}
.price{font-family:var(--f-head);color:var(--acid);font-size:18px}
.price.free{color:var(--ok)}
.reel-wrap{position:relative;height:130px;overflow:hidden;background:#05060a;border:1px solid var(--line);border-radius:4px;margin:12px 0}
.reel-wrap::before,.reel-wrap::after{content:"";position:absolute;top:0;bottom:0;width:90px;z-index:2;pointer-events:none}
.reel-wrap::before{left:0;background:linear-gradient(90deg,#05060a,transparent)}.reel-wrap::after{right:0;background:linear-gradient(-90deg,#05060a,transparent)}
.reel-mark{position:absolute;left:50%;top:0;bottom:0;width:3px;margin-left:-1px;background:var(--acid);box-shadow:0 0 14px var(--acid);z-index:3}
.reel{display:flex;height:100%;will-change:transform}
.ritem{flex:0 0 190px;display:flex;align-items:center;justify-content:center;border-bottom:4px solid var(--rc);background:linear-gradient(180deg,transparent,#ffffff08)}
.ritem.win{background:#e6ff0018}
.odds{width:100%;border-collapse:collapse;font-size:14px}
.odds td,.odds th{padding:7px 6px;border-bottom:1px solid var(--line);text-align:left}.odds th{color:var(--dim);font-weight:500;font-size:12px}
.odds td:last-child,.odds th:last-child{text-align:right}
.boost{color:var(--ok);font-size:12px}
.cols{display:grid;gap:12px;grid-template-columns:1fr}@media(min-width:820px){.cols{grid-template-columns:1.1fr 1fr}.cols.eq{grid-template-columns:1fr 1fr}}
.drops{grid-template-columns:repeat(auto-fill,minmax(230px,1fr));margin-top:14px}
.drop{display:flex;flex-direction:column;gap:8px;align-items:center;padding:14px 10px;animation:pop .45s both;animation-delay:calc(var(--i,0)*70ms)}
.drop .v{font-weight:700}
.hist{display:flex;flex-direction:column;gap:6px;max-height:300px;overflow:auto}
.hist div{display:flex;justify-content:space-between;align-items:center;gap:8px}
/* garage */
.chips{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
.chip{padding:6px 12px;border:1px solid var(--line);border-radius:20px;font-size:13px;color:var(--dim);background:var(--asph2)}
.chip.on{color:#000;background:var(--rc,var(--acid));border-color:transparent;font-weight:700}
.inv{grid-template-columns:repeat(auto-fill,minmax(230px,1fr))}
.it{display:flex;flex-direction:column;align-items:center;gap:8px;padding:14px 10px}
.it.sel{outline:2px solid var(--acid);outline-offset:-2px}
.it .meta{display:flex;justify-content:space-between;width:100%;font-size:12px}
/* upgrade */
.ring{--p:30;width:190px;height:190px;border-radius:50%;margin:8px auto;position:relative;background:conic-gradient(var(--ok) calc(var(--p)*1%),#2a2f40 0);display:grid;place-items:center;box-shadow:0 0 30px #3dffa022}
.ring::before{content:"";position:absolute;inset:14px;border-radius:50%;background:var(--asph2)}
.ring .pc{position:relative;font-family:var(--f-head);font-size:32px}
.ring .needle{position:absolute;inset:0;transition:transform 2.6s cubic-bezier(.1,.7,.15,1)}
.ring .needle::after{content:"";position:absolute;left:50%;top:-4px;width:6px;height:26px;margin-left:-3px;background:var(--acid);box-shadow:0 0 12px var(--acid);border-radius:3px}
.tgts{display:grid;gap:8px}
.tgt{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:10px 12px;border:1px solid var(--line);border-radius:3px;background:var(--asph2);text-align:left;width:100%}
.tgt.on{border-color:var(--rc);box-shadow:inset 0 0 0 1px var(--rc),0 0 14px color-mix(in srgb,var(--rc) 40%,transparent)}
.res{margin-top:12px;padding:14px;text-align:center;border:1px solid var(--line);border-radius:4px;animation:pop .4s both}
.res.win{border-color:var(--ok);background:#3dffa010}.res.lose{border-color:var(--bad);background:#ff3d5a10}
/* games */
.gtabs{display:flex;gap:8px;margin-bottom:12px}
.rk-gauge{height:16px;background:#05060a;border:1px solid var(--line);border-radius:10px;overflow:hidden;margin:10px 0}
.rk-gauge i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--neon),var(--acid),var(--hot));box-shadow:0 0 14px var(--hot)}
.rk-mult{font-family:var(--f-head);font-size:64px;text-align:center;letter-spacing:.02em;transition:color .2s}
.rk-mult.crash{color:var(--bad);text-shadow:0 0 20px var(--bad)}.rk-mult.win{color:var(--ok);text-shadow:0 0 20px var(--ok)}
.rk-hist{display:flex;gap:6px;flex-wrap:wrap}.rk-hist span{padding:3px 8px;border-radius:3px;background:var(--asph3);font-size:12px;font-weight:700}
.mn{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;max-width:420px;margin:12px auto}
.mn button{aspect-ratio:1;border-radius:4px;background:var(--asph3);border:1px solid var(--line);font-size:22px;transition:transform .1s}
.mn button:hover:not(:disabled){border-color:var(--neon);transform:scale(1.04)}
.mn button.ok{background:#3dffa01f;border-color:var(--ok);color:var(--ok)}
.mn button.boom{background:#ff3d5a33;border-color:var(--bad);color:var(--bad)}
.mn button.ghost{opacity:.45}
/* clicker */
.pedal{width:220px;height:220px;border-radius:50%;margin:10px auto;display:grid;place-items:center;font-family:var(--f-head);font-size:26px;color:#000;background:radial-gradient(circle at 35% 30%,#f6ff7a,var(--acid) 55%,#8a9a00);box-shadow:0 0 0 8px #11131a,0 0 0 11px var(--acid),0 0 40px #e6ff0066;user-select:none;touch-action:manipulation;transition:transform .06s}
.pedal:active{transform:scale(.94)}
.float{position:absolute;pointer-events:none;font-family:var(--f-head);color:var(--acid);text-shadow:0 0 8px #000;animation:up .8s forwards}
/* top */
.tp{width:100%;border-collapse:collapse}.tp td,.tp th{padding:10px 8px;border-bottom:1px solid var(--line);text-align:left}.tp th{font-size:12px;color:var(--dim);font-weight:500}
.tp td:last-child,.tp th:last-child{text-align:right}.tp tr.me td{background:#e6ff0012;color:var(--acid)}
.medal{font-family:var(--f-head);width:34px}
/* auth */
.auth{max-width:420px;margin:40px auto 0}.auth h1{font-size:34px;text-align:center}.auth h1 span{color:var(--acid)}
.auth .sub{text-align:center;color:var(--dim);margin:6px 0 18px}
.tabs{display:flex;margin-bottom:6px}.tabs button{flex:1;padding:10px;color:var(--dim);border-bottom:2px solid var(--line);font-weight:700}.tabs button.on{color:var(--acid);border-color:var(--acid)}
/* toasts, rain */
#toasts{position:fixed;top:70px;left:50%;transform:translateX(-50%);z-index:60;display:flex;flex-direction:column;gap:8px;align-items:center;pointer-events:none;width:92%}
.toast{background:#12141c;border:1px solid var(--neon);padding:9px 16px;border-radius:3px;font-weight:700;animation:pop .25s both;max-width:420px;text-align:center}
.toast.bad{border-color:var(--bad)}.toast.ok{border-color:var(--ok)}
#rain{position:fixed;inset:0;pointer-events:none;overflow:hidden;z-index:50}
.bill{position:absolute;top:-40px;width:34px;height:20px;border-radius:3px;background:linear-gradient(135deg,#1f8a4c,#3dffa0);color:#04230f;font:700 13px/20px var(--f-head);text-align:center;box-shadow:0 0 10px #3dffa055;animation:fall var(--d) linear forwards}
/* admin */
.adm{max-width:1000px;margin:0 auto;padding:14px}
.adm h2{font-size:24px}.adm .bar{display:flex;align-items:center;gap:10px;margin-bottom:12px;flex-wrap:wrap}
.stats{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin-bottom:12px}
.stat b{display:block;font-family:var(--f-head);font-size:22px;color:var(--acid)}
.pt{width:100%;border-collapse:collapse;font-size:14px}.pt th,.pt td{padding:8px 6px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
.pt th{font-size:12px;color:var(--dim);font-weight:500}.pt td.n{text-align:right;font-variant-numeric:tabular-nums}
.pt .nm{font-weight:700;color:var(--neon);text-align:left}.pt tr.open>td{background:#00e5ff10}.pt td.menu{background:#0b0d13;padding:12px}
.st{display:inline-flex;align-items:center;gap:6px;font-size:12px}.st i{width:8px;height:8px;border-radius:50%;background:#555}.st.on i{background:var(--ok);box-shadow:0 0 8px var(--ok)}.st.on{color:var(--ok)}
.tmp{margin:10px 0;padding:12px;border:1px dashed var(--acid);border-radius:4px;background:#e6ff0010}.tmp code{font:700 18px monospace;color:var(--acid);user-select:all}
.scroll-x{overflow-x:auto}
/* anim */
@keyframes shine{0%,55%{transform:translateX(-130%)}100%{transform:translateX(130%)}}
@keyframes hue{to{filter:hue-rotate(360deg)}}
@keyframes flow{to{background-position:200% 0}}
@keyframes pop{from{opacity:0;transform:scale(.85) translateY(8px)}to{opacity:1;transform:none}}
@keyframes pulse{50%{opacity:.7}}
@keyframes up{to{transform:translateY(-70px);opacity:0}}
@keyframes fall{to{transform:translateY(112vh) rotate(var(--rot,200deg))}}
@media(prefers-reduced-motion:reduce){*{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}}

/* ---- v2.1: ник, бонус, профиль, объявление ---- */
.nk{font-weight:700}.rbw{background:linear-gradient(90deg,#ff4b1f,#ffe600,#2bff9a,#00e5ff,#ff2bd6,#ff4b1f);background-size:200% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:flow 3s linear infinite}
.vf{font-style:normal;color:var(--neon);margin-left:4px;font-size:.85em}
.bonusb{color:var(--dim)}.bonusb.ready{color:#000;background:var(--acid);border-color:var(--acid);animation:pulse 1.6s infinite}
.notice{background:#e6ff0018;border-bottom:1px solid #e6ff0055;color:var(--acid);text-align:center;padding:7px 14px;font-weight:700;font-size:13px}
@media(max-width:560px){.hide-s{display:none}.pill{padding:6px 8px}}
.ovb{position:fixed;inset:0;z-index:70;background:#000b;display:grid;place-items:center;padding:14px;overflow:auto}
.modal{position:relative;width:100%;max-width:460px;background:var(--asph2);border:1px solid var(--line);border-radius:6px;padding:20px;max-height:92vh;overflow:auto}
.modal .mx{position:absolute;right:10px;top:8px;color:var(--dim);font-size:18px}
.sub-h{font-family:var(--f-head);font-weight:400;font-size:14px;margin:16px 0 8px}
.sw{width:30px;height:30px;border-radius:50%;border:2px solid #0008;display:grid;place-items:center;font-size:13px;color:var(--dim)}.sw.on{outline:2px solid var(--acid);outline-offset:2px}
.sw.none{background:var(--asph3)}.sw.rainbow{background:conic-gradient(#ff4b1f,#ffe600,#2bff9a,#00e5ff,#ff2bd6,#ff4b1f)}.swin{width:36px;height:30px;padding:0;border:0;background:none}
`;
const JS = `'use strict';
(() => {
/* ============ утилиты ============ */
const CAP = 1e15, INV_CAP = 3000, PING_MS = 25000;
const K = { sess: 'dpl.v2.session', prefs: 'dpl.v2.prefs', dev: 'dpl.v1.device' };
const NICK_RE = /^[a-z0-9а-яё_.\\-]{3,20}$/;
const $ = (s, r = document) => r.querySelector(s);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fin = (n) => (Number.isFinite(n) ? n : 0);
const clamp = (n, a, b) => Math.min(b, Math.max(a, n));
const ls = {
  get(k, d) { try { const v = localStorage.getItem(k); return v == null ? d : JSON.parse(v); } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch (e) { return false; } },
  del(k) { try { localStorage.removeItem(k); } catch (e) { /* ignore */ } },
};
const rnd = () => { const a = new Uint32Array(1); crypto.getRandomValues(a); return a[0] / 4294967296; };
const ri = (n) => Math.floor(rnd() * n);
const pick = (a) => a[ri(a.length)];
const rid = (n) => { const a = crypto.getRandomValues(new Uint8Array(n)); return [...a].map((b) => 'abcdefghijklmnopqrstuvwxyz0123456789'[b % 36]).join(''); };
function usd(n) {
  n = Math.max(0, Math.floor(fin(n)));
  if (n < 1e7) return '$' + n.toLocaleString('ru-RU');
  const u = [[1e15, 'квдр'], [1e12, 'трлн'], [1e9, 'млрд'], [1e6, 'млн']];
  for (const [v, s] of u) if (n >= v) { const x = n / v; return '$' + (x < 100 ? x.toFixed(2) : x.toFixed(1)).replace(/\\.?0+$/, '') + ' ' + s; }
  return '$' + n;
}
const pct = (x) => (x >= 10 ? x.toFixed(1) : x >= 1 ? x.toFixed(2) : x >= 0.1 ? x.toFixed(2) : x.toFixed(3)) + '%';
const mmss = (ms) => { const s = Math.max(0, Math.ceil(ms / 1000)); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); };
const readInt = (el) => { const v = Math.floor(Number(String(el && el.value || '').replace(/\\s/g, ''))); return Number.isFinite(v) && v > 0 ? Math.min(v, CAP) : 0; };

/* ============ таймеры: единый менеджер ============ */
const T = {
  m: new Map(),
  every(k, fn, ms) { this.clear(k); this.m.set(k, setInterval(fn, ms)); },
  once(k, fn, ms) { this.clear(k); this.m.set(k, setTimeout(() => { this.m.delete(k); fn(); }, ms)); },
  clear(k) { const t = this.m.get(k); if (t !== undefined) { clearInterval(t); clearTimeout(t); this.m.delete(k); } },
  clearPrefix(p) { for (const k of [...this.m.keys()]) if (k.startsWith(p)) this.clear(k); },
  clearAll() { for (const k of [...this.m.keys()]) this.clear(k); },
};
let toastN = 0;
function toast(msg, type) {
  const box = $('#toasts'); if (!box) return;
  const el = document.createElement('div'); el.className = 'toast ' + (type || ''); el.textContent = msg; box.appendChild(el);
  while (box.children.length > 3) box.removeChild(box.firstChild);
  const k = 'app:toast' + (++toastN);
  T.once(k, () => el.remove(), 2800);
}

/* ============ данные: редкости, паки, номера ============ */
const RAR = [
  { n: 'Стрит', avg: 12, d: 'обычная уличная табличка' },
  { n: 'Ровный', avg: 55, d: 'пара цифр или «лесенка»' },
  { n: 'Зеркало', avg: 240, d: 'цифры-палиндром и одна буква' },
  { n: 'Тройка', avg: 1100, d: 'три одинаковые цифры' },
  { n: 'Королевский', avg: 5500, d: '777, 001, 007 в чистой серии' },
  { n: 'Легенда', avg: 45000, d: 'топ-серия с редким регионом' },
  { n: 'Эксклюзив', avg: 500000, d: 'именной номер-клуб' },
];
const VAR_LO = 0.8, VAR_HI = 1.2; // разброс стоимости внутри редкости (среднее = avg)
const PACKS = [
  { id: 'free', n: 'Подворотня', price: 0, cd: 600000, w: [88, 11, 1, 0, 0, 0, 0], hc: '#3dffa0', tag: 'Бесплатно · раз в 10 минут' },
  { id: 'lot', n: 'Стоянка', price: 50, w: [83.29, 13.92, 2.32, 0.39, 0.06, 0.01, 0.01], hc: '#8d96a3', tag: 'Старт для новичков' },
  { id: 'garage', n: 'Гараж', price: 180, w: [75.75, 18.37, 4.46, 1.08, 0.26, 0.06, 0.02], hc: '#3fa9ff', tag: 'Ровные и зеркальные' },
  { id: 'shop', n: 'Автосервис', price: 600, w: [68.37, 21.64, 6.85, 2.17, 0.69, 0.22, 0.06], hc: '#1fe0c4', tag: 'Шанс на тройки' },
  { id: 'track', n: 'Трасса', price: 2000, w: [0, 67.85, 21.86, 7.05, 2.27, 0.73, 0.24], hc: '#7cff4f', tag: 'Без мусорных стритов' },
  { id: 'night', n: 'Дрифт-ночь', price: 7500, w: [0, 0, 65.77, 22.73, 7.85, 2.71, 0.94], hc: '#ffc400', tag: 'Минимум — «Зеркало»' },
  { id: 'under', n: 'Андеграунд', price: 25000, w: [0, 0, 0, 64.01, 23.82, 8.87, 3.3], hc: '#ff3fa4', tag: 'Тройки и выше' },
  { id: 'vip', n: 'VIP «Чёрный»', price: 60000, w: [0, 0, 0, 0, 68.7, 23.36, 7.94], hc: '#ff4b1f', tag: 'Только королевские и выше' },
];
const PK = Object.fromEntries(PACKS.map((p) => [p.id, p]));
const SAMPLE = [
  { t: 'K482MX', g: '63' }, { t: 'M112CT', g: '50' }, { t: 'H343HH', g: '77' }, { t: 'A555EE', g: '97' },
  { t: 'O777OO', g: '99' }, { t: 'A001AA', g: '199' }, { k: 'v', t: 'DRIFT 01' },
].map((p, r) => ({ k: 's', g: '', ...p, r }));

const LET = 'ABEKMHOPCTYX';
const REG_C = ['77', '99', '97', '78', '50', '52', '61', '63', '74', '34', '16', '02', '73', '93', '54', '55', '24', '36', '59', '26', '23', '64', '66', '72', '86', '38', '42', '35'];
const REG_P = ['77', '97', '99', '78', '98', '50', '750'];
const REG_L = ['177', '197', '199', '777', '190', '797', '799', '178'];
const VAN = ['DRIFT', 'NITRO', 'NIGHT', 'GHOST', 'KING', 'TURBO', 'APEX', 'VIPER', 'RACER', 'BLAZE', 'OUTLAW', 'SKID', 'NEON', 'GARAGE', 'ZERO', 'JDM', 'BOOST', 'SLIDE', 'PHANTOM', 'HELLCAT', 'MIDNIGHT', 'BURNOUT'];
const lt = () => LET[ri(LET.length)];
const isRun = (d) => { const a = +d[0], b = +d[1], c = +d[2]; return (b - a === 1 && c - b === 1) || (a - b === 1 && b - c === 1); };
const dd = (x) => String(x).padStart(3, '0');
function genPlate(r) {
  let t, g = '', k = 's';
  if (r === 0) {
    let d, a1, a2;
    do { d = dd(1 + ri(999)); a1 = lt(); a2 = lt(); } while (d[0] === d[1] || d[1] === d[2] || d[0] === d[2] || isRun(d) || a1 === a2);
    t = lt() + d + a1 + a2; g = pick(REG_C);
  } else if (r === 1) {
    let d;
    if (rnd() < 0.55) { const x = 1 + ri(9); let y; do { y = ri(10); } while (y === x); d = rnd() < 0.5 ? '' + x + x + y : '' + y + x + x; if (d === '000') d = '112'; }
    else { const s = 1 + ri(7); d = rnd() < 0.5 ? '' + s + (s + 1) + (s + 2) : '' + (s + 2) + (s + 1) + s; }
    t = lt() + d + lt() + lt(); g = pick(REG_C);
  } else if (r === 2) {
    const x = 1 + ri(9); let y; do { y = ri(10); } while (y === x); const c = lt();
    t = c + x + y + x + c + c; g = pick(REG_C);
  } else if (r === 3) {
    const x = pick([1, 2, 3, 4, 5, 6, 8]); t = lt() + '' + x + x + x + lt() + lt(); g = pick(REG_C);
  } else if (r === 4) {
    const c = lt(); t = c + pick(['777', '999', '001', '007', '100']) + c + c; g = pick(REG_P);
  } else if (r === 5) {
    const c = pick(['A', 'O', 'X', 'M', 'C']); t = c + pick(['777', '999', '001', '007', '100', '700']) + c + c; g = pick(REG_L);
  } else {
    k = 'v'; t = pick(VAN) + (rnd() < 0.5 ? ' ' + String(1 + ri(99)).padStart(2, '0') : '');
  }
  const v = Math.max(1, Math.round(RAR[r].avg * (VAR_LO + (VAR_HI - VAR_LO) * rnd())));
  return { id: rid(10), r, t, g, k, v };
}
function plateHTML(p, size) {
  const cls = 'plate r' + p.r + (size ? ' ' + size : '') + (p.k === 'v' ? ' van' : '');
  if (p.k === 'v') return '<div class="' + cls + '"><span class="main">' + esc(p.t) + '</span><span class="reg"><em>★</em><small>CLUB</small></span></div>';
  const m = /^([A-Z])(\\d{3})([A-Z]{2})$/.exec(p.t);
  const main = m ? '<i>' + m[1] + '</i><b>' + m[2] + '</b><i>' + m[3] + '</i>' : esc(p.t);
  return '<div class="' + cls + '"><span class="main">' + main + '</span><span class="reg"><em>' + esc(p.g) + '</em><small>DPL</small></span></div>';
}

/* ============ состояние ============ */
const DEV = (() => { let d = ls.get(K.dev, ''); if (typeof d !== 'string' || !/^[a-z0-9]{16}$/.test(d)) { d = rid(16); ls.set(K.dev, d); } return d; })();
const S = {
  user: null, p: null, rev: 0, ver: 0, savedVer: 0, wid: rid(16), outing: false, badge: 0, notice: '', bonusAt: undefined, streak: 0, route: 'packs', ev: { lucky: null, coins: null, rain: null },
  online: 1, lock: null, ui: { anim: false }, token: 0, fxDirty: false, reloadPending: false, seenRl: null,
  pk: null, up: { id: null, add: 0, t: null }, g: { f: -1, sort: 'v', lim: 60, confirm: null }, gm: 'rocket',
  auth: { tab: 'login', err: '', busy: false }, topData: null, inShell: false,
};
function defProfile() { return { v: 1, bal: 100, inv: [], cl: 1, clicks: 0, lastFree: 0, lastCmd: 0, created: Date.now(), hist: {}, fast: false, opened: 0, round: null, crash: [], color: '', ocolors: [] }; }
function sanitize(raw) {
  const d = defProfile(); if (!raw || typeof raw !== 'object') return d;
  d.bal = clamp(Math.floor(fin(Number(raw.bal))), 0, CAP);
  d.cl = clamp(Math.floor(fin(Number(raw.cl))) || 1, 1, 80);
  d.clicks = Math.max(0, Math.floor(fin(Number(raw.clicks))));
  d.lastFree = Math.max(0, fin(Number(raw.lastFree)));
  d.lastCmd = Math.max(0, Math.floor(fin(Number(raw.lastCmd))));
  d.created = fin(Number(raw.created)) > 1e12 ? Number(raw.created) : Date.now();
  d.fast = raw.fast === true; d.color = typeof raw.color === 'string' && (raw.color === 'rainbow' || /^#[0-9a-f]{6}$/.test(raw.color)) ? raw.color : '';
  d.ocolors = Array.isArray(raw.ocolors) ? raw.ocolors.filter((x) => typeof x === 'string' && /^#[0-9a-f]{6}$/.test(x)).slice(0, 40) : []; d.opened = Math.max(0, Math.floor(fin(Number(raw.opened))));
  d.round = raw.round && typeof raw.round === 'object' ? { g: String(raw.round.g).slice(0, 10), bet: clamp(Math.floor(fin(Number(raw.round.bet))), 0, CAP) } : null;
  const okP = (x) => x && typeof x === 'object' && Number.isInteger(x.r) && x.r >= 0 && x.r <= 6 && typeof x.t === 'string' && x.t.length <= 24 && Number.isFinite(x.v) && x.v >= 1;
  const cp = (x) => ({ id: typeof x.id === 'string' ? x.id.slice(0, 16) : rid(10), r: x.r, t: x.t, g: typeof x.g === 'string' ? x.g.slice(0, 4) : '', k: x.k === 'v' ? 'v' : 's', v: Math.round(x.v) });
  d.inv = Array.isArray(raw.inv) ? raw.inv.filter(okP).slice(0, INV_CAP).map(cp) : [];
  if (raw.hist && typeof raw.hist === 'object') for (const id of Object.keys(PK)) if (Array.isArray(raw.hist[id])) d.hist[id] = raw.hist[id].filter(okP).slice(0, 12).map(cp);
  d.crash = Array.isArray(raw.crash) ? raw.crash.map(Number).filter(Number.isFinite).slice(0, 12) : [];
  return d;
}
const invValue = () => S.p.inv.reduce((a, p) => a + p.v, 0);
// Источник правды — сервер (Turso). Любое изменение помечает прогресс «грязным» и отправляется на сервер.
function markDirty() { S.ver++; schedulePush(); }
function schedulePush() { T.once('app:push', () => ping({ force: true }), 2500); }
function commit() { markDirty(); paintHead(); }
const saveSoon = markDirty;
const dirty = () => S.ver !== S.savedVer;
// Компактный формат прогресса для базы: номера как массивы [id, редкость, текст, регион, k, цена]
function deflate(p) {
  const pk = (x) => [x.id, x.r, x.t, x.g, x.k === 'v' ? 1 : 0, x.v];
  const hist = {}; for (const id of Object.keys(p.hist)) hist[id] = p.hist[id].map(pk);
  return JSON.stringify({ v: 1, bal: Math.floor(fin(p.bal)), cl: p.cl, clicks: p.clicks, lastFree: p.lastFree, lastCmd: p.lastCmd, created: p.created, fast: p.fast, opened: p.opened, round: p.round, crash: p.crash, color: p.color, ocolors: p.ocolors, inv: p.inv.map(pk), hist });
}
function inflate(str) {
  let o = null; try { o = typeof str === 'string' ? JSON.parse(str) : str; } catch (e) { /* битый JSON */ }
  if (!o || typeof o !== 'object') return null;
  const un = (a) => (Array.isArray(a) ? { id: a[0], r: a[1], t: a[2], g: a[3], k: a[4] ? 'v' : 's', v: a[5] } : a);
  const c = Object.assign({}, o); c.inv = Array.isArray(o.inv) ? o.inv.map(un) : [];
  if (o.hist && typeof o.hist === 'object') { c.hist = {}; for (const id of Object.keys(o.hist)) c.hist[id] = Array.isArray(o.hist[id]) ? o.hist[id].map(un) : []; }
  return sanitize(c);
}
function spend(n) { n = Math.floor(n); if (!(n >= 0) || n > S.p.bal) return false; S.p.bal -= n; return true; }
function earn(n) { S.p.bal = Math.min(CAP, S.p.bal + Math.max(0, Math.floor(fin(n)))); }

/* ============ формулы: единственный источник правды ============ */
// Сила ивента всегда >= 1 и всегда считается по серверному времени окончания.
function evPower(id) { const e = S.ev[id]; if (!e || e.until <= Date.now()) return 1; return e.p >= 1 ? e.p : 1; }
const sellPrice = (p) => Math.max(1, Math.round(p.v * evPower('coins')));
function weightsFor(pk) {
  const lk = evPower('lucky');
  const w = pk.w.map((x, i) => x * (i >= 2 ? lk : 1));
  const s = w.reduce((a, b) => a + b, 0);
  return w.map((x) => x / s);
}
function rollTier(w) { let r = rnd(), acc = 0, last = 0; for (let i = 0; i < w.length; i++) { if (w[i] > 0) { last = i; acc += w[i]; if (r < acc) return i; } } return last; }
function upChance(inVal, tier) {
  const mult = RAR[tier].avg / Math.max(1, inVal);
  return clamp(0.92 / mult * evPower('lucky'), 0.01, 0.85);
}
const clickBase = (L) => Math.max(1, Math.round(Math.pow(1.17, L - 1) + (L - 1) * 0.5));
const clickCost = (L) => Math.round(30 * Math.pow(1.42, L - 1));
const clickIncome = () => Math.max(1, Math.round(clickBase(S.p.cl) * evPower('coins')));
const MAX_CL = 80, COLP = 2500, NICK_PRICE = 25000;

/* ============ сеть ============ */
async function api(path, body, ms) {
  const ac = new AbortController(); const t = setTimeout(() => ac.abort(), ms || 8000);
  try {
    const r = await fetch('/api/' + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: ac.signal, cache: 'no-store' });
    let j = null; try { j = await r.json(); } catch (e) { /* пустой ответ */ }
    return { ok: r.ok, status: r.status, j };
  } catch (e) { return { ok: false, status: 0, j: null }; } finally { clearTimeout(t); }
}
const ERR_TXT = {
  nodb: 'База данных не подключена. Админу: задай TURSO_DATABASE_URL и TURSO_AUTH_TOKEN в Vercel и сделай Redeploy',
  dbinit: 'Ошибка сервера: не удалось подготовить базу Turso', not_found: 'Аккаунт не найден', bad_pass: 'Неверный пароль',
  bad_nick: 'Ник: 3–20 символов, буквы/цифры и _ . -', short_pass: 'Пароль: от 6 до 64 символов', taken: 'Этот ник уже занят',
  locked: 'Слишком много неверных попыток. Подожди 10 минут', legacy: 'Это старый аккаунт без серверного пароля. Открой «Забыл пароль» — админ выдаст временный пароль',
  bad_temp: 'Неверный или просроченный временный пароль', banned: 'Аккаунт заблокирован администратором', too_many: 'С вашей сети создано слишком много аккаунтов. Попробуй позже', no_funds: 'Не хватает баксов', cooldown: 'Ещё рано', used: 'Код уже использован', none: 'Такого кода нет', self: 'Свой код вводить нельзя', full: 'У этого кода закончились места', same_net: 'Код нельзя ввести с той же сети, что у владельца', too_old: 'Код можно ввести только в первые 7 дней', too_large: 'Слишком большой запрос', bad_json: 'Ошибка запроса',
};
function errTxt(r) {
  if (!r || r.status === 0) return 'Нет связи с сервером. Проверь интернет и попробуй ещё раз';
  const c = r.j && r.j.error; return ERR_TXT[c] || (r.j && r.j.message) || 'Ошибка сервера (' + r.status + ')';
}
const pingBody = (extra) => ({ id: DEV, token: S.user.token, wid: S.wid, rev: S.rev, ack: S.p.lastCmd, color: S.p.color, ...(dirty() ? { state: deflate(S.p) } : {}), ...extra });
let pinging = false;
function applyCmds(cmds) {
  let applied = false;
  for (const c of Array.isArray(cmds) ? cmds : []) {
    if (!c || !(c.id > S.p.lastCmd)) continue;
    const a = Math.max(0, fin(Number(c.amount)));
    if (c.kind === 'give') S.p.bal = Math.min(CAP, S.p.bal + a);
    else if (c.kind === 'take') S.p.bal = Math.max(0, S.p.bal - a);
    else if (c.kind === 'zero') S.p.bal = 0;
    S.p.lastCmd = c.id; applied = true;
  }
  if (applied) { commit(); toast('Админ изменил твой баланс', 'bad'); }
}
// Отправка прогресса + присутствие. Возвращает true, если сервер ответил нормально.
async function ping(opts) {
  opts = opts || {};
  if (!S.user || pinging || (document.hidden && !opts.force)) return false;
  const who = S.user.token, sent = S.ver; pinging = true;
  const r = await api('ping', pingBody({}), 10000);
  pinging = false;
  if (!S.user || S.user.token !== who) return false;
  const j = r.j; if (!j) return false;
  if (r.status === 401) { forceLogout('Сессия недействительна — войди заново'); return false; }
  if (!r.ok) return false;
  if (typeof j.online === 'number') { S.online = j.online; }
  S.badge = j.badge ? 1 : 0; S.notice = j.notice || '';
  if (j.bonus) { S.bonusAt = Date.now() + j.bonus.left; S.streak = j.bonus.streak; }
  paintHead(); paintNotice();
  if (typeof j.rev === 'number') S.rev = j.rev;
  if (j.conflict && j.conflict.state) {
    const p = inflate(j.conflict.state);
    if (p) { S.p = p; S.rev = j.conflict.rev; S.savedVer = S.ver; paintHead(); refreshFx(); toast('Аккаунт открыт на другом устройстве — прогресс обновлён', 'bad'); }
  } else if (j.saved) S.savedVer = sent;
  applyCmds(j.cmds);
  applyEv(j);
  if (typeof j.rl === 'number') {
    if (S.seenRl === null) S.seenRl = j.rl;
    else if (j.rl > S.seenRl) { S.seenRl = j.rl; S.reloadPending = true; flushDeferred(); }
  }
  if (dirty() && !T.m.has('app:push')) schedulePush();
  return true;
}
// Последняя отправка при закрытии вкладки (keepalive ограничен ~64 КБ — тогда шлём без прогресса).
function sendFinal() {
  if (!S.user || !S.p) return;
  try {
    let body = JSON.stringify(pingBody({ bye: true }));
    if (body.length > 60000) body = JSON.stringify(pingBody({ bye: true, state: undefined }));
    fetch('/api/ping', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body, keepalive: true }).catch(() => {});
  } catch (e) { /* ignore */ }
}
function applyEv(j) {
  let ch = false; const now = Date.now();
  for (const id of ['lucky', 'coins', 'rain']) {
    const e = j[id], old = S.ev[id];
    if (e && Number.isFinite(e.p) && Number.isFinite(e.left) && e.left > 0) {
      const n = { p: Math.max(1, e.p), until: now + e.left };
      if (!old || old.p !== n.p || Math.abs(old.until - n.until) > 4000) ch = ch || !old || old.p !== n.p;
      S.ev[id] = n;
    } else if (old) { S.ev[id] = null; ch = true; }
  }
  paintBanner(); syncRain();
  if (ch) refreshFx();
}
function refreshFx() { if (S.lock || S.ui.anim) S.fxDirty = true; else if (S.user) render(); }
function flushDeferred() {
  if (S.lock || S.ui.anim) return;
  if (S.reloadPending) { S.reloadPending = false; T.clearAll(); (async () => { if (S.user) await ping({ force: true }); location.reload(); })(); return; }
  if (S.fxDirty) { S.fxDirty = false; if (S.user) render(); }
}
function lockOn(msg) { S.lock = msg; paintNav(); }
function lockOff() { S.lock = null; paintNav(); flushDeferred(); }

/* ============ дождь, баннер, тик ============ */
function syncRain() {
  if (evPower('rain') > 1 || (S.ev.rain && S.ev.rain.until > Date.now())) {
    if (!T.m.has('app:rain')) T.every('app:rain', () => {
      const box = $('#rain'); if (!box || box.children.length > 50 || document.hidden) return;
      const b = document.createElement('i'); b.className = 'bill'; b.textContent = '$';
      b.style.left = (Math.random() * 96) + '%'; b.style.setProperty('--d', (3 + Math.random() * 3) + 's'); b.style.setProperty('--rot', (Math.random() * 500 - 250) + 'deg');
      b.addEventListener('animationend', () => b.remove()); box.appendChild(b);
    }, 260);
  } else T.clear('app:rain');
}
const EVN = { lucky: ['УДАЧА', 'lucky'], coins: ['КУШ', 'coins'], rain: ['ДОЖДЬ $', 'rain'] };
function paintBanner() {
  const bar = $('#evbar'); if (!bar) return; const now = Date.now(); let h = '';
  for (const id of ['lucky', 'coins', 'rain']) {
    const e = S.ev[id]; if (!e || e.until <= now) continue;
    h += '<span class="evc ' + id + '">' + EVN[id][0] + (id === 'rain' ? '' : ' ×' + e.p) + ' · ' + mmss(e.until - now) + '</span>';
  }
  if (bar.dataset.h !== h) { bar.dataset.h = h; bar.innerHTML = h; }
}
function tick() {
  if (!S.user) return; const now = Date.now(); let ch = false;
  for (const id of ['lucky', 'coins', 'rain']) { const e = S.ev[id]; if (e && e.until <= now) { S.ev[id] = null; ch = true; } }
  paintBanner(); if (ch) { syncRain(); refreshFx(); }
  const f = $('#free-cd'); if (f) f.textContent = freeLabel();
  const bb = $('#bonus'); if (bb && S.bonusAt !== undefined) { const l = Math.max(0, S.bonusAt - Date.now()); bb.textContent = l > 0 ? '🎁 ' + mmss(l) : '🎁 Бонус!'; bb.classList.toggle('ready', l <= 0); }
  const fb = $('#free-btn'); if (fb && S.route === 'pack' && S.pk === 'free') { const l = freeLeft(); fb.disabled = l > 0; fb.textContent = l > 0 ? 'Через ' + mmss(l) : 'Открыть бесплатно'; }
}
const freeLeft = () => Math.max(0, PK.free.cd - (Date.now() - S.p.lastFree));
const freeLabel = () => (freeLeft() > 0 ? 'Через ' + mmss(freeLeft()) : 'Готов — забирай!');
function startLoops() {
  T.every('app:ping', ping, PING_MS); T.every('app:tick', tick, 1000); ping(); paintBanner(); syncRain();
}

/* ============ аккаунты: всё хранится на сервере (Turso), в браузере только токен ============ */
const normNick = (s) => String(s || '').trim().toLowerCase();
function startSession(j, token) {
  const state = inflate(j.state);
  S.user = { nick: j.nick, token: token || j.token }; S.p = state || defProfile();
  if (!state) { S.p.created = Number(j.created) > 1e12 ? Number(j.created) : Date.now(); S.p.fast = ls.get(K.prefs, {}).fast === true; }
  S.rev = j.rev || 0; S.ver = 0; S.savedVer = state ? 0 : -1; // новый аккаунт: стартовый прогресс уйдёт на сервер сразу
  S.lock = null; S.ev = { lucky: null, coins: null, rain: null }; S.seenRl = null; S.reloadPending = false; S.fxDirty = false; S.topData = null;
  S.route = 'packs'; S.up = { id: null, add: 0, t: null }; S.g = { f: -1, sort: 'v', lim: 60, confirm: null };
  RK.on = false; MN.on = false; RK.done = null; MN.done = null; pinging = false;
  if (!ls.set(K.sess, { nick: j.nick, token: S.user.token })) toast('Браузер не сохраняет данные сайта — после перезагрузки придётся войти заново', 'bad');
  if (S.p.round) { const b = S.p.round.bet; S.p.round = null; markDirty(); toast('Раунд был прерван — ставка ' + usd(b) + ' сгорела', 'bad'); }
  applyCmds(j.cmds); startLoops(); render();
  if (dirty()) schedulePush();
}
function forceLogout(msg) {
  closeOv(); T.clearAll(); S.lock = null; S.user = null; S.p = null; S.inShell = false; ls.del(K.sess); pinging = false; S.outing = false;
  RK.on = false; MN.on = false; renderAuth(); if (msg) toast(msg, 'bad');
}
async function logout() {
  if (S.lock) { toast(S.lock, 'bad'); return; }
  if (S.outing || !S.user) return; S.outing = true; T.clear('app:push');
  for (let i = 0; pinging && i < 40; i++) await new Promise((r) => setTimeout(r, 100));
  if (dirty() && !(await ping({ force: true })) ) { S.outing = false; toast('Не удалось сохранить прогресс. Проверь связь и повтори', 'bad'); schedulePush(); return; }
  const token = S.user && S.user.token; await api('logout', { token });
  T.clearAll(); S.user = null; S.p = null; S.inShell = false; ls.del(K.sess); pinging = false; S.outing = false; renderAuth();
}
async function authGo() {
  const a = S.auth; if (a.busy) return; a.busy = true; a.err = ''; paintAuthBtn();
  try {
    // значения читаем в момент отправки — так работает и автозаполнение менеджера паролей
    const nick = normNick($('#a-nick') && $('#a-nick').value), pass = ($('#a-pass') && $('#a-pass').value) || '';
    a.nick = nick;
    if (!NICK_RE.test(nick)) throw new Error(ERR_TXT.bad_nick);
    if (!pass) throw new Error('Введи пароль');
    if (a.tab !== 'login' && pass.length < 6) throw new Error(ERR_TXT.short_pass);
    let r;
    if (a.tab === 'reg') r = await api('register', { nick, pass });
    else if (a.tab === 'login') r = await api('login', { nick, pass });
    else {
      const temp = String(($('#a-temp') && $('#a-temp').value) || '').trim();
      if (!temp) throw new Error('Введи временный пароль от админа');
      const old = ls.get('dpl.v1.state.' + nick, null); // прогресс старой версии (если был в этом браузере) переносится один раз
      r = await api('redeem', { nick, temp, pass, state: old ? deflate(sanitize(old)) : undefined });
    }
    if (!r.ok || !r.j || !r.j.ok) throw new Error(errTxt(r));
    startSession(r.j); if (a.tab === 'forgot') toast('Пароль обновлён', 'ok');
  } catch (e) { a.err = e.message || 'Ошибка'; }
  a.busy = false; if (!S.user) renderAuth();
}
function paintAuthBtn() { const b = $('#a-go'); if (b) b.disabled = S.auth.busy; }
function renderAuth() {
  document.body.classList.remove('is-admin'); S.inShell = false; const a = S.auth;
  const tab = (id, n) => '<button type="button" data-act="a-tab" data-t="' + id + '" class="' + (a.tab === id ? 'on' : '') + '">' + n + '</button>';
  $('#app').innerHTML = '<div class="auth wrap"><h1>DRIFT<span>PLATE</span></h1><p class="sub">Ночной гараж редких номеров. Аккаунт хранится на сервере — заходи с любого устройства.</p>' +
    '<div class="card"><div class="tabs">' + tab('login', 'Вход') + tab('reg', 'Регистрация') + tab('forgot', 'Забыл пароль') + '</div>' +
    '<form id="authForm" autocomplete="on" novalidate><label class="f" for="a-nick">Ник</label><input type="text" id="a-nick" name="username" maxlength="20" autocomplete="username" autocapitalize="none" spellcheck="false" value="' + esc(a.nick || '') + '">' +
    (a.tab === 'forgot' ? '<label class="f" for="a-temp">Временный пароль от админа</label><input type="text" id="a-temp" name="temp" maxlength="64" autocomplete="off" autocapitalize="none" spellcheck="false">' : '') +
    '<label class="f" for="a-pass">' + (a.tab === 'forgot' ? 'Новый пароль (от 6 символов)' : a.tab === 'reg' ? 'Пароль (от 6 символов)' : 'Пароль') + '</label><input type="password" id="a-pass" name="password" maxlength="64" autocomplete="' + (a.tab === 'login' ? 'current-password' : 'new-password') + '">' +
    '<div class="err" id="a-err">' + esc(a.err) + '</div>' +
    '<button type="submit" class="btn big" id="a-go" style="width:100%;margin-top:8px"' + (a.busy ? ' disabled' : '') + '>' + (a.tab === 'reg' ? 'Создать аккаунт' : a.tab === 'forgot' ? 'Восстановить' : 'Войти') + '</button></form></div>' +
    '<p class="muted" style="text-align:center;margin-top:18px;font-size:12px"><a href="#pit" style="color:inherit">пульт</a></p></div>';
}

/* ============ каркас и роутер ============ */
const NAV = [['packs', 'Паки'], ['upgrade', 'Апгрейд'], ['games', 'Игры'], ['clicker', 'Кликер'], ['garage', 'Гараж'], ['top', 'Топ']];
function ensureShell() {
  if (S.inShell && $('#view')) return; document.body.classList.remove('is-admin');
  $('#app').innerHTML = '<header class="hd"><div class="wrap"><div class="logo">DRIFT<span>PLATE</span></div><div class="sp"></div>' +
    '<div class="pill hide-s"><i class="dot"></i><span id="onl">1</span></div><button class="pill bonusb" id="bonus" data-act="bonus">🎁</button><div class="pill bal" id="bal">$0</div>' +
    '<button class="pill" data-act="profile" title="Профиль"><span class="nick" id="nick"></span> ⚙</button></div></header>' +
    '<div id="notice" class="notice" hidden></div><div id="evbar"></div><nav class="nav" id="nav"></nav><main class="wrap" id="view"></main>';
  S.inShell = true; paintHead(); paintNav(); paintBanner(); paintNotice(); tick();
}
function paintHead() {
  const b = $('#bal'); if (!b || !S.p) return; b.textContent = usd(S.p.bal);
  const o = $('#onl'); if (o) o.textContent = S.online + ' онлайн'; const n = $('#nick'); if (n) n.innerHTML = nickHTML(S.user.nick, S.badge, S.p.color);
}
function paintNav() {
  const nav = $('#nav'); if (!nav) return; const cur = S.route === 'pack' ? 'packs' : S.route;
  nav.innerHTML = NAV.map(([id, n]) => '<button data-act="go" data-r="' + id + '" class="' + (id === cur ? 'on' : '') + (S.lock && id !== cur ? ' lk' : '') + '">' + n + '</button>').join('');
}
function go(route, arg) {
  if (S.lock && route !== S.route) { toast(S.lock, 'bad'); return; }
  S.route = route; if (route === 'pack') S.pk = arg; render();
}
function render() {
  if (!S.user) { renderAuth(); return; }
  S.token++; T.clearPrefix('view:'); T.clearPrefix('anim:'); S.ui = { anim: false };
  ensureShell(); paintNav(); paintHead();
  const v = $('#view'); window.scrollTo(0, 0);
  const R = { packs: vPacks, pack: vPack, upgrade: vUpgrade, games: vGames, clicker: vClicker, garage: vGarage, top: vTop };
  const fn = R[S.route] || vPacks; v.innerHTML = fn.view(); if (fn.mount) fn.mount();
}
function view(view, mount) { const f = () => {}; f.view = view; f.mount = mount; return f; }

/* ---- ник с цветом и галочкой, объявление ---- */
function nickHTML(nick, b, c) {
  const col = typeof c === 'string' && /^#[0-9a-f]{6}$/.test(c) ? ' style="color:' + c + '"' : '', rb = c === 'rainbow' ? ' rbw' : '';
  return '<span class="nk' + rb + '"' + col + '>' + esc(nick) + '</span>' + (b ? '<i class="vf" title="Подтверждённый игрок">✔</i>' : '');
}
function paintNotice() { const n = $('#notice'); if (!n) return; n.hidden = !S.notice; n.textContent = S.notice ? '📢 ' + S.notice : ''; }
const closeOv = () => { const o = $('#ov'); if (o) o.innerHTML = ''; };
function openOv(html) { const o = $('#ov'); if (o) o.innerHTML = '<div class="ovb"><div class="modal"><button class="mx" data-act="ov-x">✕</button>' + html + '</div></div>'; }

/* ============ экран: паки ============ */
const vPacks = view(() => {
  const cards = PACKS.map((pk) => {
    const tiers = pk.w.map((x, i) => (x > 0 ? i : -1)).filter((i) => i >= 0).slice(-2);
    return '<button class="card pack" data-act="open-pack" data-id="' + pk.id + '" style="--hc:' + pk.hc + '"><div class="art">' +
      tiers.map((i) => plateHTML(SAMPLE[i], 'sm')).join('') + '</div><div><h3>' + esc(pk.n) + '</h3><div class="tag">' + esc(pk.tag) + '</div></div>' +
      '<div class="price' + (pk.price ? '' : ' free') + '">' + (pk.price ? usd(pk.price) : '<span id="free-cd">' + freeLabel() + '</span>') + '</div></button>';
  }).join('');
  return '<div class="sec-h"><h2>Паки номеров</h2><p>Чем дороже пак — тем выше шанс на зеркальные, королевские и эксклюзивные номера.</p></div><div class="grid packs">' + cards + '</div>';
});

function oddsHTML(pk) {
  const w = weightsFor(pk), lk = evPower('lucky');
  return '<table class="odds"><tr><th>Редкость</th><th>Шанс</th><th>Цена номера</th></tr>' +
    pk.w.map((x, i) => {
      if (!(x > 0)) return '';
      const base = x / pk.w.reduce((a, b) => a + b, 0) * 100, now = w[i] * 100;
      return '<tr><td class="rc r' + i + '"><b>' + RAR[i].n + '</b></td><td>' + pct(now) + (lk > 1 && i >= 2 ? ' <span class="boost">▲ было ' + pct(base) + '</span>' : '') +
        '</td><td>' + usd(Math.round(RAR[i].avg * VAR_LO)) + '–' + usd(Math.round(RAR[i].avg * VAR_HI)) + '</td></tr>';
    }).join('') + '</table>';
}
function histHTML() {
  const h = S.p.hist[S.pk] || [];
  return h.length ? h.map((p) => '<div>' + plateHTML(p, 'sm') + '<span class="rc r' + p.r + '">' + usd(p.v) + '</span></div>').join('') : '<div class="muted">Пока пусто — открой первый пак</div>';
}
const vPack = view(() => {
  const pk = PK[S.pk] || PACKS[0]; S.pk = pk.id; const free = pk.price === 0;
  const multi = free ? '' : [2, 3, 5, 10].map((n) => '<button class="btn alt pbtn" data-act="pack-open" data-n="' + n + '">×' + n + ' · ' + usd(pk.price * n) + '</button>').join('');
  const l = freeLeft();
  return '<button class="back" data-act="go" data-r="packs">← Все паки</button><div class="row"><h2 style="font-size:28px">' + esc(pk.n) + '</h2><div class="sp"></div><div class="price' + (free ? ' free' : '') + '">' + (free ? 'БЕСПЛАТНО' : usd(pk.price)) + '</div></div>' +
    '<div class="reel-wrap" id="reelWrap"><div class="reel-mark"></div><div class="reel" id="reel"></div></div>' +
    '<div class="row"><button class="btn big pbtn" id="' + (free ? 'free-btn' : 'open1') + '" data-act="pack-open" data-n="1"' + (free && l > 0 ? ' disabled' : '') + '>' +
    (free ? (l > 0 ? 'Через ' + mmss(l) : 'Открыть бесплатно') : 'Открыть · ' + usd(pk.price)) + '</button>' + multi +
    '<label class="chk"><input type="checkbox" data-in="fast"' + (S.p.fast ? ' checked' : '') + '> Быстрый режим</label></div>' +
    '<div id="drops"></div><div class="cols" style="margin-top:14px"><section class="card"><h3 style="margin-bottom:8px">Шансы выпадения</h3>' + oddsHTML(pk) +
    (evPower('lucky') > 1 ? '<p class="boost" style="margin-top:8px">Активна УДАЧА ×' + evPower('lucky') + ': шансы Зеркала и выше увеличены</p>' : '') +
    '</section><section class="card"><h3 style="margin-bottom:8px">Недавние дропы</h3><div class="hist" id="hist">' + histHTML() + '</div></section></div>';
}, () => {
  const pk = PK[S.pk], w = weightsFor(pk), reel = $('#reel'); if (!reel) return;
  const items = []; for (let i = 0; i < 12; i++) items.push(genPlate(rollTier(w)));
  reel.innerHTML = items.map((p) => '<div class="ritem r' + p.r + '">' + plateHTML(p, 'sm') + '</div>').join('');
});
function setPackBtns(dis) { document.querySelectorAll('.pbtn').forEach((b) => { b.disabled = dis || (b.id === 'free-btn' && freeLeft() > 0); }); }
function spinReel(winner, w) {
  return new Promise((res) => {
    const reel = $('#reel'), wrap = $('#reelWrap'); if (!reel || !wrap) { res(); return; }
    const W = 190, WIN = 38, N = 46, items = [];
    for (let i = 0; i < N; i++) items.push(i === WIN ? winner : genPlate(rollTier(w)));
    reel.style.transition = 'none'; reel.style.transform = 'translateX(0)';
    reel.innerHTML = items.map((p, i) => '<div class="ritem r' + p.r + (i === WIN ? ' win' : '') + '">' + plateHTML(p, 'sm') + '</div>').join('');
    void reel.offsetWidth;
    const off = wrap.clientWidth / 2 - (WIN * W + W / 2) + (rnd() - 0.5) * W * 0.6;
    reel.style.transition = 'transform 4.4s cubic-bezier(.12,.7,.1,1)'; reel.style.transform = 'translateX(' + off + 'px)';
    T.once('anim:reel', res, 4600);
  });
}
let lastDrops = [];
async function openPack(n) {
  const pk = PK[S.pk]; if (!pk || S.ui.anim) return;
  if (pk.price === 0 && (n !== 1 || freeLeft() > 0)) { toast('Бесплатный пак ещё не готов', 'bad'); return; }
  if (S.p.inv.length + n > INV_CAP) { toast('Гараж переполнен — продай лишнее', 'bad'); return; }
  if (!spend(pk.price * n)) { toast('Не хватает баксов', 'bad'); return; }
  if (pk.price === 0) S.p.lastFree = Date.now();
  const w = weightsFor(pk), drops = [];
  for (let i = 0; i < n; i++) drops.push(genPlate(rollTier(w)));
  S.p.inv.push(...drops); S.p.opened += n;
  const h = S.p.hist[pk.id] || (S.p.hist[pk.id] = []); for (const d of drops) h.unshift({ ...d }); h.length = Math.min(h.length, 12);
  commit(); const tok = S.token;
  if (n === 1 && !S.p.fast) {
    S.ui.anim = true; setPackBtns(true); await spinReel(drops[0], w);
    if (tok !== S.token) return; S.ui.anim = false;
  }
  setPackBtns(false); showDrops(drops); const hs = $('#hist'); if (hs) hs.innerHTML = histHTML(); flushDeferred();
}
function showDrops(drops) {
  const box = $('#drops'); if (!box) return; lastDrops = drops.map((d) => d.id);
  const total = drops.reduce((a, d) => a + sellPrice(d), 0);
  box.innerHTML = '<div class="grid drops">' + drops.map((p, i) => '<div class="card drop r' + p.r + '" style="--i:' + i + '">' + plateHTML(p, 'lg') + '<div class="rc"><b>' + RAR[p.r].n + '</b></div><div class="v">' + usd(sellPrice(p)) + '</div></div>').join('') + '</div>' +
    '<div class="row" style="margin-top:12px"><button class="btn pink" data-act="sell-drops">Продать всё за ' + usd(total) + '</button><span class="muted">или оставь в гараже</span></div>';
}

/* ============ экран: гараж ============ */
function garageList() {
  const g = S.g; let list = S.p.inv.filter((p) => g.f < 0 || p.r === g.f);
  list = list.slice(); if (g.sort === 'v') list.sort((a, b) => b.v - a.v); else if (g.sort === 'r') list.sort((a, b) => b.r - a.r || b.v - a.v); else list.reverse();
  return list;
}
const vGarage = view(() => {
  const g = S.g, inv = S.p.inv; if (!inv.length) return '<div class="sec-h"><h2>Гараж</h2></div><div class="card empty">Гараж пуст. Открой пак и выбей первые номера.</div>';
  const list = garageList(), shown = list.slice(0, g.lim), total = list.reduce((a, p) => a + sellPrice(p), 0);
  const chips = ['<button class="chip' + (g.f < 0 ? ' on' : '') + '" data-act="g-filter" data-f="-1">Все · ' + inv.length + '</button>'].concat(RAR.map((r, i) => {
    const c = inv.filter((p) => p.r === i).length; return c ? '<button class="chip r' + i + (g.f === i ? ' on' : '') + '" data-act="g-filter" data-f="' + i + '">' + r.n + ' · ' + c + '</button>' : '';
  })).join('');
  const cheap = inv.filter((p) => p.r <= 1);
  return '<div class="sec-h"><h2>Гараж</h2><p>Стоимость показана с учётом активного ивента КУШ.</p></div><div class="chips">' + chips + '</div>' +
    '<div class="row" style="margin-bottom:12px"><select data-in="g-sort" style="width:auto"><option value="v"' + (g.sort === 'v' ? ' selected' : '') + '>Дороже сверху</option><option value="r"' + (g.sort === 'r' ? ' selected' : '') + '>По редкости</option><option value="n"' + (g.sort === 'n' ? ' selected' : '') + '>Новые сверху</option></select>' +
    '<div class="sp"></div>' + (cheap.length ? '<button class="btn sm ghost" data-act="g-sellcheap">Продать Стрит+Ровный (' + cheap.length + ')</button>' : '') +
    '<button class="btn sm ' + (g.confirm === 'all' ? 'bad' : 'pink') + '" data-act="g-sellall">' + (g.confirm === 'all' ? 'Точно продать ' + list.length + ' за ' + usd(total) + '?' : 'Продать ' + (g.f < 0 ? 'всё' : 'выбранное') + ' · ' + usd(total)) + '</button></div>' +
    '<div class="grid inv">' + shown.map((p) => '<div class="card it r' + p.r + '">' + plateHTML(p) + '<div class="meta"><span class="rc"><b>' + RAR[p.r].n + '</b></span><span>' + usd(sellPrice(p)) + '</span></div><button class="btn sm" style="width:100%" data-act="g-sell" data-id="' + esc(p.id) + '">Продать</button></div>').join('') + '</div>' +
    (list.length > shown.length ? '<div class="row" style="justify-content:center;margin-top:12px"><button class="btn ghost" data-act="g-more">Показать ещё (' + (list.length - shown.length) + ')</button></div>' : '');
});
function sellMany(items) {
  if (!items.length) return 0; const ids = new Set(items.map((p) => p.id)); const total = items.reduce((a, p) => a + sellPrice(p), 0);
  S.p.inv = S.p.inv.filter((p) => !ids.has(p.id)); earn(total); commit(); return total;
}

/* ============ экран: апгрейд ============ */
const selPlate = () => S.p.inv.find((p) => p.id === S.up.id) || null;
function upTargets(inVal) { const o = []; for (let r = 0; r < RAR.length; r++) if (RAR[r].avg > inVal * 1.02 && RAR[r].avg / inVal <= 150) o.push(r); return o; }
function upListHTML() {
  const list = S.p.inv.slice().sort((a, b) => b.v - a.v).slice(0, 40);
  return '<div class="grid" style="grid-template-columns:repeat(auto-fill,minmax(210px,1fr))">' + list.map((p) => '<button class="card it' + (p.id === S.up.id ? ' sel' : '') + '" data-act="up-pick" data-id="' + esc(p.id) + '">' + plateHTML(p, 'sm') + '<div class="meta"><span class="rc r' + p.r + '">' + RAR[p.r].n + '</span><span>' + usd(p.v) + '</span></div></button>').join('') + '</div>' +
    (S.p.inv.length > 40 ? '<p class="muted" style="margin-top:8px">Показаны 40 самых дорогих из ' + S.p.inv.length + '</p>' : '');
}
function upSelHTML() {
  const pl = selPlate(); if (!pl) return '<div class="empty">Выбери номер слева</div>';
  return '<div style="text-align:center">' + plateHTML(pl, 'lg') + '<div class="muted" style="margin-top:6px">Стоимость <b class="acid">' + usd(pl.v) + '</b></div></div>' +
    '<label class="f">Докинуть баксов (по желанию)</label><input type="number" min="0" step="1" id="up-add" data-in="up-add" data-k="upadd" value="' + (S.up.add || '') + '" placeholder="0">' +
    '<div class="row" style="margin-top:8px"><button class="chip" data-act="up-addq" data-k="0">0</button><button class="chip" data-act="up-addq" data-k="25">+25%</button><button class="chip" data-act="up-addq" data-k="100">+100%</button><button class="chip" data-act="up-addq" data-k="max">Всё</button></div>';
}
function upTHTML() {
  const pl = selPlate(); if (!pl) return '';
  const add = clamp(Math.floor(fin(S.up.add)), 0, S.p.bal), inVal = pl.v + add, ts = upTargets(inVal);
  if (!ts.length) return '<div class="empty">Цели выше недоступны: шанс слишком мал или номер уже топовый. Сними докид.</div>';
  if (S.up.t === null || !ts.includes(S.up.t)) S.up.t = ts[0];
  const ch = upChance(inVal, S.up.t), lk = evPower('lucky');
  return '<div class="tgts">' + ts.map((r) => '<button class="tgt r' + r + (r === S.up.t ? ' on' : '') + '" data-act="up-tgt" data-t="' + r + '"><span class="rc"><b>' + RAR[r].n + '</b> <span class="muted">×' + (RAR[r].avg / inVal).toFixed(1) + '</span></span><b>' + pct(upChance(inVal, r) * 100) + '</b></button>').join('') + '</div>' +
    '<div class="ring" id="upRing" style="--p:' + (ch * 100).toFixed(2) + '"><div class="needle" id="upNeedle"></div><div class="pc">' + (ch * 100).toFixed(ch < 0.1 ? 1 : 0) + '%</div></div>' +
    (lk > 1 ? '<p class="boost" style="text-align:center">УДАЧА ×' + lk + ' уже учтена в шансе</p>' : '') +
    '<button class="btn big" style="width:100%" data-act="up-go"' + (S.ui.anim ? ' disabled' : '') + '>Апгрейд' + (add ? ' · −' + usd(add) : '') + '</button>' +
    '<div class="row" style="margin-top:10px;justify-content:center"><label class="chk"><input type="checkbox" data-in="fast"' + (S.p.fast ? ' checked' : '') + '> Быстрый режим</label></div>';
}
const vUpgrade = view(() => {
  const head = '<div class="sec-h"><h2>Апгрейд</h2><p>Поставь номер (и баксы) — рискни и получи номер выбранной редкости. Номер сгорает в любом случае.</p></div>';
  if (!S.p.inv.length && !S.upRes) return head + '<div class="card empty">Нет номеров для апгрейда. Открой пак.</div>';
  const r = S.upRes; S.upRes = null;
  const res = r ? '<div class="res ' + (r.win ? 'win' : 'lose') + '">' + (r.win ? '<b class="acid">УСПЕХ!</b><div style="margin:8px 0">' + plateHTML(r.plate, 'lg') + '</div>' : '<b style="color:var(--bad)">НЕ ПОВЕЗЛО</b><div class="muted">Выпало ' + (r.roll * 100).toFixed(2) + '% при шансе ' + (r.chance * 100).toFixed(2) + '%</div>') + '</div>' : '';
  return head + '<div class="cols eq"><section class="card"><h3 style="margin-bottom:10px">Твои номера</h3><div id="upList">' + upListHTML() + '</div></section>' +
    '<section class="card"><h3 style="margin-bottom:10px">Ставка</h3><div id="upSel">' + upSelHTML() + '</div><div id="upT" style="margin-top:12px">' + upTHTML() + '</div>' + res + '</section></div>';
});
function repaintUpT() { const t = $('#upT'); if (t) t.innerHTML = upTHTML(); }
function doUpgrade() {
  const pl = selPlate(); if (!pl || S.ui.anim) return;
  const add = clamp(Math.floor(fin(S.up.add)), 0, S.p.bal), inVal = pl.v + add, t = S.up.t;
  if (t === null || !upTargets(inVal).includes(t)) { toast('Выбери цель', 'bad'); return; }
  const chance = upChance(inVal, t);
  if (add > 0 && !spend(add)) { toast('Не хватает баксов', 'bad'); return; }
  const roll = rnd(), win = roll < chance, np = win ? genPlate(t) : null;
  S.p.inv = S.p.inv.filter((p) => p.id !== pl.id); if (np) S.p.inv.push(np);
  commit(); S.up = { id: null, add: 0, t: null }; S.upRes = { win, plate: np, roll, chance };
  const finish = () => { S.ui.anim = false; render(); flushDeferred(); };
  const needle = $('#upNeedle');
  if (S.p.fast || !needle) { finish(); return; }
  S.ui.anim = true; const tok = S.token; const btn = document.querySelector('[data-act="up-go"]'); if (btn) btn.disabled = true;
  needle.style.transform = 'rotate(' + (360 * 4 + roll * 360) + 'deg)';
  T.once('anim:up', () => { if (tok === S.token) finish(); }, 2900);
}

/* ============ экран: кликер ============ */
function clickerInfo() {
  const L = S.p.cl, max = L >= MAX_CL, cost = clickCost(L), nextBase = clickBase(L + 1);
  return '<div class="muted">Уровень <b class="acid">' + L + '</b> · доход за клик <b class="acid">' + usd(clickIncome()) + '</b>' + (evPower('coins') > 1 ? ' <span class="boost">КУШ ×' + evPower('coins') + '</span>' : '') + '</div>' +
    '<div class="muted" style="margin:4px 0 12px">Всего нажатий: ' + S.p.clicks.toLocaleString('ru-RU') + '</div>' +
    '<button class="btn" data-act="cl-up"' + (max ? ' disabled' : '') + '>' + (max ? 'Максимальный уровень' : 'Прокачать · ' + usd(cost) + ' (→ ' + usd(Math.round(nextBase * evPower('coins'))) + '/клик)') + '</button>';
}
const vClicker = view(() => '<div class="sec-h"><h2>Кликер</h2><p>Жми на педаль газа и зарабатывай баксы. Прокачка поднимает доход за клик.</p></div>' +
  '<div class="card" style="text-align:center"><div id="pedalBox" style="position:relative;display:inline-block"><div class="pedal" data-pedal="1">ГАЗ</div></div><div id="clInfo">' + clickerInfo() + '</div></div>');
let lastClick = 0;
function floatText(box, x, y, txt) {
  const f = document.createElement('div'); f.className = 'float'; f.textContent = txt; f.style.left = x + 'px'; f.style.top = y + 'px';
  f.addEventListener('animationend', () => f.remove()); box.appendChild(f);
}

/* ============ экран: топ ============ */
function topHTML() {
  const d = S.topData; if (!d) return '<div class="empty">Загрузка…</div>';
  if (d.err) return '<div class="empty">Таблица недоступна. Попробуй позже.</div>';
  const me = S.user.nick;
  const rows = d.top.map((x, i) => '<tr class="' + (x.nick === me ? 'me' : '') + '"><td class="medal">' + (i + 1) + '</td><td>' + nickHTML(x.nick, x.b, x.c) + '</td><td>' + usd(x.bal) + '</td></tr>').join('');
  return '<table class="tp"><tr><th></th><th>Игрок</th><th>Баксы</th></tr>' + (rows || '<tr><td colspan="3" class="empty">Пока никого</td></tr>') + '</table>' +
    '<p class="muted" style="margin-top:12px">Твоё место: <b class="acid">' + (d.rank ? '#' + d.rank : '—') + '</b> из ' + d.total + '</p>';
}
async function loadTop() {
  if (!S.user) return; const tok = S.token;
  const r = await api('top', { token: S.user.token });
  if (tok !== S.token) return;
  S.topData = r.j && Array.isArray(r.j.top) ? r.j : { err: true };
  const box = $('#topBox'); if (box) box.innerHTML = topHTML();
}
const vTop = view(() => '<div class="sec-h"><h2>Топ игроков</h2><p>Рейтинг по баксам. Обновляется каждые 30 секунд.</p></div><div class="card" id="topBox">' + topHTML() + '</div>',
  () => { loadTop(); T.every('view:top', loadTop, 30000); });

/* ============ экран: игры ============ */
const RK = { on: false, bet: 0, crash: 1, t0: 0, auto: 0, done: null };
const MN = { on: false, bet: 0, mines: 3, set: null, open: null, done: null };
const GB = { rk: '', auto: '', mn: '', cnt: 3 };
const MINES_OPT = [1, 2, 3, 5, 8, 12, 20, 24];
const rkRaw = () => Math.exp(0.09 * (performance.now() - RK.t0) / 1000);
const rkFloor = (m) => Math.floor(m * 100) / 100;
function minerMult(mines, safe) { let m = 0.95; for (let i = 0; i < safe; i++) m *= (25 - i) / (25 - mines - i); return m; }
function rocketHTML() {
  const hist = S.p.crash.map((c) => '<span style="color:' + (c < 2 ? 'var(--bad)' : 'var(--ok)') + '">×' + c.toFixed(2) + '</span>').join('');
  const d = RK.done;
  return '<div class="card"><h3>Нитро-разгон</h3><p class="muted">Жми «Старт», поднимай обороты и забирай выигрыш до того, как движок заглохнет.</p>' +
    '<div class="rk-mult' + (d ? (d.win ? ' win' : ' crash') : '') + '" id="rk-mult">' + (RK.on ? '×1.00' : d ? (d.win ? '×' + d.m.toFixed(2) : 'ЗАГЛОХ ×' + d.m.toFixed(2)) : '×1.00') + '</div>' +
    '<div class="rk-gauge"><i id="rk-bar"></i></div>' +
    (d && d.win ? '<p style="text-align:center" class="acid"><b>+' + usd(d.payout) + '</b></p>' : '') +
    (RK.on ? '<button class="btn big alt" style="width:100%" data-act="rk-cash">ЗАБРАТЬ · <span id="rk-pay">' + usd(RK.bet) + '</span></button>' :
      '<div class="row"><div style="flex:1;min-width:130px"><label class="f">Ставка, $</label><input type="number" min="1" id="rk-bet" data-in="rk-bet" data-k="rkbet" value="' + esc(GB.rk) + '" placeholder="100"></div>' +
      '<div style="flex:1;min-width:130px"><label class="f">Авто-вывод на ×</label><input type="number" min="1.01" step="0.01" id="rk-auto" data-in="rk-auto" data-k="rkauto" value="' + esc(GB.auto) + '" placeholder="нет"></div></div>' +
      '<button class="btn big" style="width:100%;margin-top:12px" data-act="rk-go">Старт</button>') +
    (hist ? '<div class="rk-hist" style="margin-top:12px">' + hist + '</div>' : '') + '</div>';
}
function minerHTML() {
  const d = MN.done, safe = MN.open ? MN.open.size : 0;
  let cells = '';
  for (let i = 0; i < 25; i++) {
    let cls = '', txt = '', dis = !MN.on;
    if (MN.open && MN.open.has(i)) { cls = 'ok'; txt = '◆'; dis = true; }
    else if (d && MN.set && MN.set.has(i)) { cls = d.hit === i ? 'boom' : 'ghost'; txt = '✸'; dis = true; }
    cells += '<button class="' + cls + '" data-act="mn-cell" data-i="' + i + '"' + (dis ? ' disabled' : '') + '>' + txt + '</button>';
  }
  const mult = MN.on ? minerMult(MN.mines, safe) : 0, next = MN.on ? minerMult(MN.mines, safe + 1) : 0;
  return '<div class="card"><h3>Мины на трассе</h3><p class="muted">Открывай безопасные клетки — множитель растёт. Наступил на мину — ставка сгорела.</p>' +
    '<div class="mn">' + cells + '</div>' +
    (d ? '<p style="text-align:center">' + (d.win ? '<b class="acid">+' + usd(d.payout) + '</b> (×' + d.m.toFixed(2) + ')' : '<b style="color:var(--bad)">Мина! Ставка потеряна</b>') + '</p>' : '') +
    (MN.on ? '<p style="text-align:center" class="muted">Сейчас ×' + mult.toFixed(2) + ' · следующая клетка ×' + next.toFixed(2) + '</p><button class="btn big alt" style="width:100%" data-act="mn-cash"' + (safe < 1 ? ' disabled' : '') + '>ЗАБРАТЬ ' + usd(Math.floor(MN.bet * mult)) + '</button>' :
      '<div class="row"><div style="flex:1;min-width:130px"><label class="f">Ставка, $</label><input type="number" min="1" id="mn-bet" data-in="mn-bet" data-k="mnbet" value="' + esc(GB.mn) + '" placeholder="100"></div>' +
      '<div style="flex:1;min-width:130px"><label class="f">Мин на поле</label><select id="mn-cnt" data-in="mn-cnt">' + MINES_OPT.map((n) => '<option' + (n === GB.cnt ? ' selected' : '') + '>' + n + '</option>').join('') + '</select></div></div>' +
      '<button class="btn big" style="width:100%;margin-top:12px" data-act="mn-go">Старт</button>') + '</div>';
}
const vGames = view(() => '<div class="sec-h"><h2>Игры</h2><p>Во время раунда навигация и выход заблокированы — ставка уже списана.</p></div>' +
  '<div class="gtabs"><button class="btn sm ' + (S.gm === 'rocket' ? '' : 'ghost') + '" data-act="gm-tab" data-g="rocket">Нитро</button><button class="btn sm ' + (S.gm === 'miner' ? '' : 'ghost') + '" data-act="gm-tab" data-g="miner">Мины</button></div><div id="gbody">' + (S.gm === 'rocket' ? rocketHTML() : minerHTML()) + '</div>');
function paintGame() { const b = $('#gbody'); if (b) b.innerHTML = S.gm === 'rocket' ? rocketHTML() : minerHTML(); }
function readBet(raw) { const bet = readInt({ value: raw }); if (!bet) { toast('Введи ставку', 'bad'); return 0; } if (bet > S.p.bal) { toast('Не хватает баксов', 'bad'); return 0; } return bet; }
function rkStart() {
  if (RK.on || MN.on) return; const bet = readBet(GB.rk); if (!bet) return;
  const auto = Number(GB.auto); spend(bet); S.p.round = { g: 'rocket', bet }; commit();
  const r = rnd(); RK.on = true; RK.bet = bet; RK.done = null; RK.auto = Number.isFinite(auto) && auto >= 1.01 ? auto : 0;
  RK.crash = clamp(Math.floor(0.95 / (1 - r) * 100) / 100, 1, 1000); RK.t0 = performance.now();
  lockOn('Заверши раунд «Нитро» — забери выигрыш'); paintGame(); T.every('anim:rk', rkLoop, 50);
}
function rkLoop() {
  if (!RK.on) return; const m = rkFloor(rkRaw());
  if (m >= RK.crash) { rkEnd(false, RK.crash, 0); return; }
  if (RK.auto >= 1.01 && m >= RK.auto) { rkCash(); return; }
  const el = $('#rk-mult'); if (el) el.textContent = '×' + m.toFixed(2);
  const bar = $('#rk-bar'); if (bar) bar.style.width = clamp(100 * Math.log(m) / Math.log(50), 0, 100) + '%';
  const pay = $('#rk-pay'); if (pay) pay.textContent = usd(Math.floor(RK.bet * m));
}
function rkCash() {
  if (!RK.on) return; const m = rkFloor(rkRaw());
  if (m >= RK.crash) { rkEnd(false, RK.crash, 0); return; }
  rkEnd(true, m, Math.floor(RK.bet * m));
}
function rkEnd(win, m, payout) {
  T.clear('anim:rk'); RK.on = false; RK.done = { win, m, payout }; S.p.round = null;
  if (win) earn(payout); S.p.crash.unshift(RK.crash); S.p.crash.length = Math.min(S.p.crash.length, 12);
  commit(); paintGame(); lockOff();
}
function mnStart() {
  if (RK.on || MN.on) return; const bet = readBet(GB.mn); if (!bet) return;
  const mines = MINES_OPT.includes(GB.cnt) ? GB.cnt : 3; spend(bet); S.p.round = { g: 'miner', bet }; commit();
  const set = new Set(); while (set.size < mines) set.add(ri(25));
  Object.assign(MN, { on: true, bet, mines, set, open: new Set(), done: null });
  lockOn('Заверши раунд «Мины» — забери выигрыш'); paintGame();
}
function mnEnd(win, hit) {
  const m = minerMult(MN.mines, MN.open.size), payout = win ? Math.floor(MN.bet * m) : 0;
  MN.on = false; MN.done = { win, hit, m, payout }; S.p.round = null; if (win) earn(payout);
  commit(); paintGame(); lockOff();
}
function mnCell(i) {
  if (!MN.on || MN.open.has(i)) return;
  if (MN.set.has(i)) { mnEnd(false, i); return; }
  MN.open.add(i); if (MN.open.size >= 25 - MN.mines) mnEnd(true, -1); else paintGame();
}

/* ============ админка ============ */
const A = { u: '', p: '', role: null, data: null, menu: null, amt: '', confirm: null, err: '', busy: false, filter: '', notice: '', f: { ev: 'lucky', power: '2', min: '15' }, temp: null, loading: false };
function adminEnter() {
  if (S.lock) { toast(S.lock, 'bad'); history.replaceState(null, '', location.pathname); return; }
  T.clearPrefix('view:'); T.clearPrefix('anim:'); S.token++; document.body.classList.add('is-admin'); S.inShell = false;
  adminShell();
}
function adminLeave() {
  T.clearPrefix('view:'); A.u = ''; A.p = ''; A.role = null; A.data = null; A.menu = null; A.confirm = null; A.temp = null; A.err = '';
  history.replaceState(null, '', location.pathname); document.body.classList.remove('is-admin');
  if (S.user) render(); else renderAuth();
}
function adminShell() {
  if (!A.role) {
    $('#app').innerHTML = '<div class="adm" style="max-width:420px;margin-top:40px"><h2>ПУЛЬТ</h2><div class="card" style="margin-top:12px"><label class="f">Логин</label><input type="text" id="ad-u" autocomplete="off" data-enter="ad-login">' +
      '<label class="f">Пароль</label><input type="password" id="ad-p" autocomplete="off" data-enter="ad-login"><div class="err" id="ad-err">' + esc(A.err) + '</div>' +
      '<div class="row" style="margin-top:8px"><button class="btn" id="ad-go" data-act="ad-login"' + (A.busy ? ' disabled' : '') + '>Войти</button><button class="btn ghost" data-act="ad-exit">Назад</button></div></div></div>';
    return;
  }
  $('#app').innerHTML = '<div class="adm"><div class="bar"><h2>ПУЛЬТ</h2><span class="pill">' + (A.role === 'full' ? 'полный доступ' : 'только просмотр') + '</span><div class="sp"></div><button class="btn sm ghost" data-act="ad-refresh">Обновить</button><button class="btn sm ghost" data-act="ad-exit">Выйти</button></div>' +
    '<div id="ad-stats"></div><div id="ad-temp"></div><div id="ad-events"></div><div class="card" style="margin-top:12px"><div class="row" style="margin-bottom:10px"><h3>Игроки</h3><div class="sp"></div><input type="text" id="ad-filter" data-in="ad-filter" data-k="adf" placeholder="поиск ника" style="width:200px" value="' + esc(A.filter) + '"></div><div class="scroll-x" id="ad-players"></div></div></div>';
  adminPaint(); T.every('view:admin', () => adminCall({ act: 'list' }, true), 8000);
}
function keepFocus(fn) {
  const el = document.activeElement, k = el && el.dataset && el.dataset.k, s = el && el.selectionStart, e = el && el.selectionEnd;
  fn(); if (k) { const n = document.querySelector('[data-k="' + k + '"]'); if (n && n !== document.activeElement) { n.focus(); try { if (s != null) n.setSelectionRange(s, e); } catch (x) { /* number input */ } } }
}
function adminErr(r) {
  if (!r || r.status === 0) return 'Нет связи с сервером';
  const c = r.j && r.j.error;
  if (c === 'nodb' || c === 'dbinit') return (r.j && r.j.message) || 'База данных не подключена: задай TURSO_DATABASE_URL и TURSO_AUTH_TOKEN (Vercel → Settings → Environment Variables)';
  if (c === 'no_player') return 'Игрок не найден';
  if (c === 'forbidden') return 'Недостаточно прав';
  return 'Ошибка запроса (' + r.status + ')';
}
async function adminCall(extra, silent) {
  if (!A.role && !extra.login) return;
  if (silent && A.busy) return;
  for (let i = 0; A.busy && i < 60; i++) await new Promise((r) => setTimeout(r, 50)); // действие ждёт окончания фонового обновления
  if (A.busy) return; A.busy = true; const tok = S.token;
  const { login, ...payload } = extra;
  const r = await api('admin', { u: A.u, p: A.p, ...payload }); A.busy = false;
  if (tok !== S.token || !document.body.classList.contains('is-admin')) return;
  if (r.status === 401) { A.role = null; A.err = 'Неверный логин или пароль'; T.clear('view:admin'); adminShell(); return; }
  if (login && (!r.ok || !r.j)) { A.err = adminErr(r); adminShell(); return; }
  if (!r.ok || !r.j) { if (!silent) toast(adminErr(r), 'bad'); return; }
  if (r.j.role) { A.role = r.j.role; A.data = r.j; if (r.j.temp) A.temp = r.j.temp; }
  if (login) { A.err = ''; adminShell(); } else adminPaint();
}
const ago = (ms) => (ms < 60000 ? Math.floor(ms / 1000) + ' с' : ms < 3600000 ? Math.floor(ms / 60000) + ' мин' : ms < 86400000 ? Math.floor(ms / 3600000) + ' ч' : Math.floor(ms / 86400000) + ' д') + ' назад';
function adminPaint() {
  const d = A.data; if (!d || !$('#ad-stats')) return; const full = A.role === 'full';
  keepFocus(() => {
    const tot = d.players.reduce((a, p) => a + p.bal, 0);
    $('#ad-stats').innerHTML = '<div class="stats"><div class="card stat"><span class="muted">Онлайн (вкладок)</span><b>' + d.online + '</b></div><div class="card stat"><span class="muted">Игроков</span><b>' + d.total + '</b></div><div class="card stat"><span class="muted">Баксов у игроков</span><b>' + usd(tot) + '</b></div></div>';
    $('#ad-temp').innerHTML = A.temp ? '<div class="tmp">Временный пароль для <b>' + esc(A.temp.nick) + '</b> (действует 24 ч, показывается один раз): <code>' + esc(A.temp.pass) + '</code> <button class="btn sm ghost" data-act="ad-tmp-x">Скрыть</button></div>' : '';
    const evs = ['lucky', 'coins', 'rain'].filter((k) => d[k]).map((k) => '<span class="evc ' + k + '">' + EVN[k][0] + (k === 'rain' ? '' : ' ×' + d[k].p) + ' · ' + mmss(d[k].left) + (full ? ' <button class="btn sm ghost" data-act="ad-evstop" data-ev="' + k + '">стоп</button>' : '') + '</span>').join(' ');
    $('#ad-events').innerHTML = '<div class="card"><h3 style="margin-bottom:8px">Ивенты</h3><div class="row" style="margin-bottom:10px">' + (evs || '<span class="muted">Нет активных</span>') + '</div>' + (full ?
      '<div class="row"><select data-in="ad-ev" data-k="adev" style="width:auto">' + [['lucky', 'Буст удачи'], ['coins', 'Буст стоимости/наград'], ['rain', 'Дождь баксов']].map(([v, n]) => '<option value="' + v + '"' + (A.f.ev === v ? ' selected' : '') + '>' + n + '</option>').join('') + '</select>' +
      '<input type="number" min="1" max="100" step="0.1" data-in="ad-pw" data-k="adpw" style="width:90px" value="' + esc(A.f.power) + '" title="множитель"><input type="number" min="1" max="1440" data-in="ad-mn" data-k="admn" style="width:90px" value="' + esc(A.f.min) + '" title="минуты">' +
      '<button class="btn sm" data-act="ad-evstart">Запустить</button><button class="btn sm ghost" data-act="ad-evstop">Стоп все</button>' +
      '<button class="btn sm ' + (A.confirm === 'reload' ? 'bad' : 'pink') + '" data-act="ad-reload">' + (A.confirm === 'reload' ? 'Точно обновить у всех?' : 'Обновить страницу у всех') + '</button></div>' +
      '<div class="row" style="margin-top:10px"><input type="text" maxlength="200" data-in="ad-notice" data-k="adnotice" placeholder="объявление для всех игроков" style="flex:1;min-width:180px" value="' + esc(A.notice) + '"><button class="btn sm" data-act="ad-notice">Показать</button><button class="btn sm ghost" data-act="ad-notice-x">Убрать</button></div>' + (d.notice ? '<p class="muted" style="margin-top:6px">Сейчас: ' + esc(d.notice) + '</p>' : '') : '') + '</div>';
    const q = A.filter.trim().toLowerCase(), list = d.players.filter((p) => !q || p.nick.includes(q)).slice(0, 200);
    if (A.menu && !d.players.some((p) => p.nick === A.menu)) A.menu = null;
    $('#ad-players').innerHTML = '<table class="pt"><tr><th>Ник</th><th>Статус</th><th class="n">Баланс</th><th class="n">Номера</th><th>Создан</th></tr>' + (list.map((p) => {
      const open = A.menu === p.nick;
      let r = '<tr class="' + (open ? 'open' : '') + '"><td class="nm"><button data-act="ad-menu" data-nick="' + esc(p.nick) + '" style="color:inherit;font-weight:700">' + esc(p.nick) + '</button>' + (p.badge ? ' <span class="vf">✔</span>' : '') + (p.banned ? ' <span class="muted">· бан</span>' : '') + (p.legacy ? ' <span class="muted" title="Старый аккаунт без пароля на сервере — нужен сброс пароля">· без пароля</span>' : '') + '</td><td><span class="st ' + (p.on ? 'on' : '') + '"><i></i>' + (p.on ? 'онлайн' : ago(p.ago)) + '</span></td><td class="n">' + usd(p.bal) + '</td><td class="n">' + usd(p.inv) + '</td><td>' + new Date(p.created).toLocaleDateString('ru-RU') + '</td></tr>';
      if (open) {
        const c = (k) => A.confirm === k + ':' + p.nick;
        r += '<tr><td colspan="5" class="menu">' + (full ? '<div class="row"><input type="number" min="1" data-in="ad-amt" data-k="adamt" style="width:140px" placeholder="сумма $" value="' + esc(A.amt) + '">' +
          '<button class="btn sm" data-act="ad-give" data-nick="' + esc(p.nick) + '">Выдать</button><button class="btn sm alt" data-act="ad-take" data-nick="' + esc(p.nick) + '">Списать</button>' +
          '<button class="btn sm ' + (c('zero') ? 'bad' : 'ghost') + '" data-act="ad-zero" data-nick="' + esc(p.nick) + '">' + (c('zero') ? 'Точно обнулить?' : 'Обнулить') + '</button>' +
          '<button class="btn sm ghost" data-act="ad-reset" data-nick="' + esc(p.nick) + '">Сброс пароля</button>' +
          '<button class="btn sm ghost" data-act="ad-badge" data-nick="' + esc(p.nick) + '" data-on="' + (p.badge ? 0 : 1) + '">' + (p.badge ? 'Снять ✔' : 'Дать ✔') + '</button>' +
          '<button class="btn sm ' + (p.banned ? 'ghost' : 'bad') + '" data-act="ad-ban" data-nick="' + esc(p.nick) + '" data-on="' + (p.banned ? 0 : 1) + '">' + (p.banned ? 'Разбанить' : 'Бан') + '</button>' +
          '<button class="btn sm ' + (c('delete') ? 'bad' : 'ghost') + '" data-act="ad-del" data-nick="' + esc(p.nick) + '">' + (c('delete') ? 'Точно удалить?' : 'Удалить') + '</button></div>' : '<span class="muted">Режим просмотра: действия недоступны</span>') + '</td></tr>';
      }
      return r;
    }).join('') || '<tr><td colspan="5" class="empty">Никого</td></tr>') + '</table>' + (d.players.length > 200 ? '<p class="muted">Показаны первые 200 — используй поиск</p>' : '');
  });
}
function askConfirm(key) { // подтверждение живёт в состоянии, а не в DOM — автообновление его не сбрасывает
  if (A.confirm === key) { A.confirm = null; T.clear('view:adconf'); return true; }
  A.confirm = key; T.once('view:adconf', () => { A.confirm = null; adminPaint(); }, 6000); adminPaint(); return false;
}

/* ============ действия ============ */
const PRESET = ['#00e5ff', '#ff2bd6', '#e6ff00', '#3dffa0', '#ff5a1f', '#a78bfa', '#ff7ab8', '#ffffff'];
async function openProfile() {
  if (!S.user) return;
  const owned = S.p.ocolors, sw = (c) => '<button class="sw' + (S.p.color === c ? ' on' : '') + '" data-act="col-pick" data-c="' + c + '" style="background:' + c + '" title="' + (owned.includes(c) ? 'Куплен' : usd(COLP)) + '"></button>';
  const list = [...new Set([...PRESET, ...owned])];
  openOv('<h3 style="margin-bottom:6px">' + nickHTML(S.user.nick, S.badge, S.p.color) + '</h3><p class="muted">Баланс ' + usd(S.p.bal) + ' · номеров ' + S.p.inv.length + ' · открыто паков ' + S.p.opened + '</p>' +
    '<h4 class="sub-h">Цвет ника <span class="muted">(новый цвет — ' + usd(COLP) + ', купленные бесплатно)</span></h4><div class="row"><button class="sw none' + (!S.p.color ? ' on' : '') + '" data-act="col-pick" data-c="" title="Без цвета">∅</button>' + list.map(sw).join('') +
    (S.badge ? '<button class="sw rainbow' + (S.p.color === 'rainbow' ? ' on' : '') + '" data-act="col-pick" data-c="rainbow" title="Радужный (только для ✔)"></button>' : '') +
    '<input type="color" id="pf-col" value="#00e5ff" class="swin"><button class="btn sm ghost" data-act="col-pick-custom">Свой цвет</button></div>' +
    '<h4 class="sub-h">Приглашения</h4><div id="pf-ref" class="muted">Загрузка…</div>' +
    '<h4 class="sub-h">Смена ника <span class="muted">(' + usd(NICK_PRICE) + ', раз в 3 дня)</span></h4><div class="row"><input type="text" id="pf-nick" maxlength="20" placeholder="новый ник" autocomplete="off" style="flex:1;min-width:140px"><button class="btn sm" data-act="rename-go">Сменить</button></div>' +
    '<div class="row" style="margin-top:16px"><button class="btn ghost" data-act="logout">Выйти из аккаунта</button></div>');
  const r = await api('ref', { token: S.user.token, mode: 'info' }), box = $('#pf-ref'); if (!box) return;
  if (!r.ok) { box.textContent = errTxt(r); return; }
  const j = r.j;
  box.innerHTML = 'Твой код: <b class="acid" style="user-select:all">' + esc(j.code) + '</b> · приглашено ' + j.cnt + '/' + j.max + '<br><span style="font-size:12px">Друг получает $' + j.bonus + ', ты — от $400 до $6 400 за каждого. Награда приходит, когда друг откроет ' + j.need + ' пака и поиграет сутки.</span>' +
    (j.used ? '<div class="boost" style="margin-top:6px">Ты уже вводил код' + (j.paid ? ' — награда получена' : '') + '</div>' : '<div class="row" style="margin-top:8px"><input type="text" id="pf-code" maxlength="12" placeholder="код друга" autocomplete="off" style="flex:1;min-width:120px"><button class="btn sm" data-act="ref-use">Ввести</button></div>');
}
const ACT = {
  bonus: async () => {
    const r = await api('bonus', { token: S.user.token });
    if (!r.ok) { if (r.j && r.j.left) S.bonusAt = Date.now() + r.j.left; toast(r.j && r.j.error === 'cooldown' ? 'Бонус будет через ' + mmss(r.j.left) : errTxt(r), 'bad'); return; }
    S.bonusAt = Date.now() + r.j.left; S.streak = r.j.streak; toast('Бонус +' + usd(r.j.amount) + ' · серия ' + r.j.streak + ' дн.', 'ok'); tick(); ping({ force: true });
  },
  profile: () => openProfile(),
  'ov-x': () => closeOv(),
  'col-pick': (t) => {
    const c = t.dataset.c;
    if (c && c !== 'rainbow' && !S.p.ocolors.includes(c)) { if (!spend(COLP)) { toast('Не хватает баксов', 'bad'); return; } S.p.ocolors.push(c); toast('Цвет куплен', 'ok'); }
    S.p.color = c; commit(); openProfile();
  },
  'col-pick-custom': () => {
    const c = String(($('#pf-col') && $('#pf-col').value) || '').toLowerCase(), n = parseInt(c.slice(1), 16);
    if (!/^#[0-9a-f]{6}$/.test(c)) return;
    if ((0.299 * ((n >> 16) & 255) + 0.587 * ((n >> 8) & 255) + 0.114 * (n & 255)) / 255 < 0.15) { toast('Слишком тёмный цвет — ник не будет видно', 'bad'); return; }
    ACT['col-pick']({ dataset: { c } });
  },
  'ref-use': async () => {
    const r = await api('ref', { token: S.user.token, mode: 'use', code: ($('#pf-code') && $('#pf-code').value) || '' });
    toast(r.ok ? 'Код принят! Награда придёт после активации' : errTxt(r), r.ok ? 'ok' : 'bad'); if (r.ok) openProfile();
  },
  'rename-go': async () => {
    const to = normNick($('#pf-nick') && $('#pf-nick').value);
    if (!NICK_RE.test(to)) { toast(ERR_TXT.bad_nick, 'bad'); return; }
    if (S.p.bal < NICK_PRICE) { toast('Нужно ' + usd(NICK_PRICE), 'bad'); return; }
    const r = await api('rename', { token: S.user.token, to });
    if (!r.ok) { toast(r.j && r.j.error === 'cooldown' ? 'Ник можно менять раз в 3 дня' : errTxt(r), 'bad'); return; }
    S.user.nick = r.j.nick; ls.set(K.sess, { nick: r.j.nick, token: S.user.token }); toast('Ник изменён', 'ok'); closeOv(); paintHead(); ping({ force: true });
  },
  go: (t) => go(t.dataset.r),
  logout: () => { closeOv(); logout(); },
  'a-tab': (t) => { S.auth.tab = t.dataset.t; S.auth.err = ''; renderAuth(); },
  retry: () => boot(),
  relogin: () => { ls.del(K.sess); renderAuth(); },
  'open-pack': (t) => go('pack', t.dataset.id),
  'pack-open': (t) => openPack(Math.max(1, Math.min(10, Math.floor(Number(t.dataset.n)) || 1))),
  'sell-drops': () => {
    const ids = new Set(lastDrops); const total = sellMany(S.p.inv.filter((p) => ids.has(p.id)));
    lastDrops = []; const b = $('#drops'); if (b) b.innerHTML = ''; if (total) toast('Продано за ' + usd(total), 'ok');
  },
  'g-filter': (t) => { S.g.f = Number(t.dataset.f); S.g.lim = 60; S.g.confirm = null; render(); },
  'g-more': () => { S.g.lim += 60; render(); },
  'g-sell': (t) => { const p = S.p.inv.find((x) => x.id === t.dataset.id); if (!p) return; const v = sellMany([p]); toast('+' + usd(v), 'ok'); render(); },
  'g-sellcheap': () => { const v = sellMany(S.p.inv.filter((p) => p.r <= 1)); toast('Продано за ' + usd(v), 'ok'); render(); },
  'g-sellall': () => {
    if (S.g.confirm !== 'all') { S.g.confirm = 'all'; T.once('view:gconf', () => { S.g.confirm = null; if (S.route === 'garage' && !S.ui.anim) render(); }, 4000); render(); return; }
    T.clear('view:gconf'); S.g.confirm = null; const v = sellMany(garageList()); toast('Продано за ' + usd(v), 'ok'); render();
  },
  'up-pick': (t) => { if (S.ui.anim) return; S.up = { id: t.dataset.id, add: 0, t: null }; S.upRes = null; const l = $('#upList'), s = $('#upSel'); if (l) l.innerHTML = upListHTML(); if (s) s.innerHTML = upSelHTML(); repaintUpT(); },
  'up-addq': (t) => {
    if (S.ui.anim) return; const pl = selPlate(); if (!pl) return; const k = t.dataset.k;
    S.up.add = k === '0' ? 0 : k === 'max' ? S.p.bal : Math.min(S.p.bal, Math.round(pl.v * Number(k) / 100));
    const i = $('#up-add'); if (i) i.value = S.up.add || ''; repaintUpT();
  },
  'up-tgt': (t) => { if (S.ui.anim) return; S.up.t = Number(t.dataset.t); repaintUpT(); },
  'up-go': () => doUpgrade(),
  'gm-tab': (t) => { if (S.lock) { toast(S.lock, 'bad'); return; } S.gm = t.dataset.g; RK.done = null; MN.done = null; render(); },
  'rk-go': () => rkStart(), 'rk-cash': () => rkCash(), 'mn-go': () => mnStart(), 'mn-cash': () => { if (MN.on && MN.open.size > 0) mnEnd(true, -1); },
  'mn-cell': (t) => mnCell(Math.floor(Number(t.dataset.i))),
  'cl-up': () => {
    const L = S.p.cl; if (L >= MAX_CL) return; if (!spend(clickCost(L))) { toast('Не хватает баксов', 'bad'); return; }
    S.p.cl = L + 1; commit(); const i = $('#clInfo'); if (i) i.innerHTML = clickerInfo();
  },
  // админка
  'ad-login': () => {
    if (A.busy) return; A.u = ($('#ad-u') && $('#ad-u').value) || ''; A.p = ($('#ad-p') && $('#ad-p').value) || '';
    if (!A.u || !A.p) { A.err = 'Введи логин и пароль'; const e = $('#ad-err'); if (e) e.textContent = A.err; return; }
    adminCall({ act: 'list', login: true });
  },
  'ad-exit': () => adminLeave(),
  'ad-ban': (t) => adminCall({ act: t.dataset.on === '1' ? 'ban' : 'unban', nick: t.dataset.nick }),
  'ad-badge': (t) => adminCall({ act: t.dataset.on === '1' ? 'badge_give' : 'badge_take', nick: t.dataset.nick }),
  'ad-notice': () => adminCall({ act: 'notice_set', text: A.notice }),
  'ad-notice-x': () => { A.notice = ''; adminCall({ act: 'notice_clear' }); },
  'ad-refresh': () => adminCall({ act: 'list' }),
  'ad-tmp-x': () => { A.temp = null; adminPaint(); },
  'ad-menu': (t) => { A.menu = A.menu === t.dataset.nick ? null : t.dataset.nick; A.confirm = null; A.amt = ''; adminPaint(); },
  'ad-give': (t) => { const a = readInt({ value: A.amt }); if (!a) { toast('Введи сумму', 'bad'); return; } adminCall({ act: 'give', nick: t.dataset.nick, amount: a }).then(() => { A.amt = ''; adminPaint(); }); },
  'ad-take': (t) => { const a = readInt({ value: A.amt }); if (!a) { toast('Введи сумму', 'bad'); return; } adminCall({ act: 'take', nick: t.dataset.nick, amount: a }).then(() => { A.amt = ''; adminPaint(); }); },
  'ad-zero': (t) => { if (askConfirm('zero:' + t.dataset.nick)) adminCall({ act: 'zero', nick: t.dataset.nick }); },
  'ad-del': (t) => { if (askConfirm('delete:' + t.dataset.nick)) { A.menu = null; adminCall({ act: 'delete', nick: t.dataset.nick }); } },
  'ad-reset': (t) => adminCall({ act: 'reset', nick: t.dataset.nick }),
  'ad-evstart': () => adminCall({ act: 'ev_start', ev: A.f.ev, power: Number(A.f.power), minutes: Number(A.f.min) }),
  'ad-evstop': (t) => adminCall({ act: 'ev_stop', ev: t.dataset.ev || undefined }),
  'ad-reload': () => { if (askConfirm('reload')) adminCall({ act: 'reload_all' }); },
};
const INP = {
  fast: (t) => { S.p.fast = t.checked; ls.set(K.prefs, { fast: S.p.fast }); markDirty(); },
  'g-sort': (t) => { S.g.sort = ['v', 'r', 'n'].includes(t.value) ? t.value : 'v'; render(); },
  'up-add': (t) => { S.up.add = readInt(t); repaintUpT(); },
  'rk-bet': (t) => { GB.rk = t.value; }, 'rk-auto': (t) => { GB.auto = t.value; },
  'mn-bet': (t) => { GB.mn = t.value; }, 'mn-cnt': (t) => { GB.cnt = Number(t.value); },
  'ad-filter': (t) => { A.filter = t.value; adminPaint(); },
  'ad-notice': (t) => { A.notice = t.value; },
  'ad-amt': (t) => { A.amt = t.value; },
  'ad-ev': (t) => { A.f.ev = t.value; }, 'ad-pw': (t) => { A.f.power = t.value; }, 'ad-mn': (t) => { A.f.min = t.value; },
};
document.addEventListener('click', (e) => { const t = e.target.closest && e.target.closest('[data-act]'); if (!t || t.disabled) return; const f = ACT[t.dataset.act]; if (f) f(t, e); });
const onInput = (e) => { const t = e.target; const k = t && t.dataset && t.dataset.in; if (k && INP[k]) INP[k](t, e); };
document.addEventListener('input', onInput);
document.addEventListener('change', (e) => { const t = e.target; if (t && t.tagName === 'SELECT' || (t && t.type === 'checkbox')) onInput(e); });
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter') return; const k = e.target && e.target.dataset && e.target.dataset.enter; if (!k) return;
  const b = document.querySelector('[data-act="' + k + '"]'); if (b) b.click();
});
document.addEventListener('pointerdown', (e) => {
  const t = e.target.closest && e.target.closest('[data-pedal]'); if (!t || !S.user || S.route !== 'clicker' || !e.isTrusted) return;
  const now = performance.now(); if (now - lastClick < 35) return; lastClick = now;
  const inc = clickIncome(); earn(inc); S.p.clicks++; paintHead(); saveSoon();
  const box = $('#pedalBox'); if (box) { const r = box.getBoundingClientRect(); floatText(box, e.clientX - r.left - 12, e.clientY - r.top - 20, '+' + usd(inc)); }
});
// после смены ивентов подсветка/цены в открытом экране обновляются через refreshFx → render

/* ============ жизненный цикл страницы ============ */
function onHash() {
  if (location.hash === '#pit') adminEnter();
  else if (document.body.classList.contains('is-admin')) adminLeave();
}
window.addEventListener('hashchange', onHash);
document.addEventListener('submit', (e) => { if (e.target && e.target.id === 'authForm') { e.preventDefault(); authGo(); } });
document.addEventListener('visibilitychange', () => { if (!S.user) return; if (document.hidden) { if (dirty()) ping({ force: true }); } else { ping(); tick(); } });
window.addEventListener('pagehide', () => { sendFinal(); T.clearAll(); });
window.addEventListener('beforeunload', (e) => { if (S.lock) { e.preventDefault(); e.returnValue = ''; } });

async function boot() {
  RK.on = false; MN.on = false;
  if (location.hash === '#pit') { adminEnter(); return; }
  const sess = ls.get(K.sess, null);
  if (sess && typeof sess.token === 'string' && /^[a-f0-9]{64}$/.test(sess.token) && NICK_RE.test(String(sess.nick || ''))) {
    $('#app').innerHTML = '<div class="auth wrap"><p class="sub">Загрузка аккаунта…</p></div>';
    const r = await api('session', { token: sess.token });
    if (r.ok && r.j && r.j.ok) { startSession(r.j, sess.token); return; }
    if (r.status === 401) { ls.del(K.sess); renderAuth(); toast('Сессия истекла — войди снова', 'bad'); return; }
    $('#app').innerHTML = '<div class="auth wrap"><div class="card"><h3>Не удалось загрузить аккаунт</h3><p class="err">' + esc(errTxt(r)) + '</p><div class="row"><button class="btn" data-act="retry">Повторить</button><button class="btn ghost" data-act="relogin">Войти заново</button></div></div></div>';
  } else renderAuth();
}
boot();
})();
`;
const PAGE = `<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#08090d">
<title>DRIFTPLATE — ночной гараж номеров</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Oswald:wght@500;700&family=Rubik:wght@500;700&family=Russo+One&display=swap">
<style>${CSS}</style>
</head>
<body>
<div id="app"></div>
<div id="rain"></div>
<div id="toasts"></div>
<div id="ov"></div>
<noscript><p style="padding:20px;color:#fff">Для DRIFTPLATE нужен JavaScript.</p></noscript>
<script>${JS}</script>
</body>
</html>`;

const API_PATHS = new Set(['/api/register', '/api/login', '/api/logout', '/api/session', '/api/ping', '/api/top', '/api/redeem', '/api/admin', '/api/bonus', '/api/ref', '/api/rename']);
const PAGE_HEADERS = {
  'Content-Type': 'text/html; charset=utf-8',
  'Cache-Control': 'no-cache',
  'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  ...SEC_HEADERS,
};

const ACTIONS = new Set([...API_PATHS].map((p) => p.slice(5)));

// Окружение для handle(): process.env + подключение к базе (env.DB), как binding в Cloudflare.
function makeEnv() {
  const client = getClient();
  return { ...process.env, DB: client ? makeDb(client) : null };
}

// Читает тело запроса из потока (с ограничением размера).
async function readRaw(req, limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) return { tooLarge: true };
    chunks.push(chunk);
  }
  return { buf: Buffer.concat(chunks) };
}

// Собираем стандартный Web Request из Node-запроса, чтобы остальной код остался как в оригинале.
async function toWebRequest(req, urlObj, bodyBuf) {
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (v === undefined) continue;
    headers.set(k, Array.isArray(v) ? v.join(', ') : String(v));
  }
  headers.delete('content-length'); // длину пересчитает Request
  const init = { method: req.method, headers };
  if (bodyBuf && bodyBuf.length && req.method !== 'GET' && req.method !== 'HEAD') init.body = bodyBuf;
  return new Request(urlObj.toString(), init);
}

async function sendWeb(res, response, headOnly) {
  res.statusCode = response.status;
  response.headers.forEach((value, key) => res.setHeader(key, value));
  if (headOnly || !response.body) {
    res.end();
    return;
  }
  res.end(Buffer.from(await response.arrayBuffer()));
}

export default async function handler(req, res) {
  try {
    const proto = String(req.headers['x-forwarded-proto'] || 'https').split(',')[0];
    const host = String(req.headers['x-forwarded-host'] || req.headers.host || 'localhost');
    const urlObj = new URL(req.url || '/', proto + '://' + host);
    // Действие приходит из rewrites в vercel.json: /api/ping → /api/index?a=ping
    let a = urlObj.searchParams.get('a') || '';
    if (!a && urlObj.pathname.startsWith('/api/')) a = urlObj.pathname.slice(5);

    if (ACTIONS.has(a)) {
      if (req.method !== 'POST') return sendWeb(res, json({ error: 'method' }, 405));
      const limit = (a === 'ping' || a === 'redeem' ? MAX_BIG_BODY : MAX_BODY) + 1024;
      const raw = await readRaw(req, limit);
      if (raw.tooLarge) return sendWeb(res, err('too_large', 413));
      const request = await toWebRequest(req, urlObj, raw.buf);
      try {
        return await sendWeb(res, await handle(request, makeEnv(), a));
      } catch (e) {
        console.error('api error', a, e);
        return sendWeb(res, json({ error: 'server error' }, 500));
      }
    }

    if (urlObj.pathname === '/favicon.ico') {
      res.statusCode = 204;
      return res.end();
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.statusCode = 405;
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      return res.end('Method Not Allowed');
    }
    return sendWeb(res, new Response(req.method === 'HEAD' ? null : PAGE, { headers: PAGE_HEADERS }), req.method === 'HEAD');
  } catch (e) {
    console.error('handler error', e);
    if (!res.headersSent) {
      res.statusCode = 500;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
    }
    res.end(JSON.stringify({ error: 'server error' }));
  }
}
