const MONTH = 30 * 864e5;
const enc = new TextEncoder();

const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json', ...headers } });

const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const unhex = s => new Uint8Array(s.match(/../g).map(h => parseInt(h, 16)));

async function hashPw(password, saltHex) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: unhex(saltHex), iterations: 100000 }, key, 512);
  return hex(bits);
}
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
const randHex = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const getSid = req => (req.headers.get('Cookie') || '').split(';').map(s => s.trim()).find(s => s.startsWith('sid='))?.slice(4);
const cookie = (req, token, maxAge) =>
  `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}` + (new URL(req.url).protocol === 'https:' ? '; Secure' : '');
const clean = b => [String((b || {}).username || '').trim().toLowerCase(), String((b || {}).password || '')];

async function startSession(env, req, uid) {
  const t = randHex(32);
  await env.DB.prepare('INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)').bind(t, uid, Date.now() + MONTH).run();
  return { 'Set-Cookie': cookie(req, t, MONTH / 1000) };
}
async function authUser(env, req) {
  const t = getSid(req);
  if (!t) return null;
  const r = await env.DB.prepare('SELECT user_id FROM sessions WHERE token=? AND expires>?').bind(t, Date.now()).first();
  return r ? r.user_id : null;
}
async function body(req) { try { return await req.json(); } catch { return null; } }

export default {
  async fetch(req, env) {
    const { pathname } = new URL(req.url);
    const m = req.method;

    try {
      if (pathname === '/api/register' && m === 'POST') {
        const [u, p] = clean(await body(req));
        if (!/^[a-z0-9_.-]{3,30}$/.test(u)) return json({ error: 'Username: 3–30 letters, numbers, . _ -' }, 400);
        if (p.length < 6 || p.length > 200) return json({ error: 'Password must be at least 6 characters' }, 400);
        if (await env.DB.prepare('SELECT id FROM users WHERE username=?').bind(u).first())
          return json({ error: 'Username already taken' }, 409);
        const salt = randHex(16);
        const res = await env.DB.prepare('INSERT INTO users(username,salt,hash) VALUES(?,?,?)')
          .bind(u, salt, await hashPw(p, salt)).run();
        const id = res.meta.last_row_id;
        await env.DB.prepare('INSERT INTO state(user_id,data) VALUES(?,?)').bind(id, '{}').run();
        return json({ ok: true }, 200, await startSession(env, req, id));
      }

      if (pathname === '/api/login' && m === 'POST') {
        const [u, p] = clean(await body(req));
        const row = await env.DB.prepare('SELECT * FROM users WHERE username=?').bind(u).first();
        const ok = row && safeEqual(await hashPw(p, row.salt), row.hash);
        if (!ok) return json({ error: 'Wrong username or password' }, 401);
        return json({ ok: true }, 200, await startSession(env, req, row.id));
      }

      if (pathname === '/api/logout' && m === 'POST') {
        const t = getSid(req);
        if (t) await env.DB.prepare('DELETE FROM sessions WHERE token=?').bind(t).run();
        return json({ ok: true }, 200, { 'Set-Cookie': cookie(req, '', 0) });
      }

      if (pathname === '/api/state') {
        const uid = await authUser(env, req);
        if (!uid) return json({ error: 'Not signed in' }, 401);
        if (m === 'GET') {
          const r = await env.DB.prepare('SELECT data FROM state WHERE user_id=?').bind(uid).first();
          return json({ data: r ? JSON.parse(r.data) : {} });
        }
        if (m === 'PUT') {
          const d = await body(req);
          if (!d || typeof d !== 'object' || Array.isArray(d)) return json({ error: 'Invalid data' }, 400);
          const text = JSON.stringify(d);
          if (text.length > 2e6) return json({ error: 'Data too large' }, 413);
          await env.DB.prepare(`INSERT INTO state(user_id,data) VALUES(?,?)
            ON CONFLICT(user_id) DO UPDATE SET data=excluded.data, updated=CURRENT_TIMESTAMP`).bind(uid, text).run();
          return json({ ok: true });
        }
      }

      if (pathname.startsWith('/api/')) return json({ error: 'Not found' }, 404);
      return env.ASSETS.fetch(req);
    } catch (e) {
      return json({ error: 'Server error' }, 500);
    }
  }
};
