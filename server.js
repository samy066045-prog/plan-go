const express = require('express');
const crypto = require('crypto');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const db = new DatabaseSync(process.env.DB_PATH || path.join(__dirname, 'data.db'));
db.exec(`
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  salt TEXT NOT NULL, hash TEXT NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS state(
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, data TEXT NOT NULL, updated TEXT DEFAULT CURRENT_TIMESTAMP);
DELETE FROM sessions WHERE expires < ${Date.now()};
`);

const q = {
  user: db.prepare('SELECT * FROM users WHERE username=?'),
  addUser: db.prepare('INSERT INTO users(username,salt,hash) VALUES(?,?,?)'),
  addSess: db.prepare('INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)'),
  sess: db.prepare('SELECT user_id FROM sessions WHERE token=? AND expires>?'),
  delSess: db.prepare('DELETE FROM sessions WHERE token=?'),
  getState: db.prepare('SELECT data FROM state WHERE user_id=?'),
  putState: db.prepare(`INSERT INTO state(user_id,data) VALUES(?,?)
    ON CONFLICT(user_id) DO UPDATE SET data=excluded.data, updated=CURRENT_TIMESTAMP`),
};

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '2mb' }));

const MONTH = 30 * 864e5;
const hash = (p, salt) => crypto.scryptSync(p, salt, 64).toString('hex');
const sid = req => (req.headers.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith('sid='))?.slice(4);
const tries = new Map();
const blocked = k => { const n = Date.now(), a = (tries.get(k) || []).filter(t => n - t < 6e5); tries.set(k, a); return a.length >= 10; };

function startSession(req, res, uid) {
  const t = crypto.randomBytes(32).toString('hex');
  q.addSess.run(t, uid, Date.now() + MONTH);
  res.cookie('sid', t, { httpOnly: true, sameSite: 'lax', secure: req.secure, maxAge: MONTH });
}
function auth(req, res, next) {
  const t = sid(req), r = t && q.sess.get(t, Date.now());
  if (!r) return res.status(401).json({ error: 'Not signed in' });
  req.uid = r.user_id; next();
}
const clean = b => [String((b || {}).username || '').trim().toLowerCase(), String((b || {}).password || '')];

app.post('/api/register', (req, res) => {
  const [u, p] = clean(req.body);
  if (!/^[a-z0-9_.-]{3,30}$/.test(u)) return res.status(400).json({ error: 'Username: 3–30 letters, numbers, . _ -' });
  if (p.length < 6 || p.length > 200) return res.status(400).json({ error: 'Password must be at least 6 characters' });
  if (q.user.get(u)) return res.status(409).json({ error: 'Username already taken' });
  const salt = crypto.randomBytes(16).toString('hex');
  const id = Number(q.addUser.run(u, salt, hash(p, salt)).lastInsertRowid);
  q.putState.run(id, '{}');
  startSession(req, res, id);
  res.json({ ok: true });
});

app.post('/api/login', (req, res) => {
  const [u, p] = clean(req.body), k = req.ip + '|' + u;
  if (blocked(k)) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes' });
  const row = q.user.get(u);
  const ok = row && crypto.timingSafeEqual(Buffer.from(hash(p, row.salt), 'hex'), Buffer.from(row.hash, 'hex'));
  if (!ok) { tries.get(k).push(Date.now()); return res.status(401).json({ error: 'Wrong username or password' }); }
  startSession(req, res, row.id);
  res.json({ ok: true });
});

app.post('/api/logout', (req, res) => {
  const t = sid(req); if (t) q.delSess.run(t);
  res.clearCookie('sid'); res.json({ ok: true });
});

app.get('/api/state', auth, (req, res) => {
  const r = q.getState.get(req.uid);
  res.json({ data: r ? JSON.parse(r.data) : {} });
});

app.put('/api/state', auth, (req, res) => {
  const d = req.body;
  if (!d || typeof d !== 'object' || Array.isArray(d)) return res.status(400).json({ error: 'Invalid data' });
  q.putState.run(req.uid, JSON.stringify(d));
  res.json({ ok: true });
});

app.use(express.static(path.join(__dirname, 'public')));

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Plan app running on http://localhost:${port}`));
