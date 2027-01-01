/**
 * Expense Studio backups – mobile-number accounts and .db uploads.
 *
 * Data lives next to family/ and voip/:  <DATA_DIR>/expense/
 *   expense/users.json                 accounts (PBKDF2 hashes, never plain passwords)
 *   expense/jwt-secret.txt             token secret (stable across restarts)
 *   expense/<mobile>/expense-YYYY-MM-DD.db   one file per day, newest upload of the day wins
 *
 * Only the last 7 days are kept; older files are deleted after each upload and once a day.
 * Accounts are separate from the MeshCall (voip) accounts. No native modules: works on the phone host (Node 18).
 *
 * Routes (all under /expense):
 *   POST /expense/register   { phone, password }  -> { token, phone }
 *   POST /expense/login      { phone, password }  -> { token, phone }
 *   POST /expense/upload     Bearer, raw .db body -> { name, size, kept }
 *   GET  /expense/backups    Bearer               -> { keepDays, files: [{ name, size, modified }] }
 *   GET  /expense/backups/:name  Bearer           -> the .db file
 *   PUT  /expense/files/:sha Bearer, raw body     -> { sha, size }   (stored by SHA-256; the body must hash to :sha)
 *   GET  /expense/files/:sha Bearer               -> the file         (vault photos and PDFs; never pruned)
 *   PUT/GET/DELETE /expense/health/:person/:section/:thumb|orig/:sha_size  Bearer -> health records: one folder per person, then one per section (dental, skin, ...), named <sha256>_<size>
 *   GET  /expense/rates/:city[?from=YYYY-MM-DD] Bearer -> { city, days: { 'YYYY-MM-DD': [24K, 22K, 18K, silver] }, updated }   (paise per gram, shared by every user)
 *   PUT  /expense/rates/:city  Bearer, { days }   -> { added, filled, rejected, total }   (only missing days are added; every value is checked)
 */
const express = require('express');
const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const crypto = require('crypto');
const { FAMILY_DIR, atomicWrite } = require('./storage');

const DATA_DIR = path.dirname(FAMILY_DIR);
const EXPENSE_DIR = path.join(DATA_DIR, 'expense');
const USERS_FILE = path.join(EXPENSE_DIR, 'users.json');
const PHONE_RE = /^[0-9]{7,15}$/;
const FILE_RE = /^expense-(\d{4})-(\d{2})-(\d{2})\.db$/;
const KEEP_DAYS = 7;
const MAX_UPLOAD = 100 * 1024 * 1024; // 100 MB
const SQLITE_MAGIC = 'SQLite format 3\0';

fs.mkdirSync(EXPENSE_DIR, { recursive: true });

// ── Secret + users ───────────────────────────────────────────────────────────

function loadSecret() {
  if (process.env.EXPENSE_JWT_SECRET) return process.env.EXPENSE_JWT_SECRET;
  const f = path.join(EXPENSE_DIR, 'jwt-secret.txt');
  try { const s = fs.readFileSync(f, 'utf8').trim(); if (s.length >= 32) return s; } catch (_) { /* first start */ }
  const s = crypto.randomBytes(32).toString('hex');
  try { fs.writeFileSync(f, s, { mode: 0o600 }); } catch (_) { /* keep in memory */ }
  return s;
}
const SECRET = loadSecret();

let users = {};
try { users = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8')); } catch (_) { users = {}; }
const saveUsers = () => atomicWrite(USERS_FILE, JSON.stringify(users));

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { salt, hash: crypto.pbkdf2Sync(String(password), salt, 100_000, 64, 'sha512').toString('hex') };
}
function verifyPassword(password, salt, hash) {
  const d = crypto.pbkdf2Sync(String(password), salt, 100_000, 64, 'sha512');
  const h = Buffer.from(hash, 'hex');
  return d.length === h.length && crypto.timingSafeEqual(d, h);
}

// ── Tokens (HMAC-SHA256, 30 days, audience "expense" so MeshCall tokens never work here) ──

function makeToken(phone) {
  const head = Buffer.from(JSON.stringify({ alg: 'HS256' })).toString('base64url');
  const body = Buffer.from(JSON.stringify({ phone, aud: 'expense', exp: Date.now() + 30 * 24 * 3600 * 1000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET).update(`${head}.${body}`).digest('base64url');
  return `${head}.${body}.${sig}`;
}
function verifyToken(token) {
  const p = String(token || '').split('.');
  if (p.length !== 3) return null;
  const want = crypto.createHmac('sha256', SECRET).update(`${p[0]}.${p[1]}`).digest('base64url');
  if (p[2].length !== want.length || !crypto.timingSafeEqual(Buffer.from(p[2]), Buffer.from(want))) return null;
  let o; try { o = JSON.parse(Buffer.from(p[1], 'base64url').toString()); } catch { return null; }
  return o && o.aud === 'expense' && o.exp > Date.now() && PHONE_RE.test(String(o.phone)) ? o : null;
}

// ── Brute-force limiter ──────────────────────────────────────────────────────

function Limiter(max, windowMs, lockMs) {
  const m = new Map();
  return {
    wait(k) { const s = m.get(k); return s?.lock > Date.now() ? Math.ceil((s.lock - Date.now()) / 1000) : 0; },
    fail(k) { const now = Date.now(); let s = m.get(k); if (!s || now - s.first > windowMs) s = { n: 0, first: now, lock: 0 }; if (++s.n >= max) { s.lock = now + lockMs; s.n = 0; s.first = now; } m.set(k, s); },
    ok(k) { m.delete(k); },
  };
}
const byIp = Limiter(10, 10 * 60_000, 5 * 60_000);
const byPhone = Limiter(15, 10 * 60_000, 2 * 60_000);
const clientIp = (req) => String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.ip || '?').split(',')[0].trim();

// ── Files ────────────────────────────────────────────────────────────────────

const pad = (n) => String(n).padStart(2, '0');
const dayKey = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const userDir = (phone) => path.join(EXPENSE_DIR, phone);

/** Deletes every backup older than the last KEEP_DAYS days (today counts as day 1). Returns the files left. */
async function prune(phone) {
  const dir = userDir(phone);
  const cutoff = new Date(); cutoff.setHours(0, 0, 0, 0); cutoff.setDate(cutoff.getDate() - (KEEP_DAYS - 1));
  const cut = dayKey(cutoff);
  let names = [];
  try { names = await fsp.readdir(dir); } catch (_) { return []; }
  const keep = [];
  for (const n of names) {
    const m = FILE_RE.exec(n);
    if (!m) continue; // never touch anything that isn't one of our files
    if (`${m[1]}-${m[2]}-${m[3]}` < cut) await fsp.rm(path.join(dir, n), { force: true });
    else keep.push(n);
  }
  return keep;
}
async function pruneAll() {
  try { for (const e of await fsp.readdir(EXPENSE_DIR, { withFileTypes: true })) if (e.isDirectory() && PHONE_RE.test(e.name)) await prune(e.name); }
  catch (e) { console.error('[expense] prune failed:', e.message); }
}
pruneAll();
setInterval(pruneAll, 6 * 3600 * 1000).unref();

// ── Routes ───────────────────────────────────────────────────────────────────

const router = express.Router();
const fail = (status, msg) => Object.assign(new Error(msg), { status });
const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const json = express.json({ limit: '8kb' });

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const p = h.startsWith('Bearer ') ? verifyToken(h.slice(7)) : null;
  if (!p) return res.status(401).json({ error: 'Please log in again' });
  if (!users[p.phone]) return res.status(401).json({ error: 'Account not found' });
  req.phone = p.phone;
  next();
}

router.post('/expense/register', json, ah(async (req, res) => {
  const phone = String(req.body?.phone ?? '').replace(/[\s\-()]/g, '');
  const password = String(req.body?.password ?? '');
  const ip = clientIp(req);
  const wait = byIp.wait(ip);
  if (wait) { res.set('Retry-After', String(wait)); throw fail(429, `Too many attempts. Try again in ${wait}s`); }
  if (!PHONE_RE.test(phone)) throw fail(400, 'Mobile number must be 7 to 15 digits');
  if (password.length < 6) throw fail(400, 'Password must be at least 6 characters');
  if (users[phone]) { byIp.fail(ip); throw fail(409, 'This mobile number is already registered'); }
  const { salt, hash } = hashPassword(password);
  users[phone] = { salt, hash, created_at: Date.now() };
  await saveUsers();
  await fsp.mkdir(userDir(phone), { recursive: true });
  res.status(201).json({ token: makeToken(phone), phone });
}));

router.post('/expense/login', json, ah(async (req, res) => {
  const phone = String(req.body?.phone ?? '').replace(/[\s\-()]/g, '');
  const password = String(req.body?.password ?? '');
  const ip = clientIp(req);
  const wait = Math.max(byIp.wait(ip), byPhone.wait(phone));
  if (wait) { res.set('Retry-After', String(wait)); throw fail(429, `Too many attempts. Try again in ${wait}s`); }
  const u = Object.prototype.hasOwnProperty.call(users, phone) ? users[phone] : null;
  if (!u || !verifyPassword(password, u.salt, u.hash)) { byIp.fail(ip); byPhone.fail(phone); throw fail(401, 'Wrong mobile number or password'); }
  byIp.ok(ip); byPhone.ok(phone);
  res.json({ token: makeToken(phone), phone });
}));

router.post('/expense/upload', auth, express.raw({ type: () => true, limit: MAX_UPLOAD }), ah(async (req, res) => {
  const body = req.body;
  if (!Buffer.isBuffer(body) || body.length < 100) throw fail(400, 'No file received');
  if (body.subarray(0, 16).toString('latin1') !== SQLITE_MAGIC) throw fail(400, 'That is not a .db (SQLite) file');
  const dir = userDir(req.phone);
  await fsp.mkdir(dir, { recursive: true });
  const name = `expense-${dayKey(new Date())}.db`;
  await atomicWrite(path.join(dir, name), body); // same day = replaced by the newest upload
  const kept = await prune(req.phone);
  res.status(201).json({ name, size: body.length, kept: kept.length });
}));

router.get('/expense/backups', auth, ah(async (req, res) => {
  const names = (await prune(req.phone)).sort().reverse();
  const files = [];
  for (const name of names) { const st = await fsp.stat(path.join(userDir(req.phone), name)); files.push({ name, size: st.size, modified: st.mtimeMs }); }
  res.json({ keepDays: KEEP_DAYS, files });
}));

router.get('/expense/backups/:name', auth, ah(async (req, res) => {
  const name = req.params.name;
  if (!FILE_RE.test(name)) throw fail(400, 'Bad file name');
  const file = path.join(userDir(req.phone), name);
  if (!fs.existsSync(file)) throw fail(404, 'No such backup');
  res.download(file, name);
}));

// ── Vault files: content-addressed (name = SHA-256 of the bytes), kept in <mobile>/files/ ─────────
const SHA_RE = /^[a-f0-9]{64}$/;
const MAX_FILE = 15 * 1024 * 1024; // 15 MB
const filesDir = (phone) => path.join(userDir(phone), 'files');

router.put('/expense/files/:sha', auth, express.raw({ type: () => true, limit: MAX_FILE }), ah(async (req, res) => {
  const sha = req.params.sha;
  if (!SHA_RE.test(sha)) throw fail(400, 'Bad file id');
  const body = req.body;
  if (!Buffer.isBuffer(body) || !body.length) throw fail(400, 'No file received');
  if (crypto.createHash('sha256').update(body).digest('hex') !== sha) throw fail(400, 'The file does not match its SHA-256');
  await fsp.mkdir(filesDir(req.phone), { recursive: true });
  await atomicWrite(path.join(filesDir(req.phone), sha), body);
  res.status(201).json({ sha, size: body.length });
}));

router.get('/expense/files/:sha', auth, ah(async (req, res) => {
  const sha = req.params.sha;
  if (!SHA_RE.test(sha)) throw fail(400, 'Bad file id');
  const file = path.join(filesDir(req.phone), sha);
  if (!fs.existsSync(file)) throw fail(404, 'No such file');
  res.type('application/octet-stream').sendFile(file);
}));

// ── Health records: one folder per person, thumb/ and orig/ inside, each file named <sha256>_<size> ─────────
const HNAME_RE = /^[a-f0-9]{64}_\d+$/;
const slug = (t) => String(t || '').toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
const healthFile = (phone, person, kind, name) => path.join(userDir(phone), 'health', slug(person), kind, name);
const mimeOf = (b) => (b[0] === 0xff && b[1] === 0xd8 ? 'image/jpeg' : b[0] === 0x89 && b[1] === 0x50 ? 'image/png' : b[0] === 0x25 && b[1] === 0x50 ? 'application/pdf' : b[0] === 0x52 && b[1] === 0x49 ? 'image/webp' : 'application/octet-stream');
const healthArgs = (req) => {
  const { person, kind, name } = req.params;
  if (!slug(person)) throw fail(400, 'Bad person');
  if (kind !== 'thumb' && kind !== 'orig') throw fail(400, 'Bad kind');
  if (!HNAME_RE.test(name)) throw fail(400, 'Bad file name');
  return { person, kind, name };
};
router.put('/expense/health/:person/:kind/:name', auth, express.raw({ type: () => true, limit: MAX_FILE }), ah(async (req, res) => {
  const { person, kind, name } = healthArgs(req); const body = req.body;
  if (!Buffer.isBuffer(body) || !body.length) throw fail(400, 'No file received');
  const [sha, size] = name.split('_');
  if (Number(size) !== body.length) throw fail(400, 'The file size does not match its name');
  if (crypto.createHash('sha256').update(body).digest('hex') !== sha) throw fail(400, 'The file does not match its SHA-256');
  const file = healthFile(req.phone, person, kind, name);
  await fsp.mkdir(path.dirname(file), { recursive: true }); await atomicWrite(file, body);
  res.status(201).json({ name, size: body.length });
}));
router.get('/expense/health/:person/:kind/:name', auth, ah(async (req, res) => {
  const { person, kind, name } = healthArgs(req); const file = healthFile(req.phone, person, kind, name);
  if (!fs.existsSync(file)) throw fail(404, 'No such file');
  const head = Buffer.alloc(4); const fd = fs.openSync(file, 'r'); fs.readSync(fd, head, 0, 4, 0); fs.closeSync(fd);
  res.type(mimeOf(head)).sendFile(file);
}));
router.delete('/expense/health/:person/:kind/:name', auth, ah(async (req, res) => {
  const { person, kind, name } = healthArgs(req); await fsp.rm(healthFile(req.phone, person, kind, name), { force: true }); res.json({ ok: true });
}));

// The section folders: <user>/health/<person>/<section>/{thumb,orig}/<sha256>_<size>. A section is a body area or topic (dental, skin, stomach, general ...).
const sectionSlug = (v) => { const t = slug(v); return t && t !== 'thumb' && t !== 'orig' ? t : ''; };
const healthArgs2 = (req) => {
  const { person, section, kind, name } = req.params;
  if (!slug(person)) throw fail(400, 'Bad person');
  if (!sectionSlug(section)) throw fail(400, 'Bad section');
  if (kind !== 'thumb' && kind !== 'orig') throw fail(400, 'Bad kind');
  if (!HNAME_RE.test(name)) throw fail(400, 'Bad file name');
  return { person, section, kind, name };
};
const healthFile2 = (phone, person, section, kind, name) => path.join(userDir(phone), 'health', slug(person), sectionSlug(section), kind, name);
router.put('/expense/health/:person/:section/:kind/:name', auth, express.raw({ type: () => true, limit: MAX_FILE }), ah(async (req, res) => {
  const { person, section, kind, name } = healthArgs2(req); const body = req.body;
  if (!Buffer.isBuffer(body) || !body.length) throw fail(400, 'No file received');
  const [sha, size] = name.split('_');
  if (Number(size) !== body.length) throw fail(400, 'The file size does not match its name');
  if (crypto.createHash('sha256').update(body).digest('hex') !== sha) throw fail(400, 'The file does not match its SHA-256');
  const file = healthFile2(req.phone, person, section, kind, name);
  await fsp.mkdir(path.dirname(file), { recursive: true }); await atomicWrite(file, body);
  res.status(201).json({ name, size: body.length });
}));
router.get('/expense/health/:person/:section/:kind/:name', auth, ah(async (req, res) => {
  const { person, section, kind, name } = healthArgs2(req); const file = healthFile2(req.phone, person, section, kind, name);
  if (!fs.existsSync(file)) throw fail(404, 'No such file');
  const head = Buffer.alloc(4); const fd = fs.openSync(file, 'r'); fs.readSync(fd, head, 0, 4, 0); fs.closeSync(fd);
  res.type(mimeOf(head)).sendFile(file);
}));
router.delete('/expense/health/:person/:section/:kind/:name', auth, ah(async (req, res) => {
  const { person, section, kind, name } = healthArgs2(req); await fsp.rm(healthFile2(req.phone, person, section, kind, name), { force: true }); res.json({ ok: true });
}));

// ── Shared gold and silver rates: one file per city, the same for every user ─────────────────────────
// A phone that loaded old days from the web sends them here; other phones fetch them instead of loading day by day.
// Values are paise per gram: [24K, 22K, 18K, silver]. Only missing days are added, and each value must be sane.
const RATES_DIR = path.join(EXPENSE_DIR, 'rates');
const CITY_RE = /^[a-z]{2,30}$/; const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const MAX_RATE_DAYS = 5000; const MAX_PAISE = 100_000_000; // Rs 10 lakh a gram is far above any real rate
const rateJson = express.json({ limit: '2mb' });
const rateLocks = new Map();
const ratesFile = (city) => path.join(RATES_DIR, `${city}.json`);
const cityOf = (req) => { const c = String(req.params.city || '').toLowerCase(); if (!CITY_RE.test(c)) throw fail(400, 'Bad city'); return c; };
async function readRates(city) { try { return JSON.parse(await fsp.readFile(ratesFile(city), 'utf8')); } catch (_) { return { days: {}, updated: '' }; } }
const lockFor = (city, fn) => { const run = (rateLocks.get(city) || Promise.resolve()).then(fn, fn); rateLocks.set(city, run.catch(() => {})); return run; };
const nearestKnown = (days, sorted, date, i) => { // the value of metal i on the closest saved day before `date`, else the closest after it
  let before = 0, after = 0;
  for (const d of sorted) { const v = days[d][i]; if (!(v > 0)) continue; if (d < date) before = v; else if (d > date) { after = v; break; } }
  return before || after;
};
/** Merge submitted days into saved ones. Returns { days, added, filled, rejected }. */
function mergeRates(saved, sent, todayIso, tomorrowIso) {
  const days = { ...saved }; let added = 0, filled = 0, rejected = 0;
  const dates = Object.keys(sent || {}).filter((d) => DAY_RE.test(d)).sort(); rejected += Object.keys(sent || {}).length - dates.length;
  const sorted = Object.keys(days).sort();
  for (const date of dates.slice(0, MAX_RATE_DAYS)) {
    const v = sent[date];
    if (date < '2010-01-01' || date > tomorrowIso || !Array.isArray(v) || v.length !== 4 || !v.every((x) => Number.isInteger(x) && x >= 0 && x <= MAX_PAISE) || !v.some((x) => x > 0)) { rejected++; continue; }
    const cur = days[date]; const next = cur ? cur.slice() : [0, 0, 0, 0]; let bad = false, changed = false;
    for (let i = 0; i < 4; i++) {
      if (!(v[i] > 0) || (cur && cur[i] > 0)) continue;     // nothing sent, or that value is already saved
      const ref = nearestKnown(days, sorted, date, i);
      if (ref && (v[i] > ref * 2 || v[i] < ref / 2)) { bad = true; break; }   // a jump no real rate makes
      next[i] = v[i]; changed = true;
    }
    if (bad) { rejected++; continue; }
    if (!changed) continue;
    if (cur) filled++; else { added++; sorted.push(date); sorted.sort(); }
    days[date] = next;
  }
  return { days, added, filled, rejected };
}

router.get('/expense/rates/:city', auth, ah(async (req, res) => {
  const city = cityOf(req); const from = DAY_RE.test(String(req.query.from || '')) ? String(req.query.from) : '';
  const all = await readRates(city); const days = {};
  for (const d of Object.keys(all.days).sort()) if (d >= from) days[d] = all.days[d];
  res.json({ city, days, updated: all.updated || '' });
}));

router.put('/expense/rates/:city', auth, rateJson, ah(async (req, res) => {
  const city = cityOf(req); const sent = req.body && req.body.days;
  if (!sent || typeof sent !== 'object' || Array.isArray(sent)) throw fail(400, 'Send { days }');
  const now = new Date(); const todayIso = now.toISOString().slice(0, 10); const tomorrowIso = new Date(now.getTime() + 2 * 864e5).toISOString().slice(0, 10);
  const out = await lockFor(city, async () => {
    const saved = await readRates(city); const m = mergeRates(saved.days || {}, sent, todayIso, tomorrowIso);
    if (m.added || m.filled) { await fsp.mkdir(RATES_DIR, { recursive: true }); await atomicWrite(ratesFile(city), JSON.stringify({ days: m.days, updated: now.toISOString() })); }
    return { added: m.added, filled: m.filled, rejected: m.rejected, total: Object.keys(m.days).length };
  });
  res.json(out);
}));

module.exports = { expenseRouter: router, mergeRates };
