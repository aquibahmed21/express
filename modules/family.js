/**
 * Family module - several families, each with its own JSON and its own photo folder.
 *
 *   family/<id>/family.json     that family's history (any JSON object)
 *   family/<id>/photos/<file>   that family's profile pictures
 *   family/auth.json            PIN hashes and roles (see auth.js)
 *
 * Every route needs a login token (see auth.js), except the two /public routes below.
 * Roles: viewer < writer < admin < root.
 *   GET    /public/families                none    -> [{ id, name }]  (names only; for the family chooser)
 *   GET    /public/family/:id              none    -> what a visitor may see (see privacy.js)
 *   GET    /public/family/:id/features     any     -> { off: [...] } features switched off for the caller
 *   GET|PUT /family/:id/access             admin   the feature switches (see features.js)
 *   GET    /families                       root    -> [{ id, name, users, photos, updated }]
 *   POST   /families                       root    { name, id?, adminPin?, adminLabel? } create a family (a name is enough)
 *   PATCH  /family/:id                     admin   { name } rename a family
 *   DELETE /family/:id                     root    delete the family, its pictures and its PINs
 *   GET    /family/:id                     viewer  -> that family's tree, cut to the caller's role
 *   POST   /family/:id                     admin   replace the JSON (only root may remove the tree)
 *   POST   /family/:id/changes             writer  { id, ops } merge changes into the tree (see changes.js)
 *   POST   /public/family/:id/suggestions  none    { serial, field, value, note?, from? } suggest a correction (rate limited)
 *   GET    /family/:id/suggestions         admin   -> pending suggestions
 *   POST   /family/:id/suggestions/:sid/approve|reject   admin   apply or drop one
 *   GET    /family/:id/history             admin   -> earlier versions [{ id, at, by, role, summary, members }]
 *   POST   /family/:id/history/:hid/restore admin  bring an earlier version back (the current one is kept in history)
 *   GET    /family/:id/photos              viewer  -> ["a1b2.jpg", ...]
 *   POST   /family/:id/photos[?name=<n>]   writer  upload one image (raw body, Content-Type image/*) -> 201 { file, url }
 *   GET    /family/:id/photos/:file        viewer  the image (token may be passed as ?token= for <img>)
 *   DELETE /family/:id/photos/:file        writer  remove it
 *
 * Only validated names ever reach the file system, so no path can escape its folder.
 * The image type comes from the file's magic bytes, never from what the client claims.
 */
const express = require('express');
const fs = require('fs/promises');
const path = require('path');
const crypto = require('crypto');
const { FAMILY_DIR, exists, atomicWrite } = require('./storage');
const auth = require('./auth');
const { offFor } = require('./features');
const { viewFor, indexTree } = require('./privacy');
const { changesBetween, maySee } = require('./changelog');
const { applyOps, removePerson, removeLink } = require('./changes');

const MAX_FAMILIES = Number(process.env.FAMILY_MAX_FAMILIES || 200);
const MAX_PHOTO_BYTES = Number(process.env.FAMILY_PHOTO_MAX_BYTES || 5 * 1024 * 1024);
const MAX_JSON_BYTES = Number(process.env.FAMILY_JSON_MAX_BYTES || 5 * 1024 * 1024);

const SAFE_FILE = /^[A-Za-z0-9_-]{1,64}\.(jpg|png|webp|gif)$/;
const SAFE_ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const SAFE_NAME = /^[A-Za-z0-9_-]{1,64}$/;

/** Detect the image type from its first bytes. */
function sniff(b) {
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpg';
  if (b.length >= 8 && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'png';
  if (b.length >= 12 && b.toString('ascii', 0, 4) === 'RIFF' && b.toString('ascii', 8, 12) === 'WEBP') return 'webp';
  if (b.length >= 6 && /^GIF8[79]a$/.test(b.toString('ascii', 0, 6))) return 'gif';
  return null;
}
const MIME = { jpg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif' };

const ah = fn => (req, res, next) => { fn(req, res, next).catch(next); };

const jsonPath = (id) => path.join(FAMILY_DIR, id, 'family.json');
const photosDir = (id) => path.join(FAMILY_DIR, id, 'photos');

async function initFamilyStorage() {
  await fs.mkdir(FAMILY_DIR, { recursive: true });
  await auth.initAuth();
}

const familyRouter = express.Router();

/** Validates :id for every route that has one. */
familyRouter.param('id', (req, res, next, id) => {
  // 'photos' and 'files' are folder names inside the family area (files = the shared file store), so they are reserved.
  if (!SAFE_ID.test(id) || id === 'photos' || id === 'files') return void res.status(400).json({ error: 'invalid family id (lowercase letters, digits, - and _)' });
  next();
});

const needFamily = (req, res, next) => auth.hasFamily(req.params.id) ? next() : res.status(404).json({ error: 'family not found' });

async function readDoc(id) {
  try { return await fs.readFile(jsonPath(id), 'utf-8'); }
  catch (e) { if (e?.code === 'ENOENT') return null; throw e; }
}

const jsonBody = express.json({ limit: MAX_JSON_BYTES });
const validDoc = (d) => !!d && typeof d === 'object';

// ---- what each caller may see (privacy.js) ----------------------------------------------------
const VISITOR = { role: 'visitor' };

async function loadDoc(id) {
  try { return JSON.parse((await readDoc(id)) ?? '{}'); } catch { return {}; }   // unreadable file: show nothing
}

/** The signed-in person behind a request to a public route; a visitor when there is no good token. */
const callerOf = (req, family) => {
  const a = auth.readToken(String(req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
  return a && (a.role === 'root' || a.family === family) ? a : VISITOR;
};

familyRouter.get('/public/families', ah(async (_req, res) => {
  res.set('Cache-Control', 'public, max-age=60');
  res.json(auth.familyList().map(f => ({ id: f.id, name: f.name })).sort((a, b) => a.name.localeCompare(b.name)));
}));

familyRouter.get('/public/family/:id', needFamily, ah(async (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json(viewFor(await loadDoc(req.params.id), VISITOR));
}));

// ---- feature switches (features.js) -------------------------------------------------------------
const offList = async (family, who) => offFor(auth.accessOf(family), who, (await loadDoc(family)).settings?.features);

familyRouter.get('/public/family/:id/features', needFamily, ah(async (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ off: await offList(req.params.id, callerOf(req, req.params.id)) });
}));

/** What the Features screen edits: the caller's own layer, and for an admin the root layer above it. */
familyRouter.get('/family/:id/access', auth.guard('admin'), needFamily, ah(async (req, res) => {
  const access = auth.accessOf(req.params.id);
  res.set('Cache-Control', 'no-store');
  res.json(req.auth.role === 'root' ? { mine: access.root || {} } : { mine: access.admin || {}, above: access.root || {} });
}));

familyRouter.put('/family/:id/access', auth.guard('admin'), needFamily, express.json({ limit: '50kb' }), ah(async (req, res) => {
  await auth.setAccess(req.params.id, req.auth, req.body);
  res.json({ message: 'saved' });
}));

// ---- pictures: only those that belong to somebody the caller may see ---------------------------
const PICTURE_ID = /[0-9a-f]{64}_\d+/g;
const seen = new Map();   // key -> { at, ids }

async function idsFor(family, who) {
  const key = `${family}|${who.role}|${who.person ?? ''}`;
  const at = await fs.stat(jsonPath(family)).then(s => s.mtimeMs, () => 0);
  const hit = seen.get(key);
  if (hit && hit.at === at) return hit.ids;
  const ids = new Set(JSON.stringify(viewFor(await loadDoc(family), who)).match(PICTURE_ID) || []);
  if (seen.size > 2000) seen.clear();
  seen.set(key, { at, ids });
  return ids;
}

/** `token` may be empty (a visitor, who may look into any family's public view). */
async function canSeePicture(token, id) {
  const a = token ? auth.readToken(token) : null;
  if (a?.role === 'root') return true;
  for (const f of auth.familyList()) {
    if ((await idsFor(f.id, a && a.family === f.id ? a : VISITOR)).has(id)) return true;
  }
  return false;
}

familyRouter.get('/families', auth.guard('root'), ah(async (_req, res) => {
  const list = await Promise.all(auth.familyList().map(async f => ({
    ...f,
    photos: (await fs.readdir(photosDir(f.id)).catch(() => [])).filter(n => SAFE_FILE.test(n)).length,
    updated: await fs.stat(jsonPath(f.id)).then(s => s.mtime.toISOString(), () => null)
  })));
  res.json(list.sort((a, b) => a.id.localeCompare(b.id)));
}));

familyRouter.post('/families', auth.guard('root'), express.json({ limit: '10kb' }), ah(async (req, res) => {
  const { id, name, adminPin, adminLabel } = req.body || {};
  if (auth.familyList().length >= MAX_FAMILIES) return void res.status(409).json({ error: `family limit reached (${MAX_FAMILIES})` });
  // Name is enough: the id is made from it (or from `id` when given).
  const slug = (v) => String(v ?? '').toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);
  if (!String(name ?? '').trim()) return void res.status(400).json({ error: 'name required' });
  // a name in another script (Urdu, Hindi) leaves nothing to make an id from: use a plain one
  let fid = slug(id) || slug(name) || (id ? '' : 'family');
  if (!id && fid) for (let i = 2; auth.hasFamily(fid); i++) fid = (slug(name) || 'family').slice(0, 60) + '-' + i;
  await auth.addFamily(fid, name, String(adminPin ?? ''), adminLabel);
  await fs.mkdir(photosDir(fid), { recursive: true });
  if (!(await exists(jsonPath(fid)))) await atomicWrite(jsonPath(fid), '{}');
  res.status(201).json({ message: 'family created', id: fid });
}));

familyRouter.get('/family/:id', auth.guard('viewer'), needFamily, ah(async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const doc = await loadDoc(req.params.id);
  // a page that already has this version only asks whether there is a newer one
  if (req.query.since !== undefined && Number(req.query.since) === Number(doc.date || 0)) return void res.status(204).end();
  res.json(viewFor(doc, req.auth));
}));

// ---- history: every save keeps the version it replaced -------------------------------------------
const MAX_HISTORY = Number(process.env.FAMILY_HISTORY_MAX || 200);
const MAX_SUGGESTIONS = 200;
const historyDir = (id) => path.join(FAMILY_DIR, id, 'history');
const suggestionsPath = (id) => path.join(FAMILY_DIR, id, 'suggestions.json');
const HISTORY_ID = /^\d{13}-[a-f0-9]{4}$/;

/** serial -> person (without the nested branches) for every person in a tree. */
function peopleBySerial(doc) {
  const map = new Map();
  const walk = (p, depth = 0) => {
    if (!p || typeof p !== 'object' || depth > 80) return;
    const { spouses, children, ...rest } = p;
    if (rest.serial != null) map.set(String(rest.serial), rest);
    (Array.isArray(spouses) ? spouses : []).forEach(x => walk(x, depth + 1));
    (Array.isArray(children) ? children : []).forEach(x => walk(x, depth + 1));
  };
  walk(doc?.rootPerson);
  return map;
}

/** One line telling what a save changed: "2 added (Ali, Sara), 1 removed (Omar), 3 edited". */
function summarize(before, after) {
  const a = peopleBySerial(before), b = peopleBySerial(after);
  const added = [], removed = [];
  let edited = 0;
  for (const [k, v] of b) { if (!a.has(k)) added.push(v.name || '#' + k); else if (JSON.stringify(a.get(k)) !== JSON.stringify(v)) edited++; }
  for (const [k, v] of a) if (!b.has(k)) removed.push(v.name || '#' + k);
  const list = (arr) => arr.slice(0, 3).join(', ') + (arr.length > 3 ? ` +${arr.length - 3}` : '');
  const parts = [];
  if (added.length) parts.push(`${added.length} added (${list(added)})`);
  if (removed.length) parts.push(`${removed.length} removed (${list(removed)})`);
  if (edited) parts.push(`${edited} edited`);
  return { text: parts.join(', ') || 'saved with no visible change', members: b.size };
}

async function pushHistory(id, oldText, newDoc, who, note) {
  if (!oldText) return;
  let before; try { before = JSON.parse(oldText); } catch { return; }
  if (!before || !before.rootPerson) return;
  const sum = summarize(before, newDoc);
  const hid = `${Date.now()}-${crypto.randomBytes(2).toString('hex')}`;
  await fs.mkdir(historyDir(id), { recursive: true });
  await atomicWrite(path.join(historyDir(id), hid + '.json'), JSON.stringify({
    at: Date.now(), by: String(who?.label || 'unknown').slice(0, 40), role: who?.role || '', userId: who?.userId ?? null, summary: note || sum.text,
    changes: changesBetween(before, newDoc),
    members: peopleBySerial(before).size, doc: before
  }));
  const files = (await fs.readdir(historyDir(id)).catch(() => [])).filter(n => HISTORY_ID.test(n.replace(/\.json$/, ''))).sort();
  for (const old of files.slice(0, Math.max(0, files.length - MAX_HISTORY))) await fs.rm(path.join(historyDir(id), old), { force: true });
}

async function writeDoc(id, doc, who, note) {
  const oldText = await readDoc(id);
  await fs.mkdir(photosDir(id), { recursive: true });
  await pushHistory(id, oldText, doc, who, note);
  await atomicWrite(jsonPath(id), JSON.stringify(doc, null, 2));
}

/** One save at a time per family, so the version check and the write cannot interleave. */
const locks = new Map();
function withLock(id, fn) {
  const run = (locks.get(id) || Promise.resolve()).then(fn);
  locks.set(id, run.catch(() => {}));
  return run;
}

// `base` is the `date` of the tree the caller edited. If the saved tree moved on, the save is refused (409)
// instead of silently replacing someone else's change.
familyRouter.post('/family/:id', auth.guard('writer'), needFamily, jsonBody, ah(async (req, res) => {
  // A writer sees only part of the tree, so a whole tree from them would erase what they cannot see.
  if (req.auth.role === 'writer') return void res.status(403).json({ error: 'reload the page' });
  if (!validDoc(req.body)) return void res.status(400).json({ error: 'JSON object or array required' });
  await withLock(req.params.id, async () => {
    const before = await loadDoc(req.params.id);
    const base = req.query.base;
    if (base === undefined || Number(base) !== Number(before.date || 0)) return void res.status(409).json({ error: 'changed elsewhere' });
    if (req.auth.role !== 'root' && before.rootPerson && !req.body.rootPerson) return void res.status(403).json({ error: 'only root can delete the tree' });
    const { _scope, closed, ...doc } = req.body;
    await writeDoc(req.params.id, doc, req.auth);
    res.json({ message: 'family updated', id: req.params.id });
  });
}));

/** Batches already merged, so that sending one again (the answer got lost) does not apply it twice. */
const appliedPath = (id) => path.join(FAMILY_DIR, id, 'applied.json');
const MAX_APPLIED = 500;

async function readApplied(id) {
  try { const a = JSON.parse(await fs.readFile(appliedPath(id), 'utf-8')); return Array.isArray(a) ? a : []; } catch { return []; }
}

/** What each conflict is about, told only as far as the caller may see. */
function explain(conflicts, view) {
  const people = indexTree(view);
  return conflicts.map((c) => {
    const person = c.serial == null ? null : people.get(c.serial)?.person;
    const theirs = c.field === 'event' ? (view.events || []).find((e) => e.id === c.id)
      : c.serial == null ? c.field?.split('.').reduce((at, k) => at?.[k], view)
        : c.field ? person?.[c.field] : undefined;
    return { ...c, name: String(person?.name || '').slice(0, 80), theirs };
  });
}

familyRouter.post('/family/:id/changes', auth.guard('writer'), needFamily, jsonBody, ah(async (req, res) => {
  const id = req.params.id;
  const batch = String(req.body?.id || '').slice(0, 64);
  if (!batch) return void res.status(400).json({ error: 'bad changes' });
  const owner = `${req.auth.role}|${req.auth.userId ?? ''}|${batch}`;
  await withLock(id, async () => {
    const before = await loadDoc(id);
    const applied = await readApplied(id);
    const done = applied.find((x) => x.key === owner);
    if (done) return void res.json({ ...done.result, date: before.date || 0, doc: viewFor(before, req.auth) });
    if (!before.rootPerson) return void res.status(409).json({ error: 'no tree yet' });
    const { doc, requests, ids, conflicts } = applyOps(before, req.body?.ops, req.auth);
    const inbox = requests.length ? await readSuggestions(id) : [];
    if (inbox.length + requests.length > MAX_SUGGESTIONS) return void res.status(429).json({ error: 'the inbox is full, please try later' });
    let after = before;
    if (JSON.stringify(doc) !== JSON.stringify(before)) {
      after = { ...doc, date: Math.max(Date.now(), Number(before.date || 0) + 1) };
      await writeDoc(id, after, req.auth);
    }
    if (requests.length) {
      const people = indexTree(before);
      for (const r of requests) {
        if (inbox.some(x => x.kind === r.kind && x.serial === r.serial && x.type === r.type && x.other === r.other)) continue;
        const name = String(people.get(r.serial)?.person.name || '').slice(0, 80);
        const value = r.kind === 'delete' ? `Delete ${r.count} ${r.count === 1 ? 'person' : 'people'}`
          : `Unlink ${r.type === 'coparent' ? 'other parent' : r.type}: ${people.get(r.other)?.person.name || '#' + r.other}`;
        inbox.push({ id: crypto.randomBytes(4).toString('hex'), at: Date.now(), person: name, field: r.kind, value, from: req.auth.label, ...r });
      }
      await atomicWrite(suggestionsPath(id), JSON.stringify(inbox));
    }
    const view = viewFor(after, req.auth);
    const result = { queued: requests.length, ids, conflicts: explain(conflicts, view) };
    await atomicWrite(appliedPath(id), JSON.stringify([...applied, { key: owner, result }].slice(-MAX_APPLIED)));
    res.json({ ...result, date: after.date || 0, doc: view });
  });
}));

/** The saved versions this caller may see, newest first, each with what the save after it changed. */
async function historyFor(id, who, limit = Infinity) {
  const names = (await fs.readdir(historyDir(id)).catch(() => [])).filter(n => HISTORY_ID.test(n.replace(/\.json$/, ''))).sort().reverse();
  const out = [];
  let newer = null;      // the tree as it was after the entry being read
  for (const n of names) {
    if (out.length >= limit) break;
    try {
      const { at, by, role, userId, summary, members, changes, doc } = JSON.parse(await fs.readFile(path.join(historyDir(id), n), 'utf-8'));
      if (maySee({ by, role, userId }, who)) {
        out.push({ id: n.replace(/\.json$/, ''), at, by, role, summary, members, changes: changes || changesBetween(doc, newer || await loadDoc(id)) });
      }
      newer = doc;
    } catch { /* unreadable snapshot: skip */ }
  }
  return out;
}

familyRouter.get('/family/:id/history', auth.guard('writer'), needFamily, ah(async (req, res) => {
  res.json(await historyFor(req.params.id, req.auth));
}));

familyRouter.post('/family/:id/history/:hid/restore', auth.guard('admin'), needFamily, ah(async (req, res) => withLock(req.params.id, async () => {
  if (!HISTORY_ID.test(req.params.hid)) return void res.status(400).json({ error: 'invalid version' });
  let snap;
  try { snap = JSON.parse(await fs.readFile(path.join(historyDir(req.params.id), req.params.hid + '.json'), 'utf-8')); }
  catch { return void res.status(404).json({ error: 'version not found' }); }
  if (!maySee(snap, req.auth)) return void res.status(404).json({ error: 'version not found' });
  const doc = { ...snap.doc, date: Date.now() };   // newer date, so open pages take the restored tree
  await writeDoc(req.params.id, doc, req.auth, `before restoring the version of ${new Date(snap.at).toISOString().slice(0, 16).replace('T', ' ')}`);
  res.json({ message: 'restored', id: req.params.id });
})));

// ---- what's new: the same history as a short feed, so readers and visitors get nothing ---------
familyRouter.get('/public/family/:id/changes', needFamily, ah(async (req, res) => {
  const who = callerOf(req, req.params.id);
  res.set('Cache-Control', 'no-store');
  const out = (await historyFor(req.params.id, who, 40))
    .filter(e => e.summary && !/no visible change/.test(e.summary))
    .map(e => ({ at: e.at, text: (/^before restoring/.test(e.summary) ? 'An earlier version of the tree was brought back' : String(e.summary)).slice(0, 200) }));
  res.json(out.slice(0, 25));
}));

// ---- suggestions: visitors propose a correction, an admin approves it ------------------------------
const SUGGEST_FIELDS = { name: 80, alternateName: 80, dob: 10, dod: 10, religion: 40, phone: 40, email: 80, address: 300, notes: 600, story: 3000, other: 600 };
const hits = new Map();   // ip -> [timestamps]
function rateOk(ip) {
  const now = Date.now();
  const list = (hits.get(ip) || []).filter(t => now - t < 3600e3);
  if (list.length >= 6) { hits.set(ip, list); return false; }
  list.push(now); hits.set(ip, list);
  if (hits.size > 5000) hits.clear();
  return true;
}
async function readSuggestions(id) {
  try { const a = JSON.parse(await fs.readFile(suggestionsPath(id), 'utf-8')); return Array.isArray(a) ? a : []; } catch { return []; }
}
const clip = (v, n) => String(v ?? '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').trim().slice(0, n);

familyRouter.post('/public/family/:id/suggestions', needFamily, express.json({ limit: '10kb' }), ah(async (req, res) => withLock(req.params.id, async () => {
  if (!rateOk(req.ip)) return void res.status(429).json({ error: 'too many suggestions, try again later' });
  if ((await offList(req.params.id, callerOf(req, req.params.id))).includes('suggest')) return void res.status(403).json({ error: 'suggestions are switched off' });
  const b = req.body || {};
  const field = Object.prototype.hasOwnProperty.call(SUGGEST_FIELDS, b.field) ? b.field : null;
  const serial = Number(b.serial);
  if (!field || !Number.isFinite(serial)) return void res.status(400).json({ error: 'choose a person and a field' });
  const value = clip(b.value, SUGGEST_FIELDS[field]);
  if (!value) return void res.status(400).json({ error: 'write what should change' });
  const doc = JSON.parse((await readDoc(req.params.id)) ?? '{}');
  const person = indexTree(viewFor(doc, callerOf(req, req.params.id))).get(serial)?.person;
  if (!person) return void res.status(404).json({ error: 'person not found' });
  const list = await readSuggestions(req.params.id);
  if (list.length >= MAX_SUGGESTIONS) return void res.status(409).json({ error: 'the inbox is full, please try later' });
  list.push({ id: crypto.randomBytes(4).toString('hex'), at: Date.now(), serial, person: String(person.name || '').slice(0, 80), field, value, note: clip(b.note, 300), from: clip(b.from, 60) });
  await atomicWrite(suggestionsPath(req.params.id), JSON.stringify(list));
  res.status(201).json({ message: 'thank you, an admin will review it' });
})));

familyRouter.get('/family/:id/suggestions', auth.guard('admin'), needFamily, ah(async (req, res) => {
  res.json((await readSuggestions(req.params.id)).sort((a, b) => b.at - a.at));
}));

function setField(person, field, value) {
  if (field === 'other') return false;   // free text: the admin edits by hand
  person[field] = value;
  return true;
}

familyRouter.post('/family/:id/suggestions/:sid/:action', auth.guard('admin'), needFamily, ah(async (req, res) => withLock(req.params.id, async () => {
  const { sid, action } = req.params;
  if (!['approve', 'reject'].includes(action)) return void res.status(400).json({ error: 'approve or reject' });
  const list = await readSuggestions(req.params.id);
  const sg = list.find(x => x.id === sid);
  if (!sg) return void res.status(404).json({ error: 'suggestion not found' });
  let applied = false;
  if (action === 'approve') {
    const doc = JSON.parse((await readDoc(req.params.id)) ?? '{}');
    const find = (p, d = 0) => {
      if (!p || typeof p !== 'object' || d > 80) return null;
      if (String(p.serial) === String(sg.serial)) return p;
      for (const x of [...(p.spouses || []), ...(p.children || [])]) { const r = find(x, d + 1); if (r) return r; }
      return null;
    };
    const person = sg.kind ? null : find(doc.rootPerson);
    const done = sg.kind === 'delete' ? removePerson(doc, sg.serial)
      : sg.kind === 'unlink' ? removeLink(doc, sg)
      : !!person && setField(person, sg.field, sg.value);
    if (done) {
      doc.date = Date.now();
      await writeDoc(req.params.id, doc, req.auth, sg.kind ? `request approved: ${sg.value}` : `suggestion approved: ${sg.field} of ${sg.person || '#' + sg.serial}`);
      applied = true;
    }
  }
  await atomicWrite(suggestionsPath(req.params.id), JSON.stringify(list.filter(x => x.id !== sid)));
  res.json({ message: action === 'approve' ? (applied ? 'applied' : 'removed (change it by hand)') : 'rejected', applied });
})));

familyRouter.patch('/family/:id', auth.guard('admin'), needFamily, express.json({ limit: '10kb' }), ah(async (req, res) => {
  const oldName = auth.familyList().find(f => f.id === req.params.id)?.name;
  await auth.renameFamily(req.params.id, req.body?.name);
  // the tree's title follows the rename, unless somebody gave the tree a title of its own
  await withLock(req.params.id, async () => {
    let doc = null;
    try { doc = JSON.parse((await readDoc(req.params.id)) ?? 'null'); } catch { /* unreadable: leave it */ }
    if (doc?.familyName === oldName) await writeDoc(req.params.id, { ...doc, familyName: String(req.body.name).trim().slice(0, 80), date: Date.now() }, req.auth, 'family renamed');
  });
  res.json({ message: 'family renamed' });
}));

familyRouter.delete('/family/:id', auth.guard('root'), needFamily, ah(async (req, res) => {
  await auth.removeFamily(req.params.id);
  await fs.rm(path.join(FAMILY_DIR, req.params.id), { recursive: true, force: true });
  res.json({ message: 'family deleted', id: req.params.id });
}));

const photoRoute = '/family/:id/photos';

familyRouter.get(photoRoute, auth.guard('viewer'), needFamily, ah(async (req, res) => {
  const names = (await fs.readdir(photosDir(req.params.id)).catch(() => [])).filter(n => SAFE_FILE.test(n)).sort();
  if (['admin', 'root'].includes(req.auth.role)) return void res.json(names);
  const view = JSON.stringify(viewFor(await loadDoc(req.params.id), req.auth));
  res.json(names.filter(n => view.includes(n)));
}));

familyRouter.post(photoRoute, auth.guard('writer'), needFamily,
  express.raw({ type: ['image/*', 'application/octet-stream'], limit: MAX_PHOTO_BYTES }),
  ah(async (req, res) => {
    const id = req.params.id;
    const body = req.body;
    if (!Buffer.isBuffer(body) || !body.length) {
      return void res.status(400).json({ error: 'send the image as the raw request body with an image/* Content-Type' });
    }
    const ext = sniff(body);
    if (!ext) return void res.status(415).json({ error: 'only jpg, png, webp and gif images are accepted' });

    const wanted = typeof req.query.name === 'string' ? req.query.name : '';
    if (wanted && !SAFE_NAME.test(wanted)) return void res.status(400).json({ error: 'name may use letters, digits, - and _ (max 64)' });
    const base = wanted || crypto.randomBytes(8).toString('hex');
    const file = `${base}.${ext}`;

    await fs.mkdir(photosDir(id), { recursive: true });
    // Re-uploading under the same name replaces the old picture, even when its type differs.
    if (wanted) {
      for (const other of ['jpg', 'png', 'webp', 'gif']) {
        if (other !== ext) await fs.rm(path.join(photosDir(id), `${base}.${other}`), { force: true });
      }
    }
    await atomicWrite(path.join(photosDir(id), file), body);
    res.status(201).json({ file, url: `/family/${id}/photos/${file}` });
  }));

familyRouter.get(`${photoRoute}/:file`, auth.guard('viewer', { allowQueryToken: true }), needFamily, ah(async (req, res) => {
  const file = String(req.params.file);
  if (!SAFE_FILE.test(file)) return void res.status(400).json({ error: 'invalid file name' });
  if (!['admin', 'root'].includes(req.auth.role) && !JSON.stringify(viewFor(await loadDoc(req.params.id), req.auth)).includes(file))
    return void res.status(404).json({ error: 'photo not found' });
  try {
    const data = await fs.readFile(path.join(photosDir(req.params.id), file));
    res.set({
      'Content-Type': MIME[path.extname(file).slice(1)],
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'private, max-age=300',
      // The app may show the picture from another origin (e.g. the GitHub Pages front end).
      'Cross-Origin-Resource-Policy': 'cross-origin'
    }).send(data);
  } catch (e) {
    if (e?.code === 'ENOENT') return void res.status(404).json({ error: 'photo not found' });
    throw e;
  }
}));

familyRouter.delete(`${photoRoute}/:file`, auth.guard('admin'), needFamily, ah(async (req, res) => {
  const file = String(req.params.file);
  if (!SAFE_FILE.test(file)) return void res.status(400).json({ error: 'invalid file name' });
  try {
    await fs.unlink(path.join(photosDir(req.params.id), file));
  } catch (e) {
    if (e?.code === 'ENOENT') return void res.status(404).json({ error: 'photo not found' });
    throw e;
  }
  res.json({ message: 'deleted' });
}));

module.exports = { familyRouter, initFamilyStorage, canSeePicture };
