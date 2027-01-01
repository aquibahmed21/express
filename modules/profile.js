/**
 * Profile: a short tagline and a profile picture per account.
 * Layout: <DATA_DIR>/voip/profiles.json  { "<phone>": { tagline, v } }   v = version, bumps on every change
 *         <DATA_DIR>/voip/avatars/<phone>.img
 * Routes (Bearer token; the picture also accepts ?k=<token> so <img src> works):
 *   POST   /api/profile/lookup  { phones }  -> { "<phone>": { tagline, v, pic } }
 *   PUT    /api/profile         { tagline }
 *   PUT    /api/profile/avatar  raw image body (<= 300 KB)
 *   DELETE /api/profile/avatar
 *   GET    /api/profile/avatar/:phone
 * Every change emits `profile-updated { phone }` so open apps refresh at once.
 */
const fs = require('fs');
const path = require('path');
const express = require('express');
const { FAMILY_DIR } = require('./storage');

const VOIP = path.join(path.dirname(FAMILY_DIR), 'voip');
const FILE = path.join(VOIP, 'profiles.json');
const PICS = path.join(VOIP, 'avatars');
const MAX_PIC = 300 * 1024;
const MAX_TAGLINE = 60;

let profiles = {};
try { profiles = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch (_) { /* first run */ }
let io = null;

const save = () => {
  fs.mkdirSync(VOIP, { recursive: true });
  fs.writeFileSync(FILE + '.tmp', JSON.stringify(profiles));
  fs.renameSync(FILE + '.tmp', FILE);
};
const picPath = (phone) => path.join(PICS, String(phone).replace(/[^0-9]/g, '_') + (String(phone).startsWith('+') ? '_p' : '') + '.img');
const view = (phone) => {
  const p = profiles[phone];
  return p ? { tagline: p.tagline || '', v: p.v || 0, pic: !!p.pic } : null;
};
const touch = (phone, patch) => {
  const p = profiles[phone] || (profiles[phone] = { tagline: '', v: 0, pic: false });
  Object.assign(p, patch, { v: Date.now() });
  save();
  io?.emit('profile-updated', { phone });
};

function profileRouter(verifyToken) {
  const r = express.Router();
  const who = (req) => {
    const h = req.headers.authorization || '';
    const tok = h.startsWith('Bearer ') ? h.slice(7) : String(req.query.k || '');
    return tok ? verifyToken(tok) : null;
  };
  const guard = (req, res, next) => {
    const p = who(req);
    if (!p) return res.status(401).json({ error: 'login required' });
    req.phone = p.phone;
    next();
  };

  r.post('/api/profile/lookup', guard, (req, res) => {
    const phones = Array.isArray(req.body?.phones) ? req.body.phones.filter((p) => typeof p === 'string').slice(0, 2000) : [];
    const out = {};
    for (const p of phones) { const v = view(p); if (v) out[p] = v; }
    res.json(out);
  });

  r.put('/api/profile', guard, (req, res) => {
    const tagline = String(req.body?.tagline ?? '').replace(/\s+/g, ' ').trim().slice(0, MAX_TAGLINE);
    touch(req.phone, { tagline });
    res.json(view(req.phone));
  });

  r.put('/api/profile/avatar', guard, express.raw({ type: () => true, limit: MAX_PIC }), (req, res) => {
    if (!Buffer.isBuffer(req.body) || !req.body.length) return res.status(400).json({ error: 'empty picture' });
    fs.mkdirSync(PICS, { recursive: true });
    fs.writeFileSync(picPath(req.phone), req.body);
    touch(req.phone, { pic: true });
    res.json(view(req.phone));
  });

  r.delete('/api/profile/avatar', guard, (req, res) => {
    try { fs.unlinkSync(picPath(req.phone)); } catch (_) { /* none */ }
    touch(req.phone, { pic: false });
    res.json(view(req.phone));
  });

  r.get('/api/profile/avatar/:phone', guard, (req, res) => {
    const f = picPath(req.params.phone);
    if (!profiles[req.params.phone]?.pic || !fs.existsSync(f)) return res.status(404).end();
    res.set('Content-Type', 'image/jpeg');
    res.set('Cache-Control', 'private, max-age=31536000, immutable'); // url carries ?v=, so a change is a new url
    fs.createReadStream(f).pipe(res);
  });

  return r;
}

module.exports = { profileRouter, attachProfileIo: (i) => { io = i; } };
