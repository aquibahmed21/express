/**
 * Permanent chat history, kept once per pair of accounts (not per phone), so a reinstall or a second
 * device (desktop) gets the same conversations back.
 *
 * Layout: <DATA_DIR>/voip/history/<phoneA>_<phoneB>.jsonl  (phones sorted, one JSON event per line)
 * Events are append-only; the client folds them into conversations:
 *   msg   { id, from, to, name, text, ts, replyTo?, file? }
 *   edit  { id, by, text }            react { id, by, emoji }        read { ids, by }
 *   hide  { ids, by }                 "delete for me": hidden only for `by`, the other side keeps it
 * Every event gets `at`, a strictly increasing server time; clients sync with GET /api/history?since=<at>.
 *
 * Who is who is decided here, never by the client: `from` is the logged-in account of the socket, `to`
 * is the account that owns the target device (learned when devices join). Plain files, so it also runs
 * on the Android host (Node 18, no node:sqlite).
 */
const fs = require('fs');
const path = require('path');
const express = require('express');
const { FAMILY_DIR } = require('./storage');

const DIR = path.join(path.dirname(FAMILY_DIR), 'voip', 'history');
const DEVICES_FILE = path.join(DIR, '_devices.json');
const PHONE_RE = /^[0-9]{7,15}$/;
const MAX_TEXT = 4000;
const MAX_PAGE = 2000;

/** deviceId -> phone (every device ever seen) and phone -> latest deviceId */
let deviceOwner = {};
const latestDevice = new Map();
const names = new Map(); // phone -> last display name seen in a message
/** phone -> Set(pair key) */
const index = new Map();
const recent = new Set(); // "<pair>:<messageId>" of recently stored messages, so retries don't pile up
let lastAt = 0;
let devTimer = null;

const pairKey = (a, b) => (a < b ? `${a}_${b}` : `${b}_${a}`);
const fileOf = (key) => path.join(DIR, `${key}.jsonl`);
const nextAt = () => (lastAt = Math.max(Date.now(), lastAt + 1));
const str = (v, max) => (typeof v === 'string' ? v.slice(0, max) : '');

function addIndex(key) {
  for (const p of key.split('_')) {
    if (!index.has(p)) index.set(p, new Set());
    index.get(p).add(key);
  }
}

function init() {
  try {
    fs.mkdirSync(DIR, { recursive: true });
    for (const f of fs.readdirSync(DIR)) {
      const m = /^([0-9]{7,15}_[0-9]{7,15})\.jsonl$/.exec(f);
      if (m) addIndex(m[1]);
    }
    try { deviceOwner = JSON.parse(fs.readFileSync(DEVICES_FILE, 'utf8')); } catch { deviceOwner = {}; }
    for (const [dev, e] of Object.entries(deviceOwner)) {
      const cur = latestDevice.get(e.phone);
      if (!cur || e.at > cur.at) latestDevice.set(e.phone, { deviceId: dev, at: e.at });
    }
    // lastAt must never go backwards across restarts: resume from the newest stored event.
    for (const key of new Set([...index.values()].flatMap((s) => [...s]))) {
      const lines = fs.readFileSync(fileOf(key), 'utf8').split('\n');
      for (let i = lines.length - 1; i >= 0; i--) {
        if (!lines[i]) continue;
        try { const ev = JSON.parse(lines[i]); if (ev.at > lastAt) lastAt = ev.at; if (ev.k === 'msg' && ev.name) names.set(ev.from, ev.name); } catch { /* skip */ }
        break;
      }
    }
  } catch (err) {
    console.warn('[history] init failed:', err.message);
  }
}
init();

/** A device joined as `phone`: remember the owner so messages to its inbox can be filed. */
function seeDevice(phone, deviceId) {
  if (!PHONE_RE.test(phone || '') || typeof deviceId !== 'string' || !deviceId) return;
  const dev = deviceId.toLowerCase();
  const cur = deviceOwner[dev];
  if (cur && cur.phone === phone && Date.now() - cur.at < 60_000) {
    latestDevice.set(phone, { deviceId: dev, at: cur.at });
    return;
  }
  deviceOwner[dev] = { phone, at: Date.now() };
  latestDevice.set(phone, { deviceId: dev, at: deviceOwner[dev].at });
  if (devTimer) return;
  devTimer = setTimeout(() => {
    devTimer = null;
    try { fs.writeFileSync(DEVICES_FILE, JSON.stringify(deviceOwner)); } catch (err) { console.warn('[history] devices save failed:', err.message); }
  }, 2000);
}

function append(key, ev) {
  ev.at = nextAt();
  fs.mkdirSync(DIR, { recursive: true });
  fs.appendFileSync(fileOf(key), JSON.stringify(ev) + '\n');
  addIndex(key);
  return ev;
}

function cleanFile(f) {
  if (!f || typeof f !== 'object' || typeof f.id !== 'string') return undefined;
  return { id: str(f.id, 64), name: str(f.name, 120), size: Number(f.size) || 0, mime: str(f.mime, 100), ...(typeof f.serverId === 'string' ? { serverId: str(f.serverId, 80) } : {}) };
}

function cleanLoc(l) {
  if (!l || typeof l.lat !== 'number' || typeof l.lng !== 'number' || Math.abs(l.lat) > 90 || Math.abs(l.lng) > 180) return undefined;
  return { lat: l.lat, lng: l.lng, ...(typeof l.acc === 'number' ? { acc: l.acc } : {}), at: Number(l.at) || Date.now(), until: Number(l.until) || 0 };
}

/**
 * File one relayed chat message. `fromPhone` is the authenticated sender, `targetDeviceId` the inbox it
 * was published to. Returns { ev, peer } when stored, else null.
 */
function record(fromPhone, targetDeviceId, message) {
  try {
    if (!PHONE_RE.test(fromPhone || '') || !message || typeof message.messageType !== 'string') return null;
    const owner = deviceOwner[String(targetDeviceId).toLowerCase()];
    const to = owner && owner.phone;
    if (!to || to === fromPhone) return null;
    const key = pairKey(fromPhone, to);
    const p = message.payload || {};
    let ev = null;
    switch (message.messageType) {
      case 'direct-message': {
        const id = str(message.messageId, 80);
        const text = str(p.text, MAX_TEXT).trim();
        const file = cleanFile(p.file);
        const loc = cleanLoc(p.loc);
        if (!id || (!text && !file && !loc)) return null;
        const dup = `${key}:${id}`;
        if (recent.has(dup)) return null;
        recent.add(dup);
        if (recent.size > 5000) recent.delete(recent.values().next().value);
        const r = p.replyTo;
        const name = str(message.senderName, 60);
        if (name) names.set(fromPhone, name);
        ev = { k: 'msg', id, from: fromPhone, to, name, text, ts: Number(p.sentAt) || Number(message.timestamp) || Date.now(), ...(file ? { file } : {}), ...(loc ? { loc } : {}), ...(r && typeof r.messageId === 'string' ? { replyTo: { messageId: str(r.messageId, 80), name: str(r.name, 60), text: str(r.text, 120) } } : {}) };
        break;
      }
      case 'dm-edit': ev = { k: 'edit', id: str(p.messageId, 80), by: fromPhone, text: str(p.text, MAX_TEXT).trim() }; if (!ev.id || !ev.text) return null; break;
      case 'dm-react': ev = { k: 'react', id: str(p.messageId, 80), by: fromPhone, emoji: p.emoji ? str(p.emoji, 8) : null }; if (!ev.id) return null; break;
      case 'dm-read': ev = { k: 'read', ids: (Array.isArray(p.messageIds) ? p.messageIds : []).slice(0, 500).map((x) => str(x, 80)).filter(Boolean), by: fromPhone }; if (!ev.ids.length) return null; break;
      default: return null; // dm-delete is intentionally not kept: deleting is "for me" only (see hide())
    }
    return { ev: append(key, ev), peer: to };
  } catch (err) {
    console.warn('[history] record failed:', err.message);
    return null;
  }
}

/** "Delete for me": hide messages of the conversation with `peer` for `phone` only. */
function hide(phone, peer, ids) {
  if (!PHONE_RE.test(phone || '') || !PHONE_RE.test(peer || '') || phone === peer) return null;
  const list = (Array.isArray(ids) ? ids : []).slice(0, 500).map((x) => str(x, 80)).filter(Boolean);
  if (!list.length) return null;
  return { ev: append(pairKey(phone, peer), { k: 'hide', ids: list, by: phone }), peer };
}

/** Everything newer than `since` for this account, oldest first, at most `limit` events. */
function since(phone, after, limit) {
  const out = [];
  for (const key of index.get(phone) || []) {
    const peer = key.split('_').find((x) => x !== phone) || phone;
    let text = '';
    try { text = fs.readFileSync(fileOf(key), 'utf8'); } catch { continue; }
    for (const line of text.split('\n')) {
      if (!line) continue;
      try {
        const ev = JSON.parse(line);
        if (ev.at > after) out.push({ ...ev, peer });
      } catch { /* a torn last line */ }
    }
  }
  out.sort((a, b) => a.at - b.at);
  const page = out.slice(0, Math.min(limit, MAX_PAGE));
  const peers = {};
  for (const e of page) {
    if (peers[e.peer]) continue;
    peers[e.peer] = { name: names.get(e.peer) || '', deviceId: latestDevice.get(e.peer)?.deviceId || '' };
  }
  return { events: page, more: out.length > page.length, peers };
}

function peerInfo(phone) {
  return { name: names.get(phone) || '', deviceId: latestDevice.get(phone)?.deviceId || '' };
}

function historyRouter(verifyToken) {
  const router = express.Router();
  const who = (req, res) => {
    const h = req.headers.authorization || '';
    const payload = h.startsWith('Bearer ') ? verifyToken(h.slice(7)) : null;
    if (!payload || !PHONE_RE.test(payload.phone || '')) { res.status(401).json({ error: 'login required' }); return null; }
    return payload.phone;
  };
  router.get('/api/history', (req, res) => {
    const phone = who(req, res);
    if (!phone) return;
    const after = Math.max(0, Number(req.query.since) || 0);
    const limit = Math.min(MAX_PAGE, Math.max(1, Number(req.query.limit) || 1000));
    res.json(since(phone, after, limit));
  });
  router.post('/api/history/hide', express.json({ limit: '64kb' }), (req, res) => {
    const phone = who(req, res);
    if (!phone) return;
    const r = hide(phone, String(req.body?.peer || ''), req.body?.ids);
    if (!r) return res.status(400).json({ error: 'bad request' });
    res.json({ ok: true, at: r.ev.at });
  });
  return router;
}

module.exports = { historyRouter, record, hide, seeDevice, peerInfo };
