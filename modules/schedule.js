/**
 * Scheduled group calls. An organizer picks a time and people; the server reminds everyone 10 minutes
 * before and when it is time (push when the app is closed, plus a live event when it is open).
 * Starting the call is up to the organizer's app (it rings the invitees as a normal group call).
 *
 * Saved to <DATA_DIR>/voip/schedule.json so reminders survive a server restart.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const { FAMILY_DIR } = require('./storage');
const push = require('./push');
const { userName } = require('./users');

const FILE = path.join(path.dirname(FAMILY_DIR), 'voip', 'schedule.json');
const PHONE_RE = /^[0-9]{7,15}$/;
const MAX_INVITEES = 20;
const KEEP_AFTER_MS = 6 * 60 * 60 * 1000;

let events = [];
try { events = JSON.parse(fs.readFileSync(FILE, 'utf8')); if (!Array.isArray(events)) events = []; } catch { events = []; }

function save() {
  try {
    fs.mkdirSync(path.dirname(FILE), { recursive: true });
    fs.writeFileSync(`${FILE}.tmp`, JSON.stringify(events));
    fs.renameSync(`${FILE}.tmp`, FILE);
  } catch (err) { console.warn('[schedule] save failed:', err.message); }
}

const involves = (e, phone) => e.host === phone || e.invitees.some((i) => i.phone === phone);
const publicView = (e) => ({ id: e.id, title: e.title, at: e.at, media: e.media, host: e.host, hostName: e.hostName, invitees: e.invitees });

function scheduleRouter(verifyToken) {
  const router = express.Router();
  const who = (req, res) => {
    const h = req.headers.authorization || '';
    const p = h.startsWith('Bearer ') ? verifyToken(h.slice(7)) : null;
    if (!p || !PHONE_RE.test(p.phone || '')) { res.status(401).json({ error: 'login required' }); return null; }
    return p.phone;
  };
  router.get('/api/schedule', (req, res) => {
    const phone = who(req, res);
    if (!phone) return;
    res.json(events.filter((e) => involves(e, phone) && e.at > Date.now() - 60 * 60 * 1000).sort((a, b) => a.at - b.at).map(publicView));
  });
  router.post('/api/schedule', express.json({ limit: '16kb' }), (req, res) => {
    const phone = who(req, res);
    if (!phone) return;
    const b = req.body || {};
    const at = Number(b.at);
    if (!Number.isFinite(at) || at < Date.now() - 60_000 || at > Date.now() + 365 * 24 * 3600 * 1000) return res.status(400).json({ error: 'pick a time in the future' });
    const invitees = [...new Set((Array.isArray(b.phones) ? b.phones : []).map(String).filter((p) => PHONE_RE.test(p) && p !== phone))].slice(0, MAX_INVITEES);
    if (!invitees.length) return res.status(400).json({ error: 'invite at least one person' });
    const e = {
      id: crypto.randomUUID(),
      title: String(b.title || 'Group call').trim().slice(0, 60) || 'Group call',
      at, media: b.media === 'video' ? 'video' : 'audio',
      host: phone, hostName: userName(phone),
      invitees: invitees.map((p) => ({ phone: p, name: userName(p) })),
      sent10: false, sentStart: false,
    };
    events.push(e);
    save();
    res.json(publicView(e));
  });
  router.delete('/api/schedule/:id', (req, res) => {
    const phone = who(req, res);
    if (!phone) return;
    const i = events.findIndex((e) => e.id === req.params.id && e.host === phone);
    if (i < 0) return res.status(404).json({ error: 'not found' });
    events.splice(i, 1);
    save();
    res.json({ ok: true });
  });
  return router;
}

function remind(e, phase, io, onlinePhones) {
  const when = new Date(e.at).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
  const body = phase === '10min' ? `${e.hostName}'s call starts at ${when} (in 10 minutes)` : `${e.hostName}'s call is starting now`;
  for (const phone of [e.host, ...e.invitees.map((i) => i.phone)]) {
    const device = push.deviceForPhone(phone);
    if (device) push.notify(device, { messageType: 'scheduled-call', senderId: push.deviceForPhone(e.host) || '', senderName: e.hostName, payload: { id: e.id, phase, title: e.title, body } }).catch(() => undefined);
    for (const sid of onlinePhones.get(phone) || []) io.to(sid).emit('scheduled-reminder', { id: e.id, phase, title: e.title, at: e.at, hostName: e.hostName, host: e.host, media: e.media, invitees: e.invitees });
  }
}

function startScheduler(io, onlinePhones) {
  setInterval(() => {
    const now = Date.now();
    let dirty = false;
    for (const e of events) {
      if (!e.sent10 && now >= e.at - 10 * 60_000) { e.sent10 = true; dirty = true; if (now < e.at) remind(e, '10min', io, onlinePhones); }
      if (!e.sentStart && now >= e.at) { e.sentStart = true; dirty = true; if (now < e.at + 5 * 60_000) remind(e, 'start', io, onlinePhones); }
    }
    const before = events.length;
    events = events.filter((e) => e.at + KEEP_AFTER_MS > now);
    if (dirty || events.length !== before) save();
  }, 20_000).unref();
}

module.exports = { scheduleRouter, startScheduler };
