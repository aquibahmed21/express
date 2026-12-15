/**
 * Store-and-forward for chat messages.
 *
 * A chat message published to an inbox room with no socket (the device is offline) would otherwise be
 * lost: the server only relays live. It is kept here and handed over when that device joins its inbox,
 * so the receiver gets it (and can download the attached file from the server) even if the sender has
 * gone offline in the meantime.
 *
 * Saved to <DATA_DIR>/voip/outbox.json, so a server restart does not lose undelivered messages.
 * Only chat traffic is kept: calls and typing indicators are useless once stale.
 */
const fs = require('fs');
const path = require('path');
const { FAMILY_DIR } = require('./storage');

const FILE = path.join(path.dirname(FAMILY_DIR), 'voip', 'outbox.json');
const STORED_TYPES = new Set(['direct-message', 'direct-message-ack', 'dm-edit', 'dm-delete', 'dm-react', 'dm-read']);
const MAX_PER_INBOX = 500;
const MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_ENVELOPE_BYTES = 64 * 1024;

/** inbox room -> [{ data, id, timestamp, clientId }] in arrival order */
const boxes = load();
let saveTimer = null;

function load() {
  try {
    const raw = JSON.parse(fs.readFileSync(FILE, 'utf8'));
    return new Map(Object.entries(raw).filter(([, list]) => Array.isArray(list)));
  } catch {
    return new Map();
  }
}

/** Write at most twice a second; write to a temp file first so a crash never leaves half a file. */
function save() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    const tmp = `${FILE}.tmp`;
    try {
      fs.mkdirSync(path.dirname(FILE), { recursive: true });
      fs.writeFileSync(tmp, JSON.stringify(Object.fromEntries(boxes)));
      fs.renameSync(tmp, FILE);
    } catch (err) {
      console.warn('[outbox] save failed:', err.message);
    }
  }, 500);
}

const fresh = (list) => {
  const cutoff = Date.now() - MAX_AGE_MS;
  return list.filter((e) => e && e.timestamp >= cutoff);
};

/** Keep a message for an offline inbox. Returns true when it was stored. */
function keep(room, envelope) {
  const msg = envelope && envelope.data;
  if (!msg || !STORED_TYPES.has(msg.messageType)) return false;
  if (JSON.stringify(envelope).length > MAX_ENVELOPE_BYTES) return false;
  const list = fresh(boxes.get(room) || []);
  // A sender retrying the same message replaces the earlier copy instead of piling up duplicates.
  const dup = list.findIndex((e) => e.data.messageId === msg.messageId && e.data.messageType === msg.messageType);
  if (dup >= 0) list.splice(dup, 1);
  list.push(envelope);
  while (list.length > MAX_PER_INBOX) list.shift();
  boxes.set(room, list);
  save();
  return true;
}

/** Remove and return everything waiting for an inbox (oldest first). */
function take(room) {
  const list = boxes.get(room);
  if (!list) return [];
  boxes.delete(room);
  save();
  return fresh(list);
}

module.exports = { keep, take, STORED_TYPES };
