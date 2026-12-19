/**
 * Firebase Cloud Messaging (HTTP v1) sender for devices whose app is closed.
 *
 * No npm dependencies: a service-account JWT is signed with node:crypto, exchanged for an OAuth
 * access token, and used to call the FCM REST API. Only data messages are sent, so the Android
 * app decides how to show them (see MeshFirebaseService.java).
 *
 * Service account: FCM_SERVICE_ACCOUNT_FILE, or <DATA_DIR>/voip/fcm-service-account.json.
 * If the file is missing, pushes are skipped and a single warning is logged.
 *
 * Device tokens: registerToken() is called when a device joins its inbox (clientData.fcmToken).
 * Tokens are kept in <DATA_DIR>/voip/push-tokens.json and removed when FCM reports them unregistered.
 */
const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const path = require('path');
const { FAMILY_DIR } = require('./storage');

const VOIP_DIR = path.join(path.dirname(FAMILY_DIR), 'voip');
const KEY_FILE = process.env.FCM_SERVICE_ACCOUNT_FILE || path.join(VOIP_DIR, 'fcm-service-account.json');
const TOKENS_FILE = path.join(VOIP_DIR, 'push-tokens.json');
const SCOPE = 'https://www.googleapis.com/auth/firebase.messaging';
const DEDUPE_MS = 30_000;

let key = null;            // parsed service account
let keyLoaded = false;
let accessToken = { value: '', expiresAt: 0 };
const tokens = new Map();  // deviceId → { token, phone, updatedAt }
const recent = new Map();  // dedupe key → timestamp

function loadKey() {
  if (keyLoaded) return key;
  keyLoaded = true;
  try {
    const parsed = JSON.parse(fs.readFileSync(KEY_FILE, 'utf8'));
    if (parsed.client_email && parsed.private_key && parsed.project_id) key = parsed;
    else console.warn('[push] service account file is missing fields – pushes disabled');
  } catch {
    console.warn(`[push] no service account at ${KEY_FILE} – pushes disabled`);
  }
  return key;
}

function loadTokens() {
  try {
    for (const [deviceId, v] of Object.entries(JSON.parse(fs.readFileSync(TOKENS_FILE, 'utf8')))) tokens.set(deviceId, v);
  } catch { /* first run */ }
}
function saveTokens() {
  try {
    fs.mkdirSync(VOIP_DIR, { recursive: true });
    fs.writeFileSync(TOKENS_FILE, JSON.stringify(Object.fromEntries(tokens)), { mode: 0o600 });
  } catch (err) {
    console.warn('[push] could not save tokens:', err.message);
  }
}
loadTokens();

/** Called on join: remember this device's FCM token (and phone, for logging). */
function registerToken(deviceId, token, phone) {
  if (typeof deviceId !== 'string' || typeof token !== 'string' || !token) return;
  const prev = tokens.get(deviceId);
  if (prev?.token === token) return;
  tokens.set(deviceId, { token, phone: phone || '', updatedAt: Date.now() });
  saveTokens();
}

function base64url(input) {
  return Buffer.from(input).toString('base64url');
}

function request(options, body) {
  return new Promise((resolve, reject) => {
    const req = https.request(options, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('error', reject);
    req.setTimeout(15_000, () => req.destroy(new Error('timeout')));
    if (body) req.write(body);
    req.end();
  });
}

async function getAccessToken(k) {
  if (accessToken.value && Date.now() < accessToken.expiresAt - 60_000) return accessToken.value;
  const now = Math.floor(Date.now() / 1000);
  const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = base64url(JSON.stringify({ iss: k.client_email, scope: SCOPE, aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 }));
  const unsigned = `${header}.${claims}`;
  const signature = crypto.createSign('RSA-SHA256').update(unsigned).sign(k.private_key, 'base64url');
  const form = new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${unsigned}.${signature}` }).toString();
  const res = await request({
    hostname: 'oauth2.googleapis.com', path: '/token', method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(form) },
  }, form);
  const json = JSON.parse(res.body || '{}');
  if (res.status !== 200 || !json.access_token) throw new Error(`token exchange failed (${res.status})`);
  accessToken = { value: json.access_token, expiresAt: Date.now() + (json.expires_in || 3600) * 1000 };
  return accessToken.value;
}

/** Sends one data message. Returns false if the token is no longer valid (and forgets it). */
async function sendData(deviceId, data) {
  const k = loadKey();
  const entry = tokens.get(deviceId);
  if (!k || !entry) return false;
  const access = await getAccessToken(k);
  const body = JSON.stringify({
    message: {
      token: entry.token,
      data: Object.fromEntries(Object.entries(data).map(([key, v]) => [key, String(v ?? '')])),
      android: { priority: 'high', ttl: '60s' },
    },
  });
  const res = await request({
    hostname: 'fcm.googleapis.com', path: `/v1/projects/${k.project_id}/messages:send`, method: 'POST',
    headers: { Authorization: `Bearer ${access}`, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
  }, body);
  if (res.status === 200) {
    console.log(`[push] sent ${data.type} to ${deviceId.slice(0, 8)}`);
    return true;
  }
  if (res.body.includes('UNREGISTERED') || res.body.includes('INVALID_ARGUMENT')) {
    tokens.delete(deviceId);
    saveTokens();
    console.warn(`[push] token for ${deviceId.slice(0, 8)} is no longer valid – removed`);
    return false;
  }
  console.warn(`[push] FCM send failed (${res.status}): ${res.body.slice(0, 200)}`);
  return false;
}

/**
 * Maps an offline-addressed envelope to a push. Calls and live rings wake the phone with a ringing
 * notification; direct messages show a message notification. Everything else is not pushed.
 */
async function notify(deviceId, envelope) {
  // Resolves to what happened, so the caller can tell the sender the truth:
  // 'no-token' = this device never opened MeshCall with notifications on (cannot be woken),
  // 'sent' = FCM accepted the message, 'failed' = FCM rejected it, 'skipped' = nothing to send.
  if (!envelope) return 'skipped';
  if (!loadKey()) return 'skipped';
  if (!tokens.has(deviceId)) return 'no-token';
  const from = envelope.senderName || 'MeshCall';
  let data = null;
  if (envelope.messageType === 'call-invite') {
    const kind = envelope.payload?.callKind;
    const media = envelope.payload?.media || 'audio';
    const key = `${deviceId}:call:${envelope.callId || envelope.messageId}`;
    if (dedupe(key)) return 'sent';
    data = {
      type: 'call', tag: `call-${envelope.callId || envelope.messageId}`,
      title: kind === 'group' ? `${from} invited you to a group call` : `${from} is calling`,
      body: media === 'video' ? 'Video call' : 'Audio call',
      data: JSON.stringify({
        kind: 'incoming-call', action: 'open', callId: envelope.callId, callerId: envelope.senderId, callerName: from,
        callType: kind === 'group' ? 'group' : media, roomName: 'voip', at: Date.now(),
      }),
    };
  } else if (envelope.messageType === 'live-started' || (envelope.messageType === 'live-viewer-added' && envelope.payload?.ring)) {
    const key = `${deviceId}:live:${envelope.payload?.streamId || envelope.messageId}`;
    if (dedupe(key)) return 'sent';
    data = {
      type: 'live', tag: `live-${envelope.payload?.streamId || envelope.messageId}`,
      title: `${from} is live`, body: envelope.payload?.title || 'Live stream',
      data: JSON.stringify({
        kind: 'incoming-call', action: 'open', callId: envelope.payload?.streamId, callerId: envelope.senderId, callerName: from,
        callType: 'live', roomName: 'voip', at: Date.now(),
      }),
    };
  } else if (envelope.messageType === 'direct-message') {
    const text = String(envelope.payload?.text || '').replace(/\s+/g, ' ').trim();
    data = {
      type: 'message', tag: `dm-${envelope.senderId}`,
      title: from, body: text.length > 120 ? `${text.slice(0, 117)}…` : text || 'New message',
      data: JSON.stringify({
        kind: 'chat-message', senderId: envelope.senderId, senderName: from, roomId: 'voip', roomName: 'voip',
        timestamp: envelope.timestamp || Date.now(), text,
      }),
    };
  }
  else if (envelope.messageType === 'scheduled-call') {
    const pl = envelope.payload || {};
    data = {
      type: 'message', tag: `sched-${pl.id}-${pl.phase}`,
      title: pl.title || 'Scheduled call', body: pl.body || '',
      data: JSON.stringify({ kind: 'chat-message', senderId: envelope.senderId, senderName: from, roomId: 'voip', roomName: 'voip', timestamp: Date.now(), text: pl.body || '' }),
    };
  }
  if (!data) return 'skipped';
  try {
    return (await sendData(deviceId, data)) ? 'sent' : (tokens.has(deviceId) ? 'failed' : 'no-token');
  } catch (err) {
    console.warn('[push] send error:', err.message);
    return 'failed';
  }
}

function dedupe(key) {
  const now = Date.now();
  for (const [k, t] of recent) if (now - t > DEDUPE_MS) recent.delete(k);
  if (recent.has(key)) return true;
  recent.set(key, now);
  return false;
}

/** phone → most recent device that joined with it. Written on every join, so builds without push count too. */
const PHONES_FILE = path.join(VOIP_DIR, 'phone-devices.json');
const phoneDevices = new Map();
try {
  for (const [phone, v] of Object.entries(JSON.parse(fs.readFileSync(PHONES_FILE, 'utf8')))) phoneDevices.set(phone, v);
} catch { /* first run */ }

function seeDevice(phone, deviceId) {
  if (!phone || typeof deviceId !== 'string' || !deviceId) return;
  const prev = phoneDevices.get(phone);
  if (prev?.deviceId === deviceId && Date.now() - prev.updatedAt < 60_000) return;
  phoneDevices.set(phone, { deviceId, updatedAt: Date.now() });
  try {
    fs.mkdirSync(VOIP_DIR, { recursive: true });
    fs.writeFileSync(PHONES_FILE, JSON.stringify(Object.fromEntries(phoneDevices)), { mode: 0o600 });
  } catch (err) {
    console.warn('[push] could not save phone devices:', err.message);
  }
}

/** Most recently seen device for a phone number, or null. */
function deviceForPhone(phone) {
  return phoneDevices.get(phone)?.deviceId ?? null;
}

module.exports = { registerToken, notify, seeDevice, deviceForPhone, hasToken: (id) => tokens.has(id) };
