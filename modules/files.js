/**
 * Chunked file store: Socket.IO protocol (namespace path /files-io) plus an HTTP route
 * GET /files/:id (Range, ?t thumbnail, ?download) used when a client has storage turned off.
 *
 * Message rules are documented in meshcall: src/files/protocol.ts (both ends must agree).
 *
 * Each project has its own files folder:
 *   family  ->  <FAMILY_DIR>/files          (e.g. /sdcard/VpsHost/family/files)
 *   voip    ->  <DATA_DIR>/voip/files       (DATA_DIR = parent of FAMILY_DIR, like users.db)
 * The client names the project in the handshake (auth.project) or in the HTTP query (?project=).
 * Unknown projects are refused, so nothing is written outside these folders.
 *
 * Layout inside a project folder:
 *   <id>            the complete, hash-verified file
 *   <id>.part       bytes received so far (never served)
 *   <id>.meta.json  metadata
 *   <id>.thumb      optional thumbnail
 * <id> is "<sha256 hex>_<size>". Anything else is rejected before it touches the disk.
 */
const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const crypto = require('crypto');
const { FAMILY_DIR } = require('./storage');
const auth = require('./auth');
const { canSeePicture } = require('./family');

const DATA_DIR = path.dirname(FAMILY_DIR);
/** project name -> files folder. Add a project here to give it its own folder. */
const PROJECT_DIRS = {
  family: path.join(FAMILY_DIR, 'files'),
  voip: path.join(DATA_DIR, 'voip', 'files'),
};
const projectDir = (project) => (typeof project === 'string' && Object.prototype.hasOwnProperty.call(PROJECT_DIRS, project) ? PROJECT_DIRS[project] : null);

/**
 * Who may use a project's files. voip uses the MeshCall account token. family uses the family login
 * token (auth.js): viewers may download, writers/admins/root may also upload. Returns
 * { canUpload } or null when the token is not accepted.
 */
function authorize(project, token, verifyToken) {
  if (project === 'family') {
    // No token at all = a visitor: may look at pictures, never upload. A bad token is still refused.
    if (!token) return { canUpload: false };
    const a = auth.readToken(token);
    return a ? { canUpload: auth.RANK[a.role] >= auth.RANK.writer } : null;
  }
  return verifyToken(token) ? { canUpload: true } : null;
}

const MAX_FILE_BYTES = Number(process.env.FILES_MAX_BYTES) || 512 * 1024 * 1024;
const MAX_THUMB_BYTES = 1024 * 1024;
const MAX_CHUNK_BYTES = 1024 * 1024;
const ID_RE = /^[0-9a-f]{64}_\d+$/;

const isId = (id) => typeof id === 'string' && ID_RE.test(id) && Number(id.split('_')[1]) <= MAX_FILE_BYTES;
const paths = (dir, id) => ({
  final: path.join(dir, id),
  part: path.join(dir, `${id}.part`),
  meta: path.join(dir, `${id}.meta.json`),
  thumb: path.join(dir, `${id}.thumb`),
});
const exists = (p) => fsp.access(p).then(() => true, () => false);

/** Serialise work per project and id, so two sockets uploading the same file cannot interleave writes. */
const locks = new Map();
function withLock(key, fn) {
  const prev = locks.get(key) || Promise.resolve();
  const job = prev.then(fn, fn);
  const settled = job.catch(() => undefined);
  locks.set(key, settled);
  settled.then(() => {
    if (locks.get(key) === settled) locks.delete(key);
  });
  return job;
}

async function readMeta(dir, id, fallback = true) {
  try {
    return JSON.parse(await fsp.readFile(paths(dir, id).meta, 'utf8'));
  } catch {
    if (!fallback) return null;
    return { id, name: id, mime: 'application/octet-stream', size: Number(id.split('_')[1]) };
  }
}

function sanitizeMeta(id, raw) {
  const size = Number(id.split('_')[1]);
  if (!raw || typeof raw !== 'object') return null;
  const name = String(raw.name ?? '').replace(/[\u0000-\u001f\u007f<>:"/\\|?*]/g, '').replace(/\s+/g, ' ').trim().slice(0, 200) || 'file';
  const mime = String(raw.mime ?? '').slice(0, 200) || 'application/octet-stream';
  const meta = { id, name, mime, size };
  for (const k of ['originalSize', 'lastModified', 'duration']) {
    if (typeof raw[k] === 'number' && Number.isFinite(raw[k])) meta[k] = raw[k];
  }
  return meta;
}

async function hashFile(file) {
  const hash = crypto.createHash('sha256');
  await new Promise((resolve, reject) => {
    fs.createReadStream(file)
      .on('data', (d) => hash.update(d))
      .on('end', resolve)
      .on('error', reject);
  });
  return hash.digest('hex');
}

function toBuffer(data) {
  if (Buffer.isBuffer(data)) return data;
  if (data instanceof ArrayBuffer) return Buffer.from(data);
  if (ArrayBuffer.isView(data)) return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  return null;
}

/** Upload handling for one message. Returns the reply message, or null for no reply. */
async function handleUpload(dir, msg) {
  const { type, id } = msg;
  await fsp.mkdir(dir, { recursive: true });
  const p = paths(dir, id);
  const size = Number(id.split('_')[1]);

  if (type === 'UPLOAD_FULL') {
    if (await exists(p.final)) return { type: 'UPLOAD_FINISHED', id };
    const part = await fsp.stat(p.part).catch(() => null);
    return { type: 'UPLOAD_CHUNK', id, offset: part ? part.size : 0 };
  }

  if (type === 'UPLOAD_METADATA') {
    const meta = sanitizeMeta(id, msg.meta);
    if (!meta) return { type: 'UNAVAILABLE', id, reason: 'bad-request' };
    await fsp.writeFile(p.meta, JSON.stringify(meta));
    return null;
  }

  if (type === 'UPLOAD_THUMBNAIL') {
    const data = toBuffer(msg.data);
    if (!data || data.length === 0 || data.length > MAX_THUMB_BYTES) return { type: 'UNAVAILABLE', id, reason: 'bad-request' };
    await fsp.writeFile(p.thumb, data);
    return null;
  }

  if (type === 'UPLOAD_CHUNK') {
    const data = toBuffer(msg.data);
    const offset = Number(msg.offset);
    if (!data || data.length === 0 || data.length > MAX_CHUNK_BYTES || !Number.isInteger(offset)) {
      return { type: 'UNAVAILABLE', id, reason: 'bad-request' };
    }
    const part = await fsp.stat(p.part).catch(() => null);
    const have = part ? part.size : 0;
    // Accept only the byte the server expects next. Anything else is answered with the right offset.
    if (offset === have && have + data.length <= size) {
      await fsp.appendFile(p.part, data);
      return { type: 'UPLOAD_CHUNK', id, offset: have + data.length };
    }
    return { type: 'UPLOAD_CHUNK', id, offset: have };
  }

  if (type === 'UPLOAD_FINISHED') {
    if (await exists(p.final)) return { type: 'UPLOAD_FINISHED', id };
    const part = await fsp.stat(p.part).catch(() => null);
    if (!part || part.size !== size) return { type: 'UNAVAILABLE', id, reason: 'bad-request' };
    const digest = await hashFile(p.part);
    if (`${digest}_${size}` !== id) {
      await fsp.rm(p.part, { force: true });
      return { type: 'UNAVAILABLE', id, reason: 'hash-mismatch' };
    }
    await fsp.rename(p.part, p.final);
    return { type: 'UPLOAD_FINISHED', id };
  }

  return { type: 'UNAVAILABLE', id, reason: 'bad-request' };
}

async function handleDownload(dir, msg) {
  const { type, id } = msg;
  const p = paths(dir, id);

  if (type === 'DOWNLOAD_METADATA') {
    if (!(await exists(p.final))) return { type: 'UNAVAILABLE', id, reason: 'not-found' };
    return { type: 'DOWNLOAD_METADATA', id, meta: await readMeta(dir, id) };
  }

  if (type === 'DOWNLOAD_CHUNK') {
    if (!(await exists(p.final))) return { type: 'UNAVAILABLE', id, reason: 'not-found' };
    const size = Number(id.split('_')[1]);
    const offset = Number(msg.offset);
    const want = Math.min(Math.max(1, Number(msg.chunkSize) || 256 * 1024), MAX_CHUNK_BYTES);
    if (!Number.isInteger(offset) || offset < 0) return { type: 'UNAVAILABLE', id, reason: 'bad-request' };
    if (offset >= size) return { type: 'DOWNLOAD_FINISHED', id };
    const len = Math.min(want, size - offset);
    const fh = await fsp.open(p.final, 'r');
    try {
      const buf = Buffer.alloc(len);
      const { bytesRead } = await fh.read(buf, 0, len, offset);
      return { type: 'DOWNLOAD_CHUNK', id, offset, data: buf.subarray(0, bytesRead) };
    } finally {
      await fh.close();
    }
  }

  if (type === 'DOWNLOAD_THUMBNAIL') {
    if (!(await exists(p.thumb))) return { type: 'UNAVAILABLE', id, reason: 'not-found' };
    return { type: 'DOWNLOAD_THUMBNAIL', id, data: await fsp.readFile(p.thumb) };
  }

  return { type: 'UNAVAILABLE', id, reason: 'bad-request' };
}

const UPLOAD_TYPES = new Set(['UPLOAD_FULL', 'UPLOAD_METADATA', 'UPLOAD_THUMBNAIL', 'UPLOAD_CHUNK', 'UPLOAD_FINISHED']);
const DOWNLOAD_TYPES = new Set(['DOWNLOAD_METADATA', 'DOWNLOAD_CHUNK', 'DOWNLOAD_THUMBNAIL']);

/**
 * Route one client message inside a project folder. Replies echo the request's `rid` so the client
 * can pair a reply with its request when several are in flight. Work for one id runs one at a time.
 */
function processMessage(project, msg) {
  const dir = projectDir(project);
  if (!dir) return Promise.resolve({ type: 'UNAVAILABLE', id: msg && msg.id, reason: 'bad-request', rid: msg && msg.rid });
  return dispatchMessage(dir, msg).then((reply) => (reply && msg && msg.rid !== undefined ? { ...reply, rid: msg.rid } : reply));
}

function dispatchMessage(dir, msg) {
  if (!msg || typeof msg !== 'object' || !isId(msg.id)) return Promise.resolve({ type: 'UNAVAILABLE', id: msg && msg.id, reason: 'bad-request' });
  const run = UPLOAD_TYPES.has(msg.type) ? handleUpload : DOWNLOAD_TYPES.has(msg.type) ? handleDownload : null;
  if (!run) return Promise.resolve({ type: 'UNAVAILABLE', id: msg.id, reason: 'bad-request' });
  return withLock(`${dir}|${msg.id}`, () => run(dir, msg)).catch((e) => {
    console.error('files:', msg.type, e.message);
    return { type: 'UNAVAILABLE', id: msg.id, reason: 'bad-request' };
  });
}

/** Partial uploads nobody finished are removed after PART_TTL_MS, so abandoned files do not fill the disk. */
const PART_TTL_MS = 3 * 24 * 60 * 60 * 1000;
async function sweepStaleParts() {
  for (const dir of Object.values(PROJECT_DIRS)) {
    try {
      for (const name of await fsp.readdir(dir)) {
        if (!name.endsWith('.part')) continue;
        const st = await fsp.stat(path.join(dir, name)).catch(() => null);
        if (st && Date.now() - st.mtimeMs > PART_TTL_MS) await fsp.rm(path.join(dir, name), { force: true });
      }
    } catch {
      /* folder not created yet */
    }
  }
}

/**
 * Attach the files protocol to the HTTP server. Uses its own Socket.IO path so it does not
 * share the signaling server's connection handling.
 */
function setupFiles(httpServer, verifyToken) {
  sweepStaleParts();
  setInterval(sweepStaleParts, 6 * 60 * 60 * 1000).unref();
  const { Server } = require('socket.io');
  const io = new Server(httpServer, {
    path: '/files-io',
    cors: { origin: '*', methods: ['GET', 'POST'] },
    maxHttpBufferSize: 2 * 1024 * 1024,
  });
  io.use((socket, next) => {
    const project = socket.handshake.auth?.project;
    if (!projectDir(project)) return next(new Error('unknown project'));
    const who = authorize(project, socket.handshake.auth?.token, verifyToken);
    if (!who) return next(new Error('unauthorized'));
    socket.data.project = project;
    socket.data.canUpload = who.canUpload;
    socket.data.token = socket.handshake.auth?.token || null;
    next();
  });
  io.on('connection', (socket) => {
    socket.on('files:msg', async (msg, ack) => {
      if (!socket.data.canUpload && msg && UPLOAD_TYPES.has(msg.type)) {
        socket.emit('files:msg', { type: 'UNAVAILABLE', id: msg.id, reason: 'forbidden', rid: msg.rid });
        if (typeof ack === 'function') ack(true);
        return;
      }
      if (socket.data.project === 'family' && msg && DOWNLOAD_TYPES.has(msg.type) && !(await canSeePicture(socket.data.token, msg.id))) {
        socket.emit('files:msg', { type: 'UNAVAILABLE', id: msg.id, reason: 'not-found', rid: msg.rid });
        if (typeof ack === 'function') ack(true);
        return;
      }
      const reply = await processMessage(socket.data.project, msg);
      if (reply) socket.emit('files:msg', reply);
      if (typeof ack === 'function') ack(true);
    });
  });
}

/** Mirror of src/files/pure.ts parseRange, for the HTTP route. */
function parseRange(header, size) {
  if (!header || !header.startsWith('bytes=') || header.includes(',')) return null;
  const m = /^bytes=(\d*)-(\d*)$/.exec(header.trim());
  if (!m || (m[1] === '' && m[2] === '')) return null;
  if (size <= 0) return 'unsatisfiable';
  if (m[1] === '') {
    const n = Number(m[2]);
    if (n === 0) return 'unsatisfiable';
    return { start: Math.max(0, size - n), end: size - 1 };
  }
  const start = Number(m[1]);
  if (start >= size) return 'unsatisfiable';
  const end = m[2] === '' ? size - 1 : Math.min(Number(m[2]), size - 1);
  if (end < start) return 'unsatisfiable';
  return { start, end };
}

/**
 * HTTP route for storage-off clients: GET /files/:id?project=..., Range, ?t (thumbnail), ?download.
 * Auth: Bearer token, or ?token= for <img>/<video> URLs that cannot send headers.
 */
function filesHttpRouter(verifyToken) {
  const express = require('express');
  const router = express.Router();
  router.get('/files/:id', async (req, res) => {
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '') || req.query.token;
    const dir = projectDir(req.query.project);
    if (!dir) return res.status(400).json({ error: 'unknown project' });
    if (!authorize(req.query.project, token, verifyToken)) return res.status(401).json({ error: 'unauthorized' });
    const id = req.params.id;
    if (!isId(id)) return res.status(400).json({ error: 'bad id' });
    if (req.query.project === 'family' && !(await canSeePicture(token || null, id))) return res.status(404).json({ error: 'not found' });
    const p = paths(dir, id);
    const thumb = 't' in req.query;
    const file = thumb ? p.thumb : p.final;
    const st = await fsp.stat(file).catch(() => null);
    if (!st) return res.status(404).json({ error: 'not found' });
    const meta = await readMeta(dir, id);
    let thumbType = 'image/jpeg';
    if (thumb) {
      const head = Buffer.alloc(6);
      const fh = await fsp.open(file, 'r');
      try { await fh.read(head, 0, 6, 0); } finally { await fh.close(); }
      if (/^GIF8[79]a$/.test(head.toString('ascii'))) thumbType = 'image/gif';
    }
    res.setHeader('Content-Type', thumb ? thumbType : meta.mime);
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('Cache-Control', 'private, max-age=86400');
    if ('download' in req.query) {
      res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(meta.name)}`);
    }
    const range = thumb ? null : parseRange(req.headers.range, st.size);
    if (range === 'unsatisfiable') {
      res.setHeader('Content-Range', `bytes */${st.size}`);
      return res.status(416).end();
    }
    if (range) {
      res.status(206);
      res.setHeader('Content-Range', `bytes ${range.start}-${range.end}/${st.size}`);
      res.setHeader('Content-Length', String(range.end - range.start + 1));
      return fs.createReadStream(file, { start: range.start, end: range.end }).pipe(res);
    }
    res.setHeader('Content-Length', String(st.size));
    fs.createReadStream(file).pipe(res);
  });
  return router;
}

module.exports = { setupFiles, filesHttpRouter, PROJECT_DIRS, MAX_FILE_BYTES, processMessage, parseRange };
