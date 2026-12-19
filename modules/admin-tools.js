/**
 * Admin-only tools: GET /api/admin/health (host status for the admin screen) and
 * GET /api/admin/backup (a tar of everything that must survive, streamed; pulled nightly by a PC script).
 * The backup holds password hashes and private chats, so it is root/owner only.
 */
const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const express = require('express');
const { FAMILY_DIR } = require('./storage');
const { guardAdmin, userCount } = require('./users');

const DATA_DIR = path.dirname(FAMILY_DIR);

async function dirStats(dir, skip = () => false) {
  let files = 0, bytes = 0;
  const walk = async (d) => {
    let list = [];
    try { list = await fsp.readdir(d, { withFileTypes: true }); } catch { return; }
    for (const e of list) {
      const p = path.join(d, e.name);
      if (skip(p)) continue;
      if (e.isDirectory()) await walk(p);
      else if (e.isFile()) { try { bytes += (await fsp.stat(p)).size; files++; } catch { /* gone */ } }
    }
  };
  await walk(dir);
  return { files, bytes };
}

/** Minimal ustar writer: no dependency, works on the Android Node. */
function tarHeader(name, size, mtime) {
  const buf = Buffer.alloc(512);
  let prefix = '';
  if (Buffer.byteLength(name) > 100) {
    const cut = name.lastIndexOf('/', 155);
    if (cut > 0 && Buffer.byteLength(name.slice(cut + 1)) <= 100) { prefix = name.slice(0, cut); name = name.slice(cut + 1); }
    else name = name.slice(-100);
  }
  const oct = (n, len) => n.toString(8).padStart(len - 1, '0') + '\0';
  buf.write(name, 0, 100);
  buf.write(oct(0o600, 8), 100);
  buf.write(oct(0, 8), 108);
  buf.write(oct(0, 8), 116);
  buf.write(oct(size, 12), 124);
  buf.write(oct(Math.floor(mtime / 1000), 12), 136);
  buf.write('        ', 148);
  buf.write('0', 156);
  buf.write('ustar\0', 257);
  buf.write('00', 263);
  buf.write(prefix, 345, 155);
  let sum = 0;
  for (const b of buf) sum += b;
  buf.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  return buf;
}

async function* walkFiles(root, rel, skip) {
  let list = [];
  try { list = await fsp.readdir(root, { withFileTypes: true }); } catch { return; }
  for (const e of list) {
    const p = path.join(root, e.name);
    const r = `${rel}/${e.name}`;
    if (skip(p)) continue;
    if (e.isDirectory()) yield* walkFiles(p, r, skip);
    else if (e.isFile() && !/\.(part|tmp)$/.test(e.name)) yield [p, r];
  }
}

function adminToolsRouter(onlinePhones) {
  const router = express.Router();
  const filesDirs = [path.join(DATA_DIR, 'voip', 'files'), path.join(FAMILY_DIR, 'files')];
  const isFiles = (p) => filesDirs.some((d) => p === d || p.startsWith(d + path.sep));

  router.get('/api/admin/health', guardAdmin, async (req, res) => {
    try {
      const [history, files, data] = await Promise.all([
        dirStats(path.join(DATA_DIR, 'voip', 'history')),
        dirStats(path.join(DATA_DIR, 'voip', 'files')),
        dirStats(DATA_DIR, isFiles),
      ]);
      let disk = null;
      try { const s = fs.statfsSync(DATA_DIR); disk = { freeBytes: s.bavail * s.bsize, totalBytes: s.blocks * s.bsize }; } catch { /* old Node */ }
      const m = process.memoryUsage();
      res.json({
        time: Date.now(), uptimeSec: Math.round(process.uptime()), node: process.version,
        memory: { rss: m.rss, heapUsed: m.heapUsed },
        users: userCount(), onlineAccounts: onlinePhones.size, onlineConnections: [...onlinePhones.values()].reduce((n, s) => n + s.size, 0),
        history, uploads: files, dataWithoutUploads: data, disk,
      });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  router.get('/api/admin/backup', guardAdmin, async (req, res) => {
    if (req.adminRole !== 'root') return res.status(403).json({ error: 'root only' });
    const withFiles = req.query.files === '1';
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    res.setHeader('Content-Type', 'application/x-tar');
    res.setHeader('Content-Disposition', `attachment; filename="meshcall-backup-${stamp}.tar"`);
    const skip = withFiles ? () => false : isFiles;
    const roots = [[path.join(DATA_DIR, 'voip'), 'voip'], [FAMILY_DIR, 'family'], [path.join(DATA_DIR, 'expense'), 'expense']];
    const write = (chunk) => (res.write(chunk) ? null : new Promise((r) => res.once('drain', r)));
    let aborted = false;
    req.on('close', () => { aborted = true; });
    try {
      for (const [root, rel] of roots) {
        for await (const [p, r] of walkFiles(root, rel, skip)) {
          if (aborted) return;
          let st;
          try { st = await fsp.stat(p); } catch { continue; }
          // The size in the header must match what is sent, even if the file grows meanwhile.
          await write(tarHeader(r, st.size, st.mtimeMs));
          let sent = 0;
          for await (const chunk of fs.createReadStream(p, { start: 0, end: Math.max(0, st.size - 1) })) {
            if (!st.size) break;
            sent += chunk.length;
            await write(chunk);
          }
          if (st.size && sent < st.size) await write(Buffer.alloc(st.size - sent));
          const pad = (512 - (st.size % 512)) % 512;
          if (pad) await write(Buffer.alloc(pad));
        }
      }
      await write(Buffer.alloc(1024));
      res.end();
    } catch (err) {
      console.warn('[backup] failed:', err.message);
      res.destroy(err);
    }
  });
  return router;
}

module.exports = { adminToolsRouter };
