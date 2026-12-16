/**
 * "Owner" access for the VPS Host phone itself.
 *
 * The host app generates a random OWNER_KEY, hands it to this server as an environment variable and sends it in the
 * `X-Owner-Key` header when the phone's own management API (VPS Monitor / VPS Host screens) calls this server.
 * A request is trusted only if: the key matches, it arrives over loopback, and it did NOT come through the public tunnel
 * (Cloudflare adds cf-* / x-forwarded-for headers, which an outside caller cannot remove).
 * The key never leaves the phone, and without OWNER_KEY set (e.g. a normal PC run) this is always false.
 */
const crypto = require('crypto');

function isOwner(req) {
  const key = process.env.OWNER_KEY;
  const got = req.headers['x-owner-key'];
  if (!key || key.length < 32 || typeof got !== 'string' || got.length !== key.length) return false;
  if (req.headers['cf-connecting-ip'] || req.headers['cf-ray'] || req.headers['x-forwarded-for']) return false;
  const ra = (req.socket && req.socket.remoteAddress) || '';
  if (!/^(::1|127\.0\.0\.1|::ffff:127\.0\.0\.1)$/.test(ra)) return false;
  return crypto.timingSafeEqual(Buffer.from(got), Buffer.from(key));
}

module.exports = { isOwner };
