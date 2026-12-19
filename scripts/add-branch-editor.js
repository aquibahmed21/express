// Adds a writer who may only change one person's descendants (a "branch editor").
//   node scripts/add-branch-editor.js family/auth.json <family-id> "<label>" <PIN> <person-serial>
// Stop the server first (it keeps auth.json in memory), then start it again.
const fs = require('fs');
const crypto = require('crypto');
const [file, family, label, pin, serial] = process.argv.slice(2);
if (!file || !family || !label || !/^[0-9]{4,12}$/.test(pin || '') || !/^[1-9][0-9]*$/.test(serial || '')) {
  console.error('usage: node scripts/add-branch-editor.js <auth.json> <family-id> "<label>" <PIN 4-12 digits> <person serial>');
  process.exit(1);
}
const db = JSON.parse(fs.readFileSync(file, 'utf-8'));
const fam = db.families?.[family];
if (!fam) { console.error('no such family: ' + family); process.exit(1); }
const salt = crypto.randomBytes(16).toString('hex');
const hash = crypto.scryptSync(pin, Buffer.from(salt, 'hex'), 32).toString('hex');
for (const u of fam.users) {
  const h = crypto.scryptSync(pin, Buffer.from(u.salt, 'hex'), 32).toString('hex');
  if (h === u.hash) { console.error('that PIN is already used in this family'); process.exit(1); }
}
fam.users.push({ id: crypto.randomBytes(3).toString('hex'), label: label.slice(0, 40), role: 'writer', v: 1, salt, hash, branch: Number(serial) });
fs.writeFileSync(file, JSON.stringify(db, null, 2));
console.log(`added "${label}" to ${family}: writer limited to the branch of person #${serial}`);
