/** What a save changed, person by person, and who may read it. Pure functions. */
const { indexTree, list } = require('./privacy');

const SKIP = ['serial', 'spouses', 'children', '_scope'];
const MAX_CHANGES = 100;
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/** @returns [{ name, field?, from?, to?, what? }] */
function changesBetween(before, after) {
  const a = indexTree(before), b = indexTree(after), out = [];
  const nameOf = (map, serial) => map.get(Number(serial))?.person.name || '#' + serial;
  // values people can read: other people by name, pictures and links only as "changed"
  const shown = (field, v, map) => (v == null ? '' : field === 'coParent' ? nameOf(map, v) : typeof v === 'object' ? JSON.stringify(v) : String(v)).slice(0, 120);
  for (const [serial, { person }] of b) {
    const old = a.get(serial)?.person;
    if (!old) { out.push({ name: nameOf(b, serial), what: 'Added' }); continue; }
    for (const field of new Set([...Object.keys(old), ...Object.keys(person)])) {
      if (SKIP.includes(field) || same(old[field], person[field])) continue;
      const name = nameOf(b, serial);
      if (['image', 'photos', 'links'].includes(field)) out.push({ name, field });
      else out.push({ name, field, from: shown(field, old[field], a), to: shown(field, person[field], b) });
    }
  }
  for (const serial of a.keys()) if (!b.has(serial)) out.push({ name: nameOf(a, serial), what: 'Removed' });
  for (const field of ['familyName', 'tagline']) {
    if (!same(before?.[field], after?.[field])) out.push({ name: 'Family', field, from: String(before?.[field] ?? ''), to: String(after?.[field] ?? '') });
  }
  if (!same(before?.settings, after?.settings)) out.push({ name: 'Family', field: 'settings' });
  const events = new Map(list(before?.events).map((e) => [e.id, e]));
  for (const e of list(after?.events)) {
    const old = events.get(e.id);
    events.delete(e.id);
    if (!same(old, e)) out.push({ name: String(e.title || 'Event'), what: old ? 'Event changed' : 'Event added' });
  }
  for (const e of events.values()) out.push({ name: String(e.title || 'Event'), what: 'Event removed' });
  return out.slice(0, MAX_CHANGES);
}

/**
 * root sees every entry; an admin their own and the writers'; a writer only their own; readers and
 * visitors none.
 */
function maySee(entry, who) {
  if (who?.role === 'root') return true;
  if (who?.role !== 'admin' && who?.role !== 'writer') return false;
  // entries saved before the account id was kept are matched by name and role
  const own = entry.userId !== undefined ? entry.userId === who.userId : entry.by === who.label && entry.role === who.role;
  return own || (who.role === 'admin' && entry.role === 'writer');
}

module.exports = { changesBetween, maySee };
