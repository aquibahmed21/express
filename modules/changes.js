/**
 * Nobody sends a whole tree to save an edit. They send what changed, with what it was before (`was`), and
 * this merges it into the tree as it is now:
 *   - changes to different people or different fields all go in;
 *   - a change to something somebody else changed meanwhile is not applied, it comes back as a conflict;
 *   - writers are held to their own family, and removing anything only makes a request.
 */
const { indexTree, scopeOf, walk, list } = require('./privacy');

const LINK_TYPES = ['spouse', 'sibling', 'cousin'];
const GUARDED = ['serial', 'spouses', 'children', 'links'];
const DOC_KEYS = ['familyName', 'tagline', 'settings'];
const UNSAFE = ['__proto__', 'constructor', 'prototype'];
const MAX_OPS = 500;

const refuse = (msg, status = 403) => Object.assign(new Error(msg), { status });
const plain = (o) => !!o && typeof o === 'object' && !Array.isArray(o);

/** Same value whatever the key order. */
const canon = (v) => JSON.stringify(v, (_k, x) => (plain(x) ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, x[k]])) : x));
const same = (a, b) => canon(a) === canon(b);
const has = (o, k) => plain(o) && Object.prototype.hasOwnProperty.call(o, k);

/** Everything about a branch, to tell whether it changed since somebody looked at it. */
function snapshot(person) {
  const out = [];
  walk({ rootPerson: person }, (p) => { const { spouses, children, ...own } = p; out.push(own); });
  return out.sort((a, b) => a.serial - b.serial);
}

/**
 * Sets or removes obj[key] when nobody else changed it since `was` was read.
 * @returns false when it is a conflict (and nothing was touched).
 */
function merge(obj, key, op) {
  const mine = has(op.set, key);
  const current = obj[key];
  if (key === 'photos') {
    // two people adding pictures both keep theirs
    const before = list0(op.was?.[key]), after = mine ? list0(op.set[key]) : [];
    const next = [...list0(current).filter((x) => !before.includes(x) || after.includes(x))];
    for (const x of after) if (!before.includes(x) && !next.includes(x)) next.push(x);
    if (next.length) obj[key] = next; else delete obj[key];
    return true;
  }
  const already = mine ? same(current, op.set[key]) : current === undefined;
  if (already) return true;
  if (!same(current, has(op.was, key) ? op.was[key] : undefined)) return false;
  if (mine) obj[key] = op.set[key]; else delete obj[key];
  return true;
}
/** A person's details are text (pictures a list of ids): anything else would break every page that draws it. */
const fits = (key, v) => v == null || key === 'links' || (key === 'coParent' ? Number.isFinite(Number(v))
  : key === 'photos' ? Array.isArray(v) && v.every((x) => typeof x === 'string')
    : typeof v === 'string' && v.length <= 5000);
const list0 = (v) => (Array.isArray(v) ? v : []);

/**
 * @returns { doc, requests, ids: { tmpSerial: realSerial }, conflicts: [{ i, kind, serial?, field? }] }
 * A change that is not allowed throws, and nothing of the batch is kept.
 */
function applyOps(source, ops, who) {
  if (!Array.isArray(ops) || ops.length > MAX_OPS || !ops.every(plain)) throw refuse('bad changes', 400);
  const writer = who.role === 'writer';
  const doc = JSON.parse(JSON.stringify(source));
  const scope = writer ? scopeOf(doc, who.person) : null;
  if (writer && !scope.size) throw refuse('ask your admin to link you to a person');
  let index = indexTree(doc);
  let next = Math.max(0, ...index.keys());
  const ids = {};
  const requests = [];
  const conflicts = [];
  const lost = new Set();     // temporary serials of people who could not be added

  const real = (serial) => ids[serial] ?? Number(serial);
  const exists = (serial) => index.has(real(serial));
  const visible = (serial) => { const at = index.get(real(serial)); return at && !(writer && at.person.mark === 'private') ? at : null; };
  const mine = (serial) => {
    const at = visible(serial);
    if (!at || (writer && !scope.has(real(serial)))) throw refuse('you can only change your own family');
    return at.person;
  };
  const conflict = (i, kind, extra = {}) => conflicts.push({ i, kind, ...extra });

  // Adds first: later changes may point at the people they create.
  const fresh = [];
  const create = (input, depth) => {
    if (!plain(input) || depth > 20) throw refuse('bad changes', 400);
    const node = { ...input };
    for (const k of [...GUARDED, ...(writer ? ['mark'] : [])]) delete node[k];
    if (!Object.entries(node).every(([k, v]) => fits(k, v))) throw refuse('bad changes', 400);
    node.serial = ++next;
    if (input.serial != null) ids[input.serial] = node.serial;
    if (input.links) node.links = list(input.links);
    node.spouses = list(input.spouses).map((x) => create(x, depth + 1));
    node.children = list(input.children).map((x) => create(x, depth + 1));
    fresh.push(node);
    return node;
  };
  ops.forEach((op, i) => {
    if (op.op !== 'add') return;
    if (!['spouse', 'child'].includes(op.rel)) throw refuse('bad changes', 400);
    if (!exists(op.parent)) {
      walk({ rootPerson: op.person }, (p) => lost.add(Number(p.serial)));
      return void conflict(i, 'gone', { serial: Number(op.parent) });
    }
    const parent = mine(op.parent);
    const key = op.rel === 'spouse' ? 'spouses' : 'children';
    parent[key] = [...list(parent[key]), create(op.person, 0)];
  });
  for (const node of fresh) {
    index.set(node.serial, { person: node });
    scope?.add(node.serial);
  }
  const checkParent = (p) => {
    if (p.coParent == null) return;
    const to = real(p.coParent);
    if (!visible(to)) throw refuse('that person was not found', 400);
    p.coParent = to;
  };
  fresh.forEach((p) => {
    checkParent(p);
    if (p.links) p.links = p.links.filter((l) => LINK_TYPES.includes(l.type) && visible(l.serial)).map((l) => ({ type: l.type, serial: real(l.serial) }));
  });

  ops.forEach((op, i) => {
    if (op.op === 'add') return;
    if (op.op === 'edit') {
      if (lost.has(Number(op.serial))) return;
      if (!exists(op.serial)) return void conflict(i, 'gone', { serial: Number(op.serial) });
      const p = mine(op.serial);
      const set = plain(op.set) ? op.set : {};
      const unset = Array.isArray(op.unset) ? op.unset : [];
      const keys = [...Object.keys(set), ...unset];
      if (keys.some((k) => GUARDED.includes(k) || UNSAFE.includes(k) || (writer && k === 'mark'))) throw refuse('that cannot be changed');
      if (!Object.entries(set).every(([k, v]) => fits(k, v))) throw refuse('bad changes', 400);
      if (writer && unset.includes('coParent')) throw refuse('removing needs an admin');
      for (const k of keys) if (!merge(p, k, { set, was: op.was })) conflict(i, 'field', { serial: real(op.serial), field: k });
      if (has(set, 'coParent')) checkParent(p);
    } else if (op.op === 'link') {
      if (!exists(op.serial) || !exists(op.other)) {
        if (lost.has(Number(op.serial)) || lost.has(Number(op.other))) return;
        return void conflict(i, 'gone', { serial: Number(op.serial) });
      }
      const p = mine(op.serial);
      const to = real(op.other);
      if (!LINK_TYPES.includes(op.type) || !visible(to)) throw refuse('that person was not found', 400);
      if (!list(p.links).some((l) => l.type === op.type && l.serial === to)) p.links = [...list(p.links), { type: op.type, serial: to }];
    } else if (op.op === 'delete') {
      const serial = real(op.serial);
      if (!index.has(serial)) return;                       // already gone: nothing to do
      if (serial === Number(doc.rootPerson.serial)) throw refuse('the top person cannot be deleted');
      const at = index.get(serial);
      if (writer) {
        mine(serial);
        requests.push({ kind: 'delete', serial, count: snapshot(at.person).length });
      } else if (!op.force && op.was && !same(snapshot(at.person), [...list(op.was)].sort((a, b) => a.serial - b.serial))) {
        conflict(i, 'changed', { serial });
      } else {
        removePerson(doc, serial);
        index = indexTree(doc);
      }
    } else if (op.op === 'unlink') {
      if (![...LINK_TYPES, 'coparent'].includes(op.type)) throw refuse('bad changes', 400);
      const request = { serial: real(op.serial), type: op.type, other: op.other == null ? null : real(op.other) };
      if (!exists(op.serial)) return;
      if (writer) {
        // either end of a link may be the writer's own
        if (!scope.has(request.serial) && !scope.has(request.other)) throw refuse('you can only change your own family');
        if (!visible(request.serial)) throw refuse('that person was not found', 400);
        requests.push({ kind: 'unlink', ...request });
      } else removeLink(doc, request);
    } else if (op.op === 'doc') {
      const path = Array.isArray(op.path) ? op.path : [];
      if (writer || !DOC_KEYS.includes(path[0]) || path.length > 3 || path.some((k) => typeof k !== 'string' || UNSAFE.includes(k))) throw refuse('that cannot be changed');
      let at = doc;
      for (const k of path.slice(0, -1)) at = plain(at[k]) ? at[k] : (at[k] = {});
      const key = path[path.length - 1];
      const wrap = (v) => (v === undefined ? {} : { [key]: v });
      if (!merge(at, key, { set: wrap(op.value), was: wrap(op.was) })) conflict(i, 'field', { field: path.join('.') });
    } else if (op.op === 'event') {
      if (writer || typeof op.id !== 'string') throw refuse('that cannot be changed');
      const events = list(doc.events);
      const current = events.find((e) => e.id === op.id);
      if (same(current, op.value ?? undefined)) return;
      if (!same(current, op.was ?? undefined)) return void conflict(i, 'field', { field: 'event', id: op.id });
      const rest = events.filter((e) => e.id !== op.id);
      doc.events = op.value ? [...rest, { ...op.value, id: op.id }] : rest;
    } else throw refuse('bad changes', 400);
  });
  return { doc, requests, ids, conflicts };
}

/** Takes out the person, everybody below them, and every note that pointed at them. */
function removePerson(doc, serial) {
  const at = indexTree(doc).get(Number(serial));
  if (!at || !at.parent) return false;
  const gone = new Set();
  walk({ rootPerson: at.person }, (p) => gone.add(Number(p.serial)));
  at.parent[at.rel] = at.parent[at.rel].filter((x) => x !== at.person);
  walk(doc, (p) => {
    if (gone.has(Number(p.coParent))) delete p.coParent;
    if (p.links) {
      p.links = list(p.links).filter((l) => !gone.has(Number(l.serial)));
      if (!p.links.length) delete p.links;
    }
  });
  return true;
}

/** A link is stored on one of its two people. */
function removeLink(doc, { serial, type, other }) {
  const index = indexTree(doc);
  if (type === 'coparent') {
    const p = index.get(serial)?.person;
    if (!p || p.coParent == null) return false;
    delete p.coParent;
    return true;
  }
  let done = false;
  for (const [a, b] of [[serial, other], [other, serial]]) {
    const p = index.get(a)?.person;
    if (!p?.links) continue;
    const kept = p.links.filter((l) => !(l.type === type && l.serial === b));
    if (kept.length !== p.links.length) done = true;
    if (kept.length) p.links = kept; else delete p.links;
  }
  return done;
}

module.exports = { applyOps, removePerson, removeLink };
