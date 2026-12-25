/**
 * A writer never sends a whole tree (they cannot see all of it). They send a list of changes, which are
 * checked against their own family and applied to the stored tree. Removing anything only makes a request.
 */
const { indexTree, scopeOf, walk, list } = require('./privacy');

const LINK_TYPES = ['spouse', 'sibling', 'cousin'];
const GUARDED = ['serial', 'spouses', 'children', 'links', 'mark'];
const MAX_OPS = 500;

const refuse = (msg, status = 403) => Object.assign(new Error(msg), { status });
const plain = (o) => !!o && typeof o === 'object' && !Array.isArray(o);

/**
 * @returns { doc, requests: [{ kind, serial, type?, other?, count }], ids: { tmpSerial: realSerial } }
 * Throws (and changes nothing that is kept) as soon as one change is not allowed.
 */
function applyOps(source, ops, person) {
  if (!Array.isArray(ops) || ops.length > MAX_OPS) throw refuse('bad changes', 400);
  const doc = JSON.parse(JSON.stringify(source));
  const scope = scopeOf(doc, person);
  if (!scope.size) throw refuse('ask your admin to link you to a person');
  const index = indexTree(doc);
  let next = Math.max(0, ...index.keys());
  const ids = {};
  const requests = [];

  const visible = (serial) => { const at = index.get(Number(serial)); return at && at.person.mark !== 'private' ? at : null; };
  const mine = (serial) => {
    const at = visible(serial);
    if (!at || !scope.has(Number(serial))) throw refuse('you can only change your own family');
    return at.person;
  };
  const real = (serial) => ids[serial] ?? Number(serial);

  // Adds first: later changes may point at the people they create.
  const fresh = [];
  const create = (input, depth = 0) => {
    if (!plain(input) || depth > 20) throw refuse('bad changes', 400);
    const node = { ...input };
    for (const k of GUARDED) delete node[k];
    node.serial = ++next;
    if (input.serial != null) ids[input.serial] = node.serial;
    if (input.links) node.links = list(input.links);
    node.spouses = list(input.spouses).map((x) => create(x, depth + 1));
    node.children = list(input.children).map((x) => create(x, depth + 1));
    fresh.push(node);
    return node;
  };
  for (const op of ops.filter((o) => o?.op === 'add')) {
    if (!['spouse', 'child'].includes(op.rel)) throw refuse('bad changes', 400);
    const parent = mine(op.parent);
    const key = op.rel === 'spouse' ? 'spouses' : 'children';
    parent[key] = [...list(parent[key]), create(op.person)];
  }
  for (const node of fresh) {
    index.set(node.serial, { person: node });
    scope.add(node.serial);
  }
  const checkParent = (p) => {
    if (p.coParent == null) return;
    const to = real(p.coParent);
    if (!visible(to)) throw refuse('that person was not found', 400);
    p.coParent = to;
  };
  const checkLinks = (p) => {
    if (!p.links) return;
    p.links = p.links.map((l) => {
      const to = real(l.serial);
      if (!LINK_TYPES.includes(l.type) || !visible(to)) throw refuse('that person was not found', 400);
      return { type: l.type, serial: to };
    });
  };
  fresh.forEach((p) => { checkParent(p); checkLinks(p); });

  for (const op of ops) {
    if (op?.op === 'add') continue;
    if (op?.op === 'edit') {
      const p = mine(real(op.serial));
      const set = plain(op.set) ? op.set : {};
      const unset = Array.isArray(op.unset) ? op.unset : [];
      if ([...Object.keys(set), ...unset].some((k) => GUARDED.includes(k) || k === '__proto__')) throw refuse('that cannot be changed');
      if (unset.includes('coParent')) throw refuse('removing needs an admin');
      Object.assign(p, set);
      for (const k of unset) delete p[k];
      if ('coParent' in set) checkParent(p);
    } else if (op?.op === 'link') {
      const p = mine(real(op.serial));
      const to = real(op.other);
      if (!LINK_TYPES.includes(op.type) || !visible(to)) throw refuse('that person was not found', 400);
      if (!list(p.links).some((l) => l.type === op.type && l.serial === to)) p.links = [...list(p.links), { type: op.type, serial: to }];
    } else if (op?.op === 'delete') {
      mine(op.serial);
      if (Number(op.serial) === Number(doc.rootPerson.serial)) throw refuse('the top person cannot be deleted');
      let count = 0;
      walk({ rootPerson: index.get(Number(op.serial)).person }, () => count++);
      requests.push({ kind: 'delete', serial: Number(op.serial), count });
    } else if (op?.op === 'unlink') {
      if (![...LINK_TYPES, 'coparent'].includes(op.type)) throw refuse('bad changes', 400);
      // either end of a link may be the writer's own
      if (!scope.has(Number(op.serial)) && !scope.has(Number(op.other))) throw refuse('you can only change your own family');
      if (!visible(op.serial)) throw refuse('that person was not found', 400);
      requests.push({ kind: 'unlink', serial: Number(op.serial), type: op.type, other: op.other == null ? null : Number(op.other) });
    } else throw refuse('bad changes', 400);
  }
  return { doc, requests, ids };
}

/** An approved delete: the person, everybody below them, and every note that pointed at them. */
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

/** An approved unlink. A link is stored on one of its two people. */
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
