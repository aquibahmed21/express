/**
 * Who sees what, and which part of a tree is a writer's own. Pure functions: no files, no requests.
 *
 *   visitor  first names, men's pictures, the two oldest generations, no husbands or wives
 *   viewer   everyone public, full detail, no wives, no marital status
 *   writer   everyone except private; may change their own family (see scopeOf)
 *   admin, root  the stored tree as it is
 *
 * A person may be marked `mark: 'protected' | 'private'`. A hidden person is taken out and their
 * children move up to the person above.
 */
const list = (v) => (Array.isArray(v) ? v.filter((x) => x && typeof x === 'object') : []);
const DEPTH = 80;

/** Calls fn(person, parent, rel, depth) for everybody. Spouses share their partner's generation. */
function walk(doc, fn) {
  const visit = (p, parent, rel, depth, guard) => {
    if (!p || typeof p !== 'object' || guard > DEPTH) return;
    fn(p, parent, rel, depth);
    for (const s of list(p.spouses)) visit(s, p, 'spouses', depth, guard + 1);
    for (const c of list(p.children)) visit(c, p, 'children', depth + 1, guard + 1);
  };
  visit(doc?.rootPerson, null, '', 1, 0);
}

function indexTree(doc) {
  const map = new Map();
  walk(doc, (person, parent, rel) => { if (person.serial != null) map.set(Number(person.serial), { person, parent, rel }); });
  return map;
}

/**
 * The serials a writer linked to `person` may change: that person's parent in the tree and everyone below
 * that parent. Somebody who married in has the same family as their husband or wife.
 */
function scopeOf(doc, person) {
  const set = new Set();
  if (person == null) return set;
  const index = indexTree(doc);
  let at = index.get(Number(person));
  if (!at) return set;
  if (at.rel === 'spouses') at = index.get(Number(at.parent.serial));
  if (!at) return set;
  const top = at.parent || at.person;
  walk({ rootPerson: top }, (p) => { if (p.serial != null) set.add(Number(p.serial)); });
  // the other parent, when that one lives elsewhere in the tree (their other relatives stay out)
  if (at.person.coParent != null && index.has(Number(at.person.coParent))) set.add(Number(at.person.coParent));
  return set;
}

const firstWord = (name) => String(name || '').trim().split(/\s+/)[0] || '';

function visitorPerson(p, photos) {
  const out = { serial: p.serial, name: firstWord(p.name), gender: p.gender };
  if (photos && p.gender === 'Male' && p.image) out.image = p.image;
  return out;
}

function memberPerson(p, role, contacts) {
  const { spouses, children, mark, ...out } = p;
  if (role === 'viewer') {
    delete out.maritalStatus;
    delete out.anniversary;
    for (const k of ['phone', 'email', 'address']) if (contacts[k] === false) delete out[k];
  }
  return out;
}

function viewFor(doc, who) {
  const role = who?.role || 'visitor';
  if (role === 'admin' || role === 'root' || !doc || typeof doc !== 'object') return doc;
  const visitor = role === 'visitor';
  const settings = doc.settings || {};
  const contacts = settings.contacts || {};
  const rules = settings.visitors || {};
  const { rootPerson, events, _scope, ...top } = doc;
  const out = visitor
    ? Object.fromEntries(['familyName', 'tagline', 'settings', 'date'].filter((k) => k in doc).map((k) => [k, doc[k]]))
    : { ...top, ...(events ? { events } : {}) };
  if (visitor && rules.tree === false) return { ...out, closed: true };
  if (!rootPerson) return out;

  const marked = (p) => p.mark === 'private' || (p.mark === 'protected' && role !== 'writer');
  const hidden = (p, rel) => marked(p) || (rel === 'spouses' && (visitor || (role === 'viewer' && p.gender === 'Female')));
  const maxDepth = visitor ? 2 : Infinity;

  /** What `p` (a child at `depth`) turns into: itself, or, when hidden, the children that move up. */
  const child = (p, depth, guard) => {
    if (depth > maxDepth || guard > DEPTH) return [];
    if (!hidden(p, 'children')) return [person(p, depth, guard)];
    const below = [...list(p.children), ...list(p.spouses).flatMap((s) => list(s.children))];
    return below.flatMap((c) => child(c, depth + 1, guard + 1));
  };
  const person = (p, depth, guard) => {
    const node = visitor ? visitorPerson(p, rules.photos !== false) : memberPerson(p, role, contacts);
    const kids = list(p.children).flatMap((c) => child(c, depth + 1, guard + 1));
    const spouses = [];
    for (const s of list(p.spouses)) {
      // a hidden husband or wife: their own children stay, under this person
      if (hidden(s, 'spouses')) kids.push(...list(s.children).flatMap((c) => child(c, depth + 1, guard + 1)));
      else spouses.push(person(s, depth, guard + 1));
    }
    node.spouses = spouses;
    node.children = kids;
    return node;
  };

  // The tree needs one top: a hidden top person leaves an unnamed card behind.
  if (marked(rootPerson)) {
    const kids = [...list(rootPerson.children), ...list(rootPerson.spouses).flatMap((s) => list(s.children))];
    out.rootPerson = { serial: rootPerson.serial, name: 'Private', spouses: [], children: kids.flatMap((c) => child(c, 2, 1)) };
  } else out.rootPerson = person(rootPerson, 1, 0);

  stripReferences(out, doc, role);
  if (role === 'writer') out._scope = [...scopeOf(doc, who.person)];
  return out;
}

/** Drops links and "other parent" notes that would point at somebody who is not in this view. */
function stripReferences(out, full, role) {
  const shown = indexTree(out);
  const all = indexTree(full);
  walk(out, (p) => {
    if (role === 'visitor') { delete p.links; delete p.coParent; return; }
    if (p.coParent != null) {
      const other = all.get(Number(p.coParent))?.person;
      // for a reader, naming a mother who married in or was linked would show a wife
      if (!shown.has(Number(p.coParent)) || (role === 'viewer' && other?.gender === 'Female')) delete p.coParent;
    }
    if (p.links) {
      p.links = list(p.links).filter((l) => shown.has(Number(l.serial)) && !(role === 'viewer' && l.type === 'spouse'));
      if (!p.links.length) delete p.links;
    }
  });
}

module.exports = { viewFor, scopeOf, indexTree, walk, list };
