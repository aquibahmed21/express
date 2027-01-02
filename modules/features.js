/**
 * Feature switches: which parts of the app a type of user, or one person, gets. Two layers per family,
 * each { roles: { viewer: { poster: false } }, users: { <userId>: { poster: true } } }:
 *   root   set by root; an OFF here is final
 *   admin  set by the family's admins, for visitors, viewers and writers only
 * Within a layer a person's switch beats their type's. Root always has everything.
 */
const FEATURES = ['chart', 'connections', 'browse', 'directory', 'overview', 'poster', 'movie', 'image',
  'upcoming', 'events', 'stats', 'timeline', 'news', 'search', 'suggest', 'share'];
const ROLES = ['visitor', 'viewer', 'writer', 'admin'];

const pick = (layer, who, key) => layer?.users?.[who.userId]?.[key] ?? layer?.roles?.[who.role]?.[key];

/** The features switched off for `who`. `legacy` is the tree's older family-wide settings.features. */
function offFor(access, who, legacy) {
  if (who.role === 'root') return [];
  return FEATURES.filter(key => {
    const root = pick(access?.root, who, key);
    if (root === false) return true;
    const admin = who.role === 'admin' ? undefined : pick(access?.admin, who, key);
    return (admin ?? root ?? (legacy?.[key] !== false)) === false;
  });
}

/** Keeps only known features with true/false, under the keys `allowed` lets through. */
function cleanGroup(group, allowed) {
  const out = {};
  for (const [name, switches] of Object.entries(group && typeof group === 'object' ? group : {})) {
    if (!allowed(name)) continue;
    const kept = Object.fromEntries(FEATURES.filter(k => typeof switches?.[k] === 'boolean').map(k => [k, switches[k]]));
    if (Object.keys(kept).length) out[name] = kept;
  }
  return out;
}

module.exports = { FEATURES, ROLES, offFor, cleanGroup };
