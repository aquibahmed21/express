// Boots the real server on a temp folder with a made-up family and checks what each role can see and change.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { buildDb } = require('../modules/auth');

const PORT = 3600 + (process.pid % 300);
const URL_ = `http://localhost:${PORT}`;
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'perm-'));
const fam = path.join(dir, 'family');
const pic = (c) => c.repeat(64) + '_10';
const P = (serial, name, gender, extra = {}) => ({ serial, name, gender, spouses: [], children: [], ...extra });

//  1 Elder(M) + 2 Wife(F)
//    3 Son(M) + 4 Bahu(F)          children: 7 Grandson, 8 SecretGrand(private)
//    5 Daughter(F) + 6 Damad(M)    children under Daughter: 9 Nati
//    10 Hidden(M, protected)       children: 11 UnderHidden
//    12 Secret(M, private)
const tree = {
  familyName: 'Demo', date: 1000, settings: {}, events: [{ id: 'e', title: 'Party', date: '2030-01-01' }],
  rootPerson: P(1, 'Elder Khan', 'Male', {
    image: pic('a'), phone: '111', dob: '1940-01-01', maritalStatus: 'Married',
    spouses: [P(2, 'Wife Bee', 'Female', { image: pic('b') })],
    children: [
      P(3, 'Son Khan', 'Male', {
        spouses: [P(4, 'Bahu Bee', 'Female')],
        children: [P(7, 'Grandson Khan', 'Male', { image: pic('c') }), P(8, 'SecretGrand', 'Male', { mark: 'private', image: pic('d') })],
        links: [{ type: 'cousin', serial: 12 }],
      }),
      P(5, 'Daughter Khan', 'Female', { image: pic('e'), spouses: [P(6, 'Damad Ali', 'Male')], children: [P(9, 'Nati Ali', 'Male')] }),
      P(10, 'Hidden Khan', 'Male', { mark: 'protected', children: [P(11, 'UnderHidden', 'Male')] }),
      P(12, 'Secret Khan', 'Male', { mark: 'private' }),
    ],
  }),
};

let server;
const tokens = {};
const stored = () => JSON.parse(fs.readFileSync(path.join(fam, 'demo', 'family.json'), 'utf-8'));
const call = async (url, { as, method = 'GET', body } = {}) => {
  const headers = {};
  if (as) headers.Authorization = 'Bearer ' + tokens[as];
  if (body) headers['Content-Type'] = 'application/json';
  const res = await fetch(URL_ + url, { method, headers, body: body && JSON.stringify(body) });
  return { status: res.status, json: await res.json().catch(() => null) };
};
const login = async (who, pin) => (await call('/auth/login', { method: 'POST', body: { id: who === 'root' ? 'root' : 'demo', pin } })).json.token;
let batch = 0;
const change = (as, ops, id = 'b' + ++batch) => call('/family/demo/changes', { as, method: 'POST', body: { id, ops } });
/** A whole-tree save, as root or an admin do when they replace the tree. */
const save = (as, body, base = stored().date) => call('/family/demo?base=' + base, { as, method: 'POST', body });
const names = (doc) => { const out = []; const walk = (p) => { if (!p) return; out.push(p.name); (p.spouses || []).forEach(walk); (p.children || []).forEach(walk); }; walk(doc.rootPerson); return out.sort(); };
const picture = (id, as) => fetch(`${URL_}/files/${id}?project=family${as ? '&token=' + tokens[as] : ''}`).then((r) => r.status);

before(async () => {
  fs.mkdirSync(path.join(fam, 'demo'), { recursive: true });
  fs.mkdirSync(path.join(fam, 'files'), { recursive: true });
  for (const c of 'abcde') {
    fs.writeFileSync(path.join(fam, 'files', pic(c)), '0123456789');
    fs.writeFileSync(path.join(fam, 'files', pic(c) + '.meta.json'), JSON.stringify({ name: 'x.jpg', mime: 'image/jpeg', size: 10 }));
  }
  fs.writeFileSync(path.join(fam, 'demo', 'family.json'), JSON.stringify(tree));
  const db = await buildDb('654321', [{ id: 'demo', name: 'Demo', pin: '100001' }]);
  fs.writeFileSync(path.join(fam, 'auth.json'), JSON.stringify(db));
  server = spawn(process.execPath, ['server.js'], { cwd: path.join(__dirname, '..'), env: { ...process.env, PORT: String(PORT), FAMILY_DIR: fam, JWT_SECRET: 'test' }, stdio: 'ignore' });
  for (let i = 0; i < 50; i++) { try { await fetch(URL_ + '/health'); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  tokens.root = await login('root', '654321');
  tokens.admin = await login('admin', '100001');
  const add = (label, role, pin, person) => call('/family/demo/users', { as: 'admin', method: 'POST', body: { label, role, pin, person } });
  await add('Reader', 'viewer', '200002');
  await add('Writer', 'writer', '300003', 7);      // grandson: family = Son and below
  await add('Married', 'writer', '300004', 4);     // married in: same as her husband
  await add('Loose', 'writer', '300005', null);
  tokens.viewer = await login('v', '200002');
  tokens.writer = await login('w', '300003');
  tokens.married = await login('m', '300004');
  tokens.loose = await login('l', '300005');
});
after(() => { server.kill(); fs.rmSync(dir, { recursive: true, force: true }); });

test('visitor: first names, two generations, no spouses, pictures of men only', async () => {
  const { json } = await call('/public/family/demo');
  assert.deepEqual(names(json), ['Daughter', 'Elder', 'Son']);
  assert.equal(json.rootPerson.image, pic('a'));
  const text = JSON.stringify(json);
  for (const no of ['111', '1940', 'Khan', 'Party', pic('b'), pic('e'), 'links', 'mark']) assert.ok(!text.includes(no), no);
});

test('reader: everyone public, no wives, no marital status; children of hidden people move up', async () => {
  const { json } = await call('/family/demo', { as: 'viewer' });
  assert.deepEqual(names(json), ['Damad Ali', 'Daughter Khan', 'Elder Khan', 'Grandson Khan', 'Nati Ali', 'Son Khan', 'UnderHidden']);
  assert.ok(json.rootPerson.children.some((c) => c.name === 'UnderHidden'));
  assert.equal(json.rootPerson.phone, '111');
  const text = JSON.stringify(json);
  for (const no of ['maritalStatus', 'Secret', 'Hidden Khan', 'Bee', '"cousin"']) assert.ok(!text.includes(no), no);
});

test('contact switches apply to readers', async () => {
  const doc = stored();
  await save('root', { ...doc, settings: { contacts: { phone: false } } });
  assert.ok(!JSON.stringify((await call('/family/demo', { as: 'viewer' })).json).includes('111'));
  await save('root', doc);
});

test('admin can only hide more from visitors', async () => {
  const doc = stored();
  await save('admin', { ...doc, settings: { visitors: { photos: false } } });
  assert.ok(!JSON.stringify((await call('/public/family/demo')).json).includes(pic('a')));
  await save('admin', { ...doc, settings: { visitors: { tree: false } } });
  const { json } = await call('/public/family/demo');
  assert.equal(json.rootPerson, undefined);
  assert.equal(json.closed, true);
  await save('root', doc);
});

test('writer sees all but private, and learns their own family', async () => {
  const { json } = await call('/family/demo', { as: 'writer' });
  assert.ok(names(json).includes('Wife Bee') && names(json).includes('Hidden Khan'));
  assert.ok(!JSON.stringify(json).includes('Secret'));
  assert.deepEqual(json._scope.sort((a, b) => a - b), [3, 4, 7, 8]);
  const married = (await call('/family/demo', { as: 'married' })).json;
  assert.ok(married._scope.includes(1), 'married-in wife of Son has the same family as Son');
  assert.deepEqual((await call('/family/demo', { as: 'loose' })).json._scope, []);
});

test('pictures follow what the caller can see', async () => {
  assert.equal(await picture(pic('a')), 200);
  assert.equal(await picture(pic('b')), 404);
  assert.equal(await picture(pic('e')), 404);
  assert.equal(await picture(pic('e'), 'viewer'), 200);
  assert.equal(await picture(pic('b'), 'viewer'), 404);
  assert.equal(await picture(pic('d'), 'writer'), 404);
  assert.equal(await picture(pic('d'), 'admin'), 200);
});

test('writer saves beside hidden people without losing them or reusing numbers', async () => {
  const res = await change('writer', [
    { op: 'edit', serial: 3, set: { phone: '222' } },
    { op: 'add', parent: 3, rel: 'child', person: { serial: 8, name: 'Baby', gender: 'Female', children: [{ serial: 9, name: 'BabyKid', gender: 'Male' }] } },
  ]);
  assert.equal(res.status, 200, res.json?.error);
  const doc = stored();
  assert.equal(names(doc).length, 14);
  assert.ok(names(doc).includes('SecretGrand') && names(doc).includes('Secret Khan'));
  assert.deepEqual(res.json.ids, { 8: 13, 9: 14 });
  assert.equal(doc.rootPerson.children[0].links[0].serial, 12, 'link to a hidden person is kept');
  assert.ok(!JSON.stringify(res.json.doc).includes('Secret'));
});

test('writer is refused outside their family, for marks, whole trees and stale copies', async () => {
  const before = JSON.stringify(stored());
  for (const ops of [
    [{ op: 'edit', serial: 1, set: { name: 'x' } }],
    [{ op: 'edit', serial: 3, set: { phone: '9' } }, { op: 'edit', serial: 5, set: { name: 'x' } }],
    [{ op: 'edit', serial: 3, set: { mark: 'private' } }],
    [{ op: 'edit', serial: 3, set: { children: [] } }],
    [{ op: 'edit', serial: 8, set: { name: 'x' } }],
    [{ op: 'add', parent: 1, rel: 'child', person: { serial: 99, name: 'x' } }],
    [{ op: 'link', serial: 3, type: 'cousin', other: 12 }],
    [{ op: 'delete', serial: 5 }],
  ]) assert.equal((await change('writer', ops)).status, 403 + (ops[0].op === 'link' ? -3 : 0), JSON.stringify(ops));
  assert.equal((await change('loose', [{ op: 'edit', serial: 3, set: { name: 'x' } }])).status, 403);
  assert.equal((await save('admin', stored(), 1)).status, 409);
  assert.equal((await call('/family/demo', { as: 'admin', method: 'POST', body: stored() })).status, 409, 'a save must name its version');
  assert.equal((await call('/family/demo', { as: 'writer', method: 'POST', body: { rootPerson: null } })).status, 403);
  assert.equal((await change('viewer', [])).status, 403);
  assert.equal(JSON.stringify(stored()), before);
});

test('delete and unlink wait for an admin', async () => {
  const res = await change('writer', [{ op: 'delete', serial: 7 }, { op: 'unlink', serial: 3, type: 'cousin', other: 12 }]);
  assert.equal(res.status, 200, res.json?.error);
  assert.equal(res.json.queued, 2);
  assert.ok(names(stored()).includes('Grandson Khan'));
  const inbox = (await call('/family/demo/suggestions', { as: 'admin' })).json;
  assert.equal(inbox.find((x) => x.kind === 'delete').value, 'Delete 1 person');
  for (const x of inbox) assert.equal((await call(`/family/demo/suggestions/${x.id}/approve`, { as: 'admin', method: 'POST', body: {} })).json.applied, true);
  assert.ok(!names(stored()).includes('Grandson Khan'));
  assert.equal(stored().rootPerson.children[0].links, undefined);
  assert.deepEqual((await call('/family/demo', { as: 'writer' })).json._scope, [], 'their own person is gone, so nothing is theirs');
});

test('admin limits: cannot empty the tree, can rename', async () => {
  const { rootPerson, ...rest } = stored();
  assert.equal((await save('admin', rest)).status, 403);
  assert.equal((await call('/family/demo', { as: 'admin', method: 'PATCH', body: { name: 'Demo Two' } })).status, 200);
});

test('a hidden top person leaves an unnamed card', async () => {
  const doc = stored();
  doc.rootPerson.mark = 'private';
  await save('root', doc);
  const { json } = await call('/family/demo', { as: 'viewer' });
  assert.equal(json.rootPerson.name, 'Private');
  assert.ok(!JSON.stringify(json).includes('Elder'));
});

test('visitors get no change feed and cannot suggest on people they cannot see', async () => {
  assert.deepEqual((await call('/public/family/demo/changes')).json, []);
  assert.ok(!/\(/.test(JSON.stringify((await call('/public/family/demo/changes', { as: 'viewer' })).json)), 'no names below admin');
  assert.equal((await call('/public/family/demo/suggestions', { method: 'POST', body: { serial: 12, field: 'name', value: 'x' } })).status, 404);
});

// ---- several people at once -----------------------------------------------------------------
const at = (serial) => { let hit; const walk = (p) => { if (!p) return; if (p.serial === serial) hit = p; (p.spouses || []).forEach(walk); (p.children || []).forEach(walk); }; walk(stored().rootPerson); return hit; };
const edit = (serial, field, value, was) => ({ op: 'edit', serial, set: { [field]: value }, unset: [], was: was === undefined ? {} : { [field]: was } });
const branch = (serial) => { const out = []; const walk = (p) => { const { spouses, children, ...own } = p; out.push(own); (spouses || []).forEach(walk); (children || []).forEach(walk); }; walk(at(serial)); return out; };

test('edits to different fields and people all survive, without any reload', async () => {
  const [a, b] = await Promise.all([
    change('admin', [edit(3, 'religion', 'x')]),
    change('root', [edit(3, 'notes', 'y'), edit(5, 'notes', 'z', at(5).notes)]),
  ]);
  assert.deepEqual([a.json.conflicts, b.json.conflicts], [[], []]);
  assert.deepEqual([at(3).religion, at(3).notes, at(5).notes], ['x', 'y', 'z']);
});

test('the same field: the second one is asked, nothing is overwritten', async () => {
  await change('admin', [edit(5, 'email', 'first@x')]);
  const res = await change('root', [edit(5, 'email', 'second@x'), edit(5, 'religion', 'r')]);
  assert.equal(at(5).email, 'first@x');
  assert.equal(at(5).religion, 'r', 'the rest of the batch still goes in');
  assert.deepEqual([res.json.conflicts[0].field, res.json.conflicts[0].theirs], ['email', 'first@x']);
  await change('root', [edit(5, 'email', 'second@x', 'first@x')]);        // "keep mine"
  assert.equal(at(5).email, 'second@x');
});

test('sending a batch twice adds the person once', async () => {
  const ops = [{ op: 'add', parent: 5, rel: 'child', person: { serial: 500, name: 'Once', gender: 'Male' } }];
  const first = await change('admin', ops, 'same-id');
  const again = await change('admin', ops, 'same-id');
  assert.deepEqual(again.json.ids, first.json.ids);
  assert.equal(JSON.stringify(stored()).split('"Once"').length, 2);
});

test('pictures added by two people are both kept', async () => {
  await change('admin', [{ op: 'edit', serial: 5, set: { photos: ['one'] }, was: {} }]);
  await change('root', [{ op: 'edit', serial: 5, set: { photos: ['two'] }, was: {} }]);
  assert.deepEqual(at(5).photos, ['one', 'two']);
});

test('deleting a branch somebody else just changed asks first', async () => {
  const was = branch(5);
  await change('admin', [edit(5, 'address', 'new place', at(5).address)]);
  const res = await change('root', [{ op: 'delete', serial: 5, was }]);
  assert.equal(res.json.conflicts[0].kind, 'changed');
  assert.ok(at(5));
  await change('root', [{ op: 'delete', serial: 5, was, force: true }]);
  assert.equal(at(5), undefined);
});

test('editing somebody who was deleted comes back as a conflict', async () => {
  const res = await change('admin', [edit(5, 'notes', 'late')]);
  assert.equal(res.json.conflicts[0].kind, 'gone');
});

test('family settings and events merge one by one', async () => {
  await Promise.all([
    change('admin', [{ op: 'doc', path: ['settings', 'features', 'stats'], value: false }, { op: 'event', id: 'n1', value: { id: 'n1', title: 'One' }, was: null }]),
    change('root', [{ op: 'doc', path: ['settings', 'contacts', 'email'], value: false }, { op: 'event', id: 'n2', value: { id: 'n2', title: 'Two' }, was: null }]),
  ]);
  const doc = stored();
  assert.deepEqual([doc.settings.features.stats, doc.settings.contacts.email], [false, false]);
  assert.ok(['n1', 'n2'].every((id) => doc.events.some((e) => e.id === id)));
  assert.equal((await change('writer', [{ op: 'doc', path: ['familyName'], value: 'x' }])).status, 403);
});

test('only a newer version is sent back to a page that asks', async () => {
  assert.equal((await fetch(`${URL_}/family/demo?since=${stored().date}`, { headers: { Authorization: 'Bearer ' + tokens.admin } })).status, 204);
  assert.equal((await fetch(`${URL_}/family/demo?since=1`, { headers: { Authorization: 'Bearer ' + tokens.admin } })).status, 200);
});
