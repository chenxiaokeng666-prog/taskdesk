const test = require('node:test');
const assert = require('node:assert/strict');
const c = require('./setupclaim.cjs');
const { cases } = require('./setupclaim.cases.json');

test('the vectors the server sealed open here, with the same write secret', async () => {
  for (const v of cases) {
    const t = c.parseToken(v.token);
    const keys = await c.deriveKeys(t.key);
    assert.equal(keys.write, v.write);
    assert.deepEqual(await c.open(v.sealed, keys, t.id), v.state);
    // And sealing here with the same nonce gives the same bytes.
    assert.equal(await c.seal(v.state, keys, c.unb64url(v.nonce)), v.sealed);
  }
});

test('open refuses another key, a changed byte and a state of another id', async () => {
  const [a, b] = cases;
  const ka = await c.deriveKeys(c.parseToken(a.token).key);
  const kb = await c.deriveKeys(c.parseToken(b.token).key);
  await assert.rejects(c.open(a.sealed, kb, c.parseToken(a.token).id), /does not open/);
  const raw = c.unb64url(a.sealed);
  raw[20] ^= 1;
  await assert.rejects(c.open(c.b64url(raw), ka, c.parseToken(a.token).id), /does not open/);
  await assert.rejects(c.open(a.sealed, ka, c.parseToken(b.token).id), /another setup token/);
  await assert.rejects(c.open('x', ka), /unreadable/);
});

test('tokens: made fresh, found in links and user data, refused when cut', () => {
  const t = c.makeToken();
  assert.match(t, /^tdc1_[\w-]{22}_[\w-]{43}$/);
  assert.notEqual(c.makeToken(), t);
  for (const text of [t, ` ${t}\n`, c.watchUrl(t), c.setupLink(t), `TASKDESK_CLAIM=${t}`, c.userData(t), c.userData(t, 'bash')]) assert.equal(c.parseToken(text).token, t);
  assert.throws(() => c.parseToken(t.slice(0, -1)), /not a setup token/);
  assert.throws(() => c.parseToken('https://taskdesk.dev/setup/'), /not a setup token/);
  assert.equal(c.looksLikeSetup(c.setupLink(t)), true);
  assert.equal(c.looksLikeSetup('taskdesk://join?x'), false);
});

test('user data: cloud-config writes the env file, bash pipes the installer, both name the watch page', () => {
  const t = c.makeToken();
  const cloud = c.userData(t);
  assert.match(cloud, /^#cloud-config\n/);
  assert.match(cloud, new RegExp(`      TASKDESK_CLAIM=${t}\n`));
  assert.match(cloud, /https:\/\/taskdesk\.dev\/install\.sh \| bash/);
  const bash = c.userData(t, 'bash');
  assert.match(bash, /^#!\/bin\/bash\n/);
  assert.match(bash, new RegExp(`TASKDESK_CLAIM=${t} bash`));
  assert.ok(cloud.includes(c.watchUrl(t)) && bash.includes(c.watchUrl(t)));
  assert.throws(() => c.userData('nope'));
});

test('the view: waiting, running, failed with the fix of the provider, ready, joined, expired', () => {
  const now = 1_800_000_000_000;
  assert.equal(c.viewOf(null).phase, 'waiting');
  const base = { v: 1, id: 'x', steps: [{ id: 'start', status: 'done' }, { id: 'network', status: 'running', since: now - 120_000, text: 'certificate' }], server: { meshHost: 'h.example.com', provider: 'gcp' }, current: 'certificate' };
  let v = c.viewOf(base, { now });
  assert.equal(v.phase, 'running');
  assert.equal(v.checks.due, true);
  assert.equal(v.fix, null);
  assert.equal(v.steps.length, c.STEPS.length);
  v = c.viewOf(base, { now, checks: { tcp: 'ok', udp: 'fail' } });
  assert.equal(v.fix.name, 'Google Cloud');
  assert.match(v.fix.text, /udp:3478/);
  assert.equal(c.viewOf({ ...base, steps: [{ id: 'network', status: 'running', since: now - 5000 }] }, { now }).checks.due, false);
  v = c.viewOf({ ...base, steps: [{ id: 'install', status: 'failed', text: 'apt broke' }], log: ['a'] }, { now });
  assert.equal(v.phase, 'failed');
  assert.equal(v.body, 'apt broke');
  assert.deepEqual(v.log, ['a']);
  const join = { code: 'taskdesk://join?control=https%3A%2F%2Fh.example.com&target=taskdesk.mesh.internal%3A80&key=k', until: now + 60_000 };
  v = c.viewOf({ ...base, join }, { now });
  assert.equal(v.phase, 'ready');
  assert.equal(v.join.code, join.code);
  v = c.viewOf({ ...base, join: { ...join, until: now - 1 } }, { now });
  assert.equal(v.phase, 'running');
  assert.equal(v.join, null);
  assert.equal(c.viewOf({ ...base, join: { code: 'javascript:alert(1)', until: now + 1 } }, { now }).join, null);
  assert.equal(c.viewOf({ ...base, joined: true }, { now }).phase, 'joined');
  assert.equal(c.viewOf({ ...base, joined: true }, { now }).checks.due, false);
  assert.equal(c.viewOf({ ...base, expired: true }, { now }).phase, 'expired');
  assert.equal(c.viewOf({ ...base, server: { provider: 'unknown-cloud' } }, { now, checks: { tcp: 'fail' } }).fix.name, 'your provider');
});

test('every provider has a name and a fix that names all three ports', () => {
  for (const [id, p] of Object.entries(c.PROVIDERS)) {
    assert.ok(p.name, id);
    assert.match(p.fix, /443/, id);
    assert.match(p.fix, /3478/, id);
    assert.match(p.fix, /41642/, id);
  }
});

test('STUN: a binding request, and the mapped address of the answer', () => {
  const tx = Uint8Array.from({ length: 12 }, (_, i) => i + 1);
  const req = c.stunRequest(tx);
  assert.equal(req.length, 20);
  assert.deepEqual([...req.slice(0, 8)], [0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
  // A success answer with XOR-MAPPED-ADDRESS 192.0.2.7:51000.
  const ans = new Uint8Array(32);
  const dv = new DataView(ans.buffer);
  dv.setUint16(0, 0x0101);
  dv.setUint16(2, 12);
  dv.setUint32(4, 0x2112a442);
  ans.set(tx, 8);
  dv.setUint16(20, 0x0020);
  dv.setUint16(22, 8);
  ans[25] = 1;
  dv.setUint16(26, 51000 ^ 0x2112);
  [192, 0, 2, 7].forEach((b, i) => (ans[28 + i] = b ^ [0x21, 0x12, 0xa4, 0x42][i]));
  assert.deepEqual(c.stunParse(ans, tx), { ip: '192.0.2.7', port: 51000 });
  const other = Uint8Array.from(tx);
  other[0] = 9;
  assert.equal(c.stunParse(ans, other), null);
  assert.equal(c.stunParse(ans.slice(0, 10), tx), null);
});
