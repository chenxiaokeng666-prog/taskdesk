const test = require('node:test');
const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const claim = require('./setupclaim.cjs');
const { createWatcher, stunCheck, healthCheck } = require('./setupwatch.cjs');
const { setupPage, parseAction } = require('./setuppage.cjs');

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

test('the watcher reads the relay, opens each report, checks the firewall and hands the join code over once', async () => {
  const token = claim.makeToken();
  const t = claim.parseToken(token);
  const keys = await claim.deriveKeys(t.key);
  let stored = null;
  const fakeFetch = async (url) => {
    assert.equal(url, `https://relay.example.com/v1/s/${t.id}`);
    return stored ? new Response(JSON.stringify({ sealed: stored, at: 1 }), { status: 200 }) : new Response('{}', { status: 404 });
  };
  const views = [];
  const joins = [];
  let now = 1_000_000;
  const w = createWatcher({ token, relay: 'https://relay.example.com/v1/', intervalMs: 5, firewallEveryMs: 0, onView: (v) => views.push(v), onJoin: (c) => joins.push(c), deps: { fetch: fakeFetch, now: () => now, health: async () => false, stun: async () => true } }).start();
  await wait(20);
  assert.equal(views.at(-1).phase, 'waiting');
  const state = { v: 1, id: t.id, seq: 1, steps: [{ id: 'network', status: 'running', since: now - 120_000 }], server: { meshHost: 'h.example.com', provider: 'aws' } };
  stored = await claim.seal(state, keys);
  await wait(40);
  const v = views.at(-1);
  assert.equal(v.phase, 'running');
  assert.deepEqual({ tcp: v.checks.tcp, udp: v.checks.udp }, { tcp: 'fail', udp: 'ok' });
  assert.equal(v.fix.name, 'AWS');
  const code = 'taskdesk://join?control=https%3A%2F%2Fh.example.com&target=taskdesk.mesh.internal%3A80&key=hskey-auth-0123456789';
  stored = await claim.seal({ ...state, seq: 2, join: { code, until: now + 60_000 } }, keys);
  await wait(40);
  assert.deepEqual(joins, [code]);
  // A report of another token's key is refused, the last good one stays.
  const other = claim.parseToken(claim.makeToken());
  stored = await claim.seal({ ...state, id: t.id }, await claim.deriveKeys(other.key));
  await wait(30);
  assert.match(views.at(-1).error, /does not open/);
  assert.equal(views.at(-1).phase, 'ready');
  w.stop();
  now += 1;
});

test('STUN check: an answer from a STUN server is UDP that works; silence is not', async () => {
  const srv = dgram.createSocket('udp4');
  await new Promise((r) => srv.bind(0, '127.0.0.1', r));
  srv.on('message', (msg, rinfo) => {
    const ans = Buffer.alloc(32);
    ans.writeUInt16BE(0x0101, 0);
    ans.writeUInt16BE(12, 2);
    ans.writeUInt32BE(0x2112a442, 4);
    msg.copy(ans, 8, 8, 20);
    ans.writeUInt16BE(0x0020, 20);
    ans.writeUInt16BE(8, 22);
    ans[25] = 1;
    ans.writeUInt16BE(rinfo.port ^ 0x2112, 26);
    srv.send(ans, rinfo.port, rinfo.address);
  });
  assert.equal(await stunCheck('127.0.0.1', { port: srv.address().port, timeoutMs: 300 }), true);
  srv.close();
  const quiet = dgram.createSocket('udp4');
  await new Promise((r) => quiet.bind(0, '127.0.0.1', r));
  assert.equal(await stunCheck('127.0.0.1', { port: quiet.address().port, timeoutMs: 50, tries: 2 }), false);
  quiet.close();
});

test('health check: only Headscale’s {"status":"pass"} counts', async () => {
  assert.equal(await healthCheck('h.example.com', { fetchImpl: async () => new Response('{"status":"pass"}', { status: 200 }) }), true);
  assert.equal(await healthCheck('h.example.com', { fetchImpl: async () => new Response('{"status":"fail"}', { status: 500 }) }), false);
  assert.equal(await healthCheck('h.example.com', { fetchImpl: async () => new Response('<html>', { status: 200 }) }), false);
  assert.equal(await healthCheck('h.example.com', { fetchImpl: async () => { throw new Error('ECONNREFUSED'); } }), false);
});

test('setup page: a data page that carries no raw HTML from the model, and its actions', () => {
  const page = decodeURIComponent(setupPage({ mode: 'watch', view: { title: '</script><b>x', steps: [] } }).split(',').slice(1).join(','));
  assert.ok(!page.includes('</script><b>'));
  assert.ok(page.includes('taskdesk-setup://'));
  assert.deepEqual(parseAction('taskdesk-setup://open').action, 'open');
  const a = parseAction(`taskdesk-setup://watch?t=${encodeURIComponent('tdc1_x')}`);
  assert.equal(a.action, 'watch');
  assert.equal(a.params.get('t'), 'tdc1_x');
  assert.equal(parseAction('https://example.com'), null);
});
