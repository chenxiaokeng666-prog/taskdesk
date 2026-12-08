// The desktop app watches a new server set itself up (docs/deploy.md, "Without SSH"): every 3 s it reads the server's
// sealed report from the setup relay and opens it (setupclaim.cjs), checks from outside that the server's Taskdesk
// network is reachable (443/tcp: Headscale's /health over https; 3478/udp: a STUN binding request), and hands the join
// code over once it is there. No Electron here: main.cjs shows the views (setuppage.cjs). Tested in setupwatch.test.cjs.
const dgram = require('node:dgram');
const crypto = require('node:crypto');
const claim = require('./setupclaim.cjs');

/** Headscale answers /health with {"status":"pass"} (hscontrol/handlers.go HealthHandler, in the pinned version). */
async function healthCheck(host, { fetchImpl = fetch, timeoutMs = 6000 } = {}) {
  try {
    const r = await fetchImpl(`https://${host}/health`, { cache: 'no-store', signal: AbortSignal.timeout(timeoutMs) });
    if (!r.ok) return false;
    const j = await r.json().catch(() => ({}));
    return j.status === 'pass';
  } catch {
    return false;
  }
}

/** A STUN answer from host:3478 proves that UDP reaches the server's relay (Headscale's embedded DERP's STUN). */
function stunCheck(host, { port = 3478, timeoutMs = 2500, tries = 3, dgramImpl = dgram } = {}) {
  return new Promise((resolve) => {
    const sock = dgramImpl.createSocket('udp4');
    const tx = crypto.randomBytes(12);
    let n = 0;
    let timer = null;
    const done = (ok) => {
      clearTimeout(timer);
      try {
        sock.close();
      } catch {}
      resolve(ok);
    };
    const send = () => {
      if (n++ >= tries) return done(false);
      sock.send(claim.stunRequest(tx), port, host, (err) => err && done(false));
      timer = setTimeout(send, timeoutMs);
    };
    sock.on('error', () => done(false));
    sock.on('message', (msg) => {
      if (claim.stunParse(msg, tx)) done(true);
    });
    send();
  });
}

/**
 * A watcher for one token. onView(view) after every poll; onJoin(code) once per new join code. `deps` lets the tests
 * run it without a network.
 */
function createWatcher({ token, relay = process.env.TASKDESK_SETUP_RELAY || claim.RELAY, onView = () => {}, onJoin = () => {}, intervalMs = 3000, firewallEveryMs = 15_000, deps = {} }) {
  const fetchImpl = deps.fetch || fetch;
  const now = deps.now || Date.now;
  const health = deps.health || ((h) => healthCheck(h, { fetchImpl }));
  const stun = deps.stun || ((h) => stunCheck(h));
  const t = claim.parseToken(token);
  let keys = null;
  let state = null;
  let checks = {};
  let lastFw = 0;
  let fwRunning = false;
  let lastCode = '';
  let timer = null;
  let stopped = false;
  let error = '';

  async function firewall() {
    if (fwRunning || !claim.firewallDue(state, now()) || now() - lastFw < firewallEveryMs) return;
    if (checks.tcp === 'ok' && checks.udp === 'ok') return;
    fwRunning = true;
    lastFw = now();
    if (!checks.tcp) checks = { tcp: 'checking', udp: 'checking' };
    const host = state.server.meshHost;
    const [tcp, udp] = await Promise.all([health(host), stun(host)]);
    checks = { tcp: tcp ? 'ok' : 'fail', udp: udp ? 'ok' : 'fail' };
    fwRunning = false;
    if (!stopped) onView(view());
  }

  const view = () => claim.viewOf(state, { checks, now: now(), error });

  async function poll() {
    if (stopped) return;
    try {
      keys ??= await claim.deriveKeys(t.key);
      const r = await fetchImpl(claim.stateUrl(relay, t.id), { cache: 'no-store', signal: AbortSignal.timeout(10_000) });
      if (r.status === 404) {
        error = '';
        // Nothing yet, or deleted after the join: keep what we showed last.
      } else if (r.ok) {
        const j = await r.json();
        state = await claim.open(j.sealed, keys, t.id);
        error = '';
      } else {
        error = `The setup relay answered ${r.status}. Trying again.`;
      }
    } catch (e) {
      error = /open|belongs/.test(String(e?.message)) ? e.message : 'The setup relay cannot be reached from this computer right now. Trying again.';
    }
    if (stopped) return;
    const v = view();
    onView(v);
    if (v.phase === 'ready' && v.join.code !== lastCode) {
      lastCode = v.join.code;
      onJoin(v.join.code, v);
    }
    void firewall();
    timer = setTimeout(poll, intervalMs);
  }

  return {
    id: t.id,
    start() {
      void poll();
      return this;
    },
    stop() {
      stopped = true;
      clearTimeout(timer);
    },
    view,
  };
}

module.exports = { healthCheck, stunCheck, createWatcher };
