import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { fakeChrome, fakeSockets, fakeTimers, settle } from '../testing/fake-chrome.mjs';
import { createBridge, proof, KEEPALIVE_MS, BACKOFF_MS } from '../lib/bridge.js';

const TOKEN = 'ab'.repeat(32);
const CHALLENGE = 'c0'.repeat(32);
/** The proxy's side of a proof: HMAC-SHA256 over the role and the fields, keyed with the token. */
const mac = (role, fields, token = TOKEN) => createHmac('sha256', token).update(['geist-bridge-v2', role, ...fields].join('|')).digest('hex');

function setup({ storage = { bridge_token: TOKEN }, handlers = {} } = {}) {
  const chrome = fakeChrome({ storage });
  const sockets = fakeSockets();
  const timers = fakeTimers();
  const done = [];
  const bridge = createBridge({
    chrome,
    WebSocket: sockets.WebSocket,
    timers,
    browser: 'Chrome 149',
    handlers: {
      cookies: async (command) => (done.push(command), { ok: true, cookies: [], header: '', left_out: [] }),
      fetch: async (command) => (done.push(command), { ok: true, response: { status: 200 } }),
      proxy: async (command) => (done.push(command), { ok: true, proxy: { on: command.on, hosts: command.hosts } }),
      ...handlers,
    },
  });
  return { chrome, sockets, timers, bridge, done };
}

/** Opens the connection and has the fake bridge send its challenge; returns the socket. */
async function challenged(s, challenge = CHALLENGE) {
  await s.bridge.connect();
  const ws = s.sockets.made.at(-1);
  ws.open();
  await settle();
  await ws.say({ challenge });
  await settle();
  return ws;
}

/** Connects and has the fake bridge prove the token. */
async function paired(s) {
  const ws = await challenged(s);
  const hello = ws.sent[0];
  await ws.say({ ok: true, mac: mac('server', [CHALLENGE, hello.nonce]), proxy: '127.0.0.1:9999', version: '0.1.0' });
  await settle();
  return ws;
}

test('the proof is the one the proxy checks', async () => {
  const fields = [CHALLENGE, '00112233445566778899aabbccddeeff', 'profile-1'];
  assert.equal(await proof(TOKEN, 'client', fields), mac('client', fields));
});

test('the hello answers this connection\'s challenge, and only a proof of both nonces is believed', async () => {
  const s = setup();
  await s.bridge.connect();
  const ws = s.sockets.made[0];
  ws.open();
  await settle();
  assert.equal(ws.sent.length, 0, 'nothing is said before the bridge has sent its challenge');
  await ws.say({ challenge: CHALLENGE });
  await settle();
  const hello = ws.sent[0];
  assert.equal(hello.hello, 2);
  assert.equal(hello.mac, mac('client', [CHALLENGE, hello.nonce, hello.profile]), 'the MAC covers the challenge, the nonce and the profile');
  assert.notEqual(hello.mac, mac('client', ['d0'.repeat(32), hello.nonce, hello.profile]));
  assert.notEqual(hello.mac, mac('client', [CHALLENGE, hello.nonce, 'attacker01']));

  // A proof of this connection's challenge but of another nonce (one an earlier hello
  // carried, say), or of the nonce alone as before, or of the challenge alone: refused.
  for (const wrong of [
    (nonce) => mac('server', [CHALLENGE, 'ff'.repeat(16)]),
    (nonce) => createHmac('sha256', TOKEN).update(`geist-bridge-v1|server|${nonce}`).digest('hex'),
    () => mac('server', [CHALLENGE]),
    (nonce) => mac('server', ['d0'.repeat(32), nonce]),
    (nonce) => mac('client', [CHALLENGE, nonce]),
  ]) {
    const t = setup();
    const sock = await challenged(t);
    await sock.say({ ok: true, mac: wrong(sock.sent[0].nonce), proxy: '127.0.0.1:9999' });
    await settle();
    assert.equal(sock.closedByUs, true);
    assert.equal(t.bridge.status().state, 'refused');
    await sock.say({ id: 2, cmd: 'cookies', url: 'https://shop.test/' });
    await settle();
    assert.equal(t.done.length, 0);
  }

  // A first message that is no challenge, or a challenge that is none: no hello is sent.
  for (const first of [{ ok: true, mac: 'x' }, { challenge: 'zz'.repeat(32) }, { challenge: 'c0'.repeat(16) }, 'not json']) {
    const t = setup();
    await t.bridge.connect();
    const sock = t.sockets.made[0];
    sock.open();
    await settle();
    await sock.say(first);
    await settle();
    assert.equal(sock.sent.length, 0, JSON.stringify(first));
    assert.equal(sock.closedByUs, true);
  }
});

test('it connects to this machine only, and proves the token without sending it', async () => {
  const s = setup({ storage: { bridge_token: TOKEN, bridge_port: 7790 } });
  await s.bridge.connect();
  const ws = s.sockets.made[0];
  assert.equal(ws.url, 'ws://127.0.0.1:7790/bridge');
  ws.open();
  await settle();
  await ws.say({ challenge: CHALLENGE });
  await settle();
  const hello = ws.sent[0];
  assert.match(hello.nonce, /^[0-9a-f]{32}$/);
  assert.equal(hello.mac, mac('client', [CHALLENGE, hello.nonce, hello.profile]));
  assert.equal(hello.hello, 2);
  assert.equal(hello.browser, 'Chrome 149');
  assert.match(hello.profile, /^[A-Za-z0-9_-]{8,64}$/);
  assert.ok(!JSON.stringify(ws.sent).includes(TOKEN), 'the token itself never travels');
  assert.ok(!ws.url.includes(TOKEN));
  assert.equal(s.chrome.fake.store.profile, hello.profile, 'the profile id is made once and kept');

  // A port that is none falls back to the default; a token that is none means: not paired.
  const odd = setup({ storage: { bridge_token: TOKEN, bridge_port: '7778@evil.example' } });
  await odd.bridge.connect();
  assert.equal(odd.sockets.made[0].url, 'ws://127.0.0.1:7778/bridge');
  const unpaired = setup({ storage: {} });
  await unpaired.bridge.connect();
  assert.equal(unpaired.sockets.made.length, 0);
  assert.equal(unpaired.bridge.status().state, 'unpaired');
});

test('nothing is obeyed before the other end has proved the token', async () => {
  const s = setup();
  const ws = await challenged(s);
  await ws.say({ id: 1, cmd: 'fetch', request: { method: 'GET', url: 'https://shop.test/' }, marker: null });
  await settle();
  assert.equal(s.done.length, 0);
  assert.equal(ws.closedByUs, true, 'a message after the hello that is no proof ends the connection');
  assert.equal(ws.sent.length, 1, 'and nothing but the hello was ever said');

  // A proof made with another token, or of another nonce.
  for (const wrong of [(nonce) => mac('server', [CHALLENGE, nonce], 'cd'.repeat(32)), (nonce) => mac('client', [CHALLENGE, nonce]), () => 'x', () => undefined]) {
    const t = setup();
    const sock = await challenged(t);
    await sock.say({ ok: true, mac: wrong(sock.sent[0].nonce), proxy: '127.0.0.1:9999' });
    await settle();
    assert.equal(sock.closedByUs, true);
    assert.equal(t.bridge.status().state, 'refused');
    await sock.say({ id: 2, cmd: 'cookies', url: 'https://shop.test/' });
    await settle();
    assert.equal(t.done.length, 0);
  }
});

test('commands are obeyed one shape at a time, and nothing sent is ever run', async () => {
  const s = setup();
  const ws = await paired(s);
  assert.equal(s.bridge.status().state, 'connected');
  assert.equal(s.chrome.fake.store.bridge_proxy, '127.0.0.1:9999');

  await ws.say({ id: 7, cmd: 'cookies', url: 'https://shop.test/' });
  await ws.say({ id: 8, cmd: 'proxy', on: true, hosts: ['shop.test'] });
  await ws.say({ id: 9, cmd: 'fetch', request: { method: 'GET', url: 'https://shop.test/' }, marker: null });
  await settle();
  assert.deepEqual(s.done.map((c) => c.cmd), ['cookies', 'proxy', 'fetch']);
  const replies = ws.sent.filter((m) => 'id' in m);
  assert.deepEqual(replies.map((m) => [m.id, m.ok]), [[7, true], [8, true], [9, true]]);

  const before = s.done.length;
  const refused = [
    { id: 10, cmd: 'eval', code: 'globalThis.pwned = 1' },
    { id: 11, cmd: 'cookies' },
    { id: 12, cmd: 'cookies', url: 'https://shop.test/', extra: 1 },
    { id: 13, cmd: 'proxy', on: 'yes', hosts: [] },
    { id: 14, cmd: 'proxy', on: true, hosts: ['a"; evil()'] },
    { id: 15, cmd: 'fetch', request: 'https://shop.test/' },
    { id: 16, cmd: 'constructor' },
    { id: 17, cmd: '__proto__' },
    { id: 1.5, cmd: 'cookies', url: 'https://shop.test/' },
  ];
  for (const command of refused) await ws.say(command);
  await ws.say('not json at all');
  await ws.say('[1,2,3]');
  await ws.say({ cmd: 'cookies', url: 'https://shop.test/' });
  await settle();
  assert.equal(s.done.length, before, 'none of them reached a handler');
  assert.equal(globalThis.pwned, undefined);
  const said = ws.sent.filter((m) => 'id' in m && m.id >= 10);
  assert.deepEqual(said.map((m) => [m.id, m.ok]), [[10, false], [11, false], [12, false], [13, false], [14, false], [15, false], [16, false], [17, false]]);

  // A handler that throws is an answer, not a crash.
  const t = setup({ handlers: { cookies: async () => { throw new Error('boom'); } } });
  const sock = await paired(t);
  await sock.say({ id: 1, cmd: 'cookies', url: 'https://shop.test/' });
  await settle();
  assert.deepEqual(sock.sent.at(-1), { id: 1, ok: false, error: 'Error: boom' });
});

test('a keepalive goes out every 20 seconds, and a lost connection is tried again with backoff', async () => {
  const s = setup();
  const ws = await paired(s);
  assert.equal(KEEPALIVE_MS, 20000);
  const pings = () => ws.sent.filter((m) => m.event === 'ping').length;
  await s.timers.advance(19_999);
  assert.equal(pings(), 0);
  await s.timers.advance(1);
  assert.equal(pings(), 1);
  await s.timers.advance(40_000);
  assert.equal(pings(), 3);

  ws.drop();
  await settle();
  assert.equal(s.bridge.status().state, 'disconnected');
  assert.deepEqual(BACKOFF_MS, [1000, 2000, 4000, 8000, 16000, 20000]);
  assert.ok(Math.max(...BACKOFF_MS) < 30000, 'every wait is shorter than the worker\'s idle limit');
  // Each failed try waits longer than the one before, up to 20 s, and then keeps trying.
  const waits = [];
  for (let i = 0; i < 8; i++) {
    const made = s.sockets.made.length;
    const began = s.timers.now();
    while (s.sockets.made.length === made) await s.timers.advance(500);
    waits.push(s.timers.now() - began);
    s.sockets.made.at(-1).drop();
    await settle();
  }
  assert.deepEqual(waits, [1000, 2000, 4000, 8000, 16000, 20000, 20000, 20000]);
  // No keepalive is sent into a connection that is gone.
  const sentBefore = ws.sent.length;
  await s.timers.advance(60_000);
  assert.equal(ws.sent.length, sentBefore);

  // Once it is paired again the waits start over.
  const again = await paired(s);
  again.drop();
  await settle();
  const made = s.sockets.made.length;
  await s.timers.advance(1000);
  assert.equal(s.sockets.made.length, made + 1);
});

test('the state the popup shows is told to the proxy', async () => {
  const s = setup();
  const ws = await paired(s);
  await s.bridge.tell({ proxy: { on: true, hosts: [] } });
  assert.deepEqual(ws.sent.at(-1), { event: 'state', proxy: { on: true, hosts: [] } });
  // And said to nobody when there is nobody.
  ws.drop();
  await s.bridge.tell({ proxy: { on: false, hosts: [] } });
});
