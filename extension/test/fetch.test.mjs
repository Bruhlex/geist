import test from 'node:test';
import assert from 'node:assert/strict';
import { fakeChrome } from '../testing/fake-chrome.mjs';
import { runFetch, validateFetch, BODY_CAP } from '../lib/fetch.js';
import { fate, splitHeaders, MARKER_HEADER } from '../lib/headers.js';

const ALL = { granted: ['<all_urls>'] };

/** A `fetch` that records what it was asked and answers `answer`. */
function recording(answer = () => new Response('ok', { status: 200, headers: { 'content-type': 'text/plain' } })) {
  const asked = [];
  const fetch = async (url, init) => {
    asked.push({ url, init, headers: [...new Headers(init.headers)] });
    return answer(url, init);
  };
  return { fetch, asked };
}

test('forbidden_headers_are_reported_not_dropped', async () => {
  const chrome = fakeChrome(ALL);
  const { fetch, asked } = recording();
  const reply = await runFetch(chrome, {
    request: {
      method: 'POST',
      url: 'https://shop.test/cart?x=1',
      headers: [['X-Api-Key', 'k'], ['Cookie', 'a=b'], ['Origin', 'https://shop.test'], ['Referer', 'https://shop.test/p'], ['Host', 'other.test'], ['Sec-Fetch-Site', 'same-origin'], ['Content-Length', '2'], ['User-Agent', 'curl/8'], ['Accept', 'application/json']],
      body_b64: 'aGk=',
    },
    marker: null,
  }, { fetch, proxied: () => false });
  assert.equal(reply.ok, true);
  // fetch got only what fetch takes.
  assert.deepEqual(asked[0].headers, [['accept', 'application/json'], ['x-api-key', 'k']]);
  assert.equal(asked[0].init.credentials, 'include');
  assert.equal(asked[0].init.method, 'POST');
  assert.equal(Buffer.from(asked[0].init.body).toString(), 'hi');
  // What Chrome keeps to itself is named, each with its reason.
  assert.deepEqual(reply.not_set.map((h) => h.name), ['Cookie', 'Host', 'Sec-Fetch-Site', 'Content-Length']);
  for (const lost of reply.not_set) assert.ok(lost.why.length > 10, JSON.stringify(lost));
  // What fetch refuses and a rule can set went into a rule.
  assert.deepEqual(reply.by_rule, ['Origin', 'Referer', 'User-Agent']);
  assert.equal(fate('cookie').kind, 'chromes');
  assert.equal(fate('X-HTTP-Method-Override', 'TRACE').kind, 'rule');
  assert.equal(fate('X-HTTP-Method-Override', 'PUT').kind, 'sent');
  assert.deepEqual(splitHeaders([[':authority', 'a'], ['proxy-authorization', 'x'], [MARKER_HEADER, 'm']]).direct, []);
});

test('dnr_rules_are_removed_after_the_request_even_when_it_fails', async () => {
  const chrome = fakeChrome(ALL);
  let during = null;
  const failing = async () => {
    during = await chrome.declarativeNetRequest.getSessionRules();
    throw new TypeError('Failed to fetch');
  };
  const reply = await runFetch(chrome, { request: { method: 'GET', url: 'https://shop.test/a|b^c*?q=1#frag', headers: [['Origin', 'https://a.test'], ['Referer', 'https://a.test/x']] }, marker: null }, { fetch: failing, proxied: () => false });
  assert.equal(reply.ok, false);
  assert.match(reply.error, /Failed to fetch/);
  // While the request ran there was one rule, for that URL, that method and requests of
  // no tab; afterwards there is none.
  assert.equal(during.length, 1);
  assert.deepEqual(during[0].action, {
    type: 'modifyHeaders',
    requestHeaders: [{ header: 'Origin', operation: 'set', value: 'https://a.test' }, { header: 'Referer', operation: 'set', value: 'https://a.test/x' }],
  });
  // The URL as Chrome requests it: without its fragment.
  const requested = new URL('https://shop.test/a|b^c*?q=1');
  assert.deepEqual(during[0].condition, { urlFilter: `|${requested.href}|`, isUrlFilterCaseSensitive: true, requestMethods: ['get'], tabIds: [-1] });
  assert.deepEqual(await chrome.declarativeNetRequest.getSessionRules(), []);

  // Also when it goes well, and when two run at once each has a rule of its own.
  const { fetch } = recording();
  const two = await Promise.all([1, 2].map((n) => runFetch(chrome, { request: { method: 'PURGE', url: `https://shop.test/${n}`, headers: [['Origin', 'https://a.test']] }, marker: null }, { fetch, proxied: () => false })));
  assert.deepEqual(two.map((r) => r.ok), [true, true]);
  assert.deepEqual(await chrome.declarativeNetRequest.getSessionRules(), []);
  const added = chrome.fake.calls.filter(([name, arg]) => name === 'dnr.update' && arg.addRules.length).map(([, arg]) => arg.addRules[0]);
  assert.equal(new Set(added.map((rule) => rule.id)).size, added.length);
  assert.deepEqual(added.at(-1).condition.requestMethods, ['other']);

  // No rule at all for a request that needs none.
  const before = chrome.fake.calls.length;
  await runFetch(chrome, { request: { method: 'GET', url: 'https://shop.test/plain', headers: [['Accept', '*/*']] }, marker: null }, { fetch, proxied: () => false });
  assert.equal(chrome.fake.calls.slice(before).filter(([name]) => name === 'dnr.update').length, 0);
});

test('a command that is not a well-formed fetch is refused before anything is done', async () => {
  const chrome = fakeChrome(ALL);
  const { fetch, asked } = recording();
  const bad = [
    { request: { method: 'GET', url: 'file:///etc/passwd' } },
    { request: { method: 'GET', url: 'javascript:alert(1)' } },
    { request: { method: 'GET', url: 'chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html' } },
    { request: { method: 'GET', url: 'ws://shop.test/' } },
    { request: { method: 'GET', url: 'not a url' } },
    { request: { method: 'GE T', url: 'https://shop.test/' } },
    { request: { method: 'TRACE', url: 'https://shop.test/' } },
    { request: { method: 'GET', url: 'https://shop.test/', headers: [['X-A', 'a\r\nX-B: b']] } },
    { request: { method: 'GET', url: 'https://shop.test/', headers: [['X A', 'a']] } },
    { request: { method: 'GET', url: 'https://shop.test/', headers: 'X-A: a' } },
    { request: { method: 'GET', url: 'https://shop.test/', body_b64: 'aGk=' } },
    { request: { method: 'POST', url: 'https://shop.test/', body_b64: '***' } },
    { request: { method: 'POST', url: 'https://shop.test/', body_b64: 'A'.repeat(Math.ceil(BODY_CAP / 3) * 4 + 8) } },
    { request: { method: 'GET', url: 'https://shop.test/' }, marker: 'not-hex' },
    { request: { method: 'GET', url: 'https://shop.test/' }, code: 'fetch("https://evil.example")' },
    { request: 'https://shop.test/' },
    {},
  ];
  for (const command of bad) {
    assert.throws(() => validateFetch(command), undefined, JSON.stringify(command).slice(0, 80));
    const reply = await runFetch(chrome, command, { fetch, proxied: () => true });
    assert.equal(reply.ok, false, JSON.stringify(command).slice(0, 80));
  }
  assert.equal(asked.length, 0, 'nothing was fetched');
  assert.equal(chrome.fake.calls.filter(([name]) => name === 'dnr.update').length, 0);
});

test('a site the extension was not given is not fetched', async () => {
  const chrome = fakeChrome({ granted: ['*://shop.test/*'] });
  const { fetch, asked } = recording();
  const reply = await runFetch(chrome, { request: { method: 'GET', url: 'https://bank.test/' }, marker: null }, { fetch, proxied: () => false });
  assert.equal(reply.ok, false);
  assert.match(reply.error, /no access to bank\.test/);
  assert.equal(asked.length, 0);
  assert.equal((await runFetch(chrome, { request: { method: 'GET', url: 'https://shop.test/' }, marker: null }, { fetch, proxied: () => false })).ok, true);
});

test('the marker is sent only when Chrome is going through the proxy for that host', async () => {
  const chrome = fakeChrome(ALL);
  const marker = '00112233445566778899aabbccddeeff';
  const through = recording();
  const yes = await runFetch(chrome, { request: { method: 'GET', url: 'https://shop.test/' }, marker }, { fetch: through.fetch, proxied: (url) => new URL(url).hostname === 'shop.test' });
  assert.equal(yes.marker_sent, true);
  assert.deepEqual(through.asked[0].headers, [[MARKER_HEADER, marker]]);
  const past = recording();
  const no = await runFetch(chrome, { request: { method: 'GET', url: 'https://other.test/' }, marker }, { fetch: past.fetch, proxied: (url) => new URL(url).hostname === 'shop.test' });
  assert.equal(no.marker_sent, false);
  assert.deepEqual(past.asked[0].headers, [], 'a site Chrome reaches directly never sees the marker');
});

test('the answer comes back whole up to the cap, and says when it was cut', async () => {
  const chrome = fakeChrome(ALL);
  const bytes = new Uint8Array(BODY_CAP + 1000).fill(65);
  const big = recording(() => new Response(bytes, { status: 206, statusText: 'Partial Content', headers: { 'x-a': '1' } }));
  const reply = await runFetch(chrome, { request: { method: 'GET', url: 'https://shop.test/big' }, marker: null }, { fetch: big.fetch, proxied: () => false });
  assert.equal(reply.ok, true);
  assert.equal(reply.response.status, 206);
  assert.equal(reply.response.truncated, true);
  assert.equal(Buffer.from(reply.response.body_b64, 'base64').length, BODY_CAP);
  assert.deepEqual(reply.response.headers.find(([name]) => name === 'x-a'), ['x-a', '1']);

  const small = recording(() => new Response(new Uint8Array([0, 255, 10, 13]), { status: 200 }));
  const exact = await runFetch(chrome, { request: { method: 'GET', url: 'https://shop.test/bin' }, marker: null }, { fetch: small.fetch, proxied: () => false });
  assert.equal(exact.response.truncated, false);
  assert.deepEqual([...Buffer.from(exact.response.body_b64, 'base64')], [0, 255, 10, 13]);
});

test('with the marker on, a redirect is not followed: the marker goes to no other hop', async () => {
  const chrome = fakeChrome(ALL);
  const marker = '00112233445566778899aabbccddeeff';
  // What Chrome's fetch hands back for `redirect: 'manual'`: an opaque redirect, which
  // does not say where it points.
  const opaque = { type: 'opaqueredirect', status: 0, statusText: '', url: 'https://shop.test/login', redirected: false, headers: new Headers(), body: null };
  const through = recording((url, init) => (init.redirect === 'manual' ? opaque : new Response('followed', { status: 200 })));
  const reply = await runFetch(chrome, { request: { method: 'POST', url: 'https://shop.test/login', body_b64: 'aGk=' }, marker }, { fetch: through.fetch, proxied: (url) => new URL(url).hostname === 'shop.test' });
  assert.equal(through.asked.length, 1, 'one request, and no hop after it');
  assert.equal(through.asked[0].init.redirect, 'manual');
  assert.deepEqual(through.asked[0].headers, [[MARKER_HEADER, marker]]);
  assert.equal(reply.ok, true, JSON.stringify(reply));
  assert.equal(reply.marker_sent, true);
  assert.equal(reply.response.redirect_not_followed, true, JSON.stringify(reply));

  // Without the marker nothing can go astray: redirects are followed as Chrome does.
  const direct = recording();
  const plain = await runFetch(chrome, { request: { method: 'GET', url: 'https://other.test/' }, marker }, { fetch: direct.fetch, proxied: (url) => new URL(url).hostname === 'shop.test' });
  assert.equal(direct.asked[0].init.redirect, 'follow');
  assert.equal(plain.response.redirect_not_followed, undefined);
});
