import test from 'node:test';
import assert from 'node:assert/strict';
import { fakeChrome } from '../testing/fake-chrome.mjs';
import { cookiesFor } from '../lib/cookies.js';

const cookie = (name, more = {}) => ({ name, value: `${name}-value`, domain: 'shop.test', hostOnly: true, path: '/', secure: false, httpOnly: false, sameSite: 'unspecified', session: true, storeId: '0', ...more });

const JAR = [
  cookie('sid', { httpOnly: true, secure: true, sameSite: 'lax' }),
  cookie('theme'),
  cookie('cart', { path: '/cart', sameSite: 'strict' }),
  cookie('admin', { path: '/admin' }),
  cookie('wide', { domain: '.shop.test', hostOnly: false, sameSite: 'no_restriction', secure: true }),
  cookie('api', { domain: 'api.shop.test' }),
  cookie('chips', { secure: true, partitionKey: { topLevelSite: 'https://shop.test' } }),
  cookie('embedded', { secure: true, partitionKey: { topLevelSite: 'https://news.example' } }),
  cookie('elsewhere', { domain: 'bank.test' }),
];

test('cookies_for_a_url_include_httponly_and_partitioned_ones', async () => {
  const chrome = fakeChrome({ cookies: JAR, granted: ['*://shop.test/*'] });
  const reply = await cookiesFor(chrome, 'https://shop.test/cart/items?x=1');
  assert.equal(reply.ok, true);
  // Longest path first, as Chrome sends them; the HttpOnly one and the one partitioned
  // for this very site among them.
  assert.deepEqual(reply.cookies.map((c) => c.name), ['cart', 'sid', 'theme', 'wide', 'chips']);
  assert.equal(reply.header, 'cart=cart-value; sid=sid-value; theme=theme-value; wide=wide-value; chips=chips-value');
  const sid = reply.cookies.find((c) => c.name === 'sid');
  assert.deepEqual({ httpOnly: sid.httpOnly, secure: sid.secure, sameSite: sid.sameSite, partitionKey: sid.partitionKey }, { httpOnly: true, secure: true, sameSite: 'lax', partitionKey: null });
  assert.deepEqual(reply.cookies.find((c) => c.name === 'chips').partitionKey, { topLevelSite: 'https://shop.test' });
  // What the site has and this URL does not get, with the reason; no values.
  assert.deepEqual(reply.left_out, [
    { name: 'admin', domain: 'shop.test', path: '/admin', why: 'its path /admin does not match /cart/items' },
    { name: 'embedded', domain: 'shop.test', path: '/', why: 'it is partitioned for https://news.example' },
  ]);
  assert.ok(!JSON.stringify(reply.left_out).includes('-value'));
  // Another site's cookies, and a subdomain's, are not this URL's business at all.
  assert.ok(!JSON.stringify(reply).includes('elsewhere') && !JSON.stringify(reply).includes('api-value'));

  const plain = await cookiesFor(chrome, 'http://shop.test/');
  assert.deepEqual(plain.cookies.map((c) => c.name), ['theme']);
  assert.deepEqual(plain.left_out.map((c) => [c.name, c.why]).filter(([, why]) => /Secure/.test(why)).map(([name]) => name), ['sid', 'wide', 'chips', 'embedded']);
});

test('cookies are read only for http(s) URLs of sites the extension was given', async () => {
  const chrome = fakeChrome({ cookies: JAR, granted: ['*://shop.test/*'] });
  const refused = await cookiesFor(chrome, 'https://bank.test/');
  assert.equal(refused.ok, false);
  assert.match(refused.error, /no access to bank\.test/);
  for (const url of ['file:///etc/passwd', 'chrome://settings', 'javascript:1', 'nonsense', 42, null]) {
    const reply = await cookiesFor(chrome, url);
    assert.equal(reply.ok, false, String(url));
  }
  assert.deepEqual(chrome.fake.calls.filter(([name]) => name === 'cookies.getAll'), []);
});

test('a Chrome that does not take an empty partition key still answers', async () => {
  const chrome = fakeChrome({ cookies: JAR, granted: ['<all_urls>'] });
  const real = chrome.cookies.getAll;
  chrome.cookies.getAll = async (details) => {
    if (details.partitionKey) throw new Error('Invalid value for partitionKey');
    return real(details);
  };
  const reply = await cookiesFor(chrome, 'https://shop.test/');
  assert.equal(reply.ok, true);
  assert.deepEqual(reply.cookies.map((c) => c.name), ['sid', 'theme', 'wide']);
  assert.match(reply.note, /partitioned cookies could not be read/);
});
