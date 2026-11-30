import test from 'node:test';
import assert from 'node:assert/strict';
import { fakeChrome } from '../testing/fake-chrome.mjs';
import { createProxySwitch, pacFor, isHostPattern, parseServer, CHECKS_BEFORE_OFF, covers } from '../lib/proxy.js';

const SERVER = '127.0.0.1:9999';

test('proxy_on_sets_a_fixed_server_and_off_restores_what_was_there', async () => {
  const before = { mode: 'pac_script', pacScript: { url: 'http://corp.example/proxy.pac', mandatory: false } };
  const chrome = fakeChrome({ proxy: { value: before, levelOfControl: 'controllable_by_this_extension' } });
  const sw = createProxySwitch(chrome);

  const on = await sw.on({ server: SERVER, hosts: [] });
  assert.equal(on.on, true);
  const set = chrome.fake.calls.filter(([name]) => name === 'proxy.set');
  assert.equal(set.length, 1);
  assert.deepEqual(set[0][1], {
    value: { mode: 'fixed_servers', rules: { singleProxy: { scheme: 'http', host: '127.0.0.1', port: 9999 }, bypassList: [] } },
    scope: 'regular',
  });
  // What was there was read, and kept, before the first set.
  const order = chrome.fake.calls.map(([name, arg]) => (name === 'storage.set' ? `storage.set:${Object.keys(arg)}` : name));
  assert.ok(order.indexOf('proxy.get') < order.indexOf('storage.set:proxy_saved'), order.join(' '));
  assert.ok(order.indexOf('storage.set:proxy_saved') < order.indexOf('proxy.set'), order.join(' '));
  assert.deepEqual(chrome.fake.store.proxy_saved, { levelOfControl: 'controllable_by_this_extension', value: before });
  // It shows.
  assert.equal(chrome.action.badge.text, 'ON');
  assert.match(chrome.action.badge.title, /through Geist at 127\.0\.0\.1:9999/);

  // Switched on a second time (another host list): what is kept is still what was there
  // before the first, not the extension's own setting.
  await sw.on({ server: SERVER, hosts: ['shop.test'] });
  assert.deepEqual(chrome.fake.store.proxy_saved.value, before);

  const off = await sw.off();
  assert.equal(off.on, false);
  assert.equal(off.restored, true);
  // The setting was not the extension's before: it is given back, not set to a copy.
  assert.deepEqual(chrome.fake.calls.filter(([name]) => name === 'proxy.clear').map(([, arg]) => arg), [{ scope: 'regular' }]);
  assert.deepEqual(chrome.fake.setting, { value: before, levelOfControl: 'controllable_by_this_extension' });
  assert.equal(chrome.fake.store.proxy_saved, undefined);
  assert.equal(chrome.action.badge.text, '');
});

test('a setting the extension itself held before is put back by value', async () => {
  const mine = { mode: 'fixed_servers', rules: { singleProxy: { scheme: 'http', host: '10.0.0.9', port: 3128 } } };
  const chrome = fakeChrome({ proxy: { value: mine, levelOfControl: 'controlled_by_this_extension' } });
  const sw = createProxySwitch(chrome);
  await sw.on({ server: SERVER, hosts: [] });
  const off = await sw.off();
  assert.equal(off.restored, true);
  assert.deepEqual(chrome.fake.setting.value, mine);
  assert.equal(chrome.fake.calls.filter(([name]) => name === 'proxy.clear').length, 0);
});

test('a setting that is not the extension\'s to change is left alone', async () => {
  for (const levelOfControl of ['not_controllable', 'controlled_by_other_extensions']) {
    const chrome = fakeChrome({ proxy: { value: { mode: 'direct' }, levelOfControl } });
    const sw = createProxySwitch(chrome);
    await assert.rejects(sw.on({ server: SERVER, hosts: [] }), /policy|another extension/);
    assert.equal(chrome.fake.calls.filter(([name]) => name === 'proxy.set').length, 0);
    assert.equal(chrome.fake.store.proxy_saved, undefined);
    assert.equal((await sw.state()).on, false);
  }
});

test('only a proxy on this machine is ever set, and only real host names', async () => {
  const chrome = fakeChrome();
  const sw = createProxySwitch(chrome);
  for (const server of ['evil.example:9999', '10.0.0.1:9999', '127.0.0.1', '127.0.0.1:0', '127.0.0.1:99999', 'http://127.0.0.1:9999', '']) {
    await assert.rejects(sw.on({ server, hosts: [] }), /127\.0\.0\.1/, server);
  }
  await assert.rejects(sw.on({ server: SERVER, hosts: ['shop.test"; return "PROXY evil.example:1'] }), /host/);
  assert.equal(chrome.fake.calls.filter(([name]) => name === 'proxy.set').length, 0);
  assert.deepEqual(parseServer('localhost:9999'), { host: 'localhost', port: 9999 });
  assert.equal(isHostPattern('*.shop.test'), true);
  assert.equal(isHostPattern('shop.test/'), false);
});

test('a host list becomes a PAC script that sends only those hosts to the proxy', async () => {
  const chrome = fakeChrome();
  const sw = createProxySwitch(chrome);
  await sw.on({ server: SERVER, hosts: ['shop.test', '*.cdn.test'] });
  const [, { value }] = chrome.fake.calls.find(([name]) => name === 'proxy.set');
  assert.equal(value.mode, 'pac_script');
  assert.equal(value.pacScript.mandatory, true);
  // The script is made of names that were checked, and can be run to see what it says.
  const find = new Function(`${value.pacScript.data}; return FindProxyForURL;`)();
  assert.equal(find('https://shop.test/a', 'shop.test'), 'PROXY 127.0.0.1:9999');
  assert.equal(find('https://SHOP.test/a', 'SHOP.test'), 'PROXY 127.0.0.1:9999');
  assert.equal(find('https://img.cdn.test/a', 'img.cdn.test'), 'PROXY 127.0.0.1:9999');
  assert.equal(find('https://cdn.test/', 'cdn.test'), 'DIRECT');
  assert.equal(find('https://notshop.test/', 'notshop.test'), 'DIRECT');
  assert.equal(find('https://bank.example/', 'bank.example'), 'DIRECT');
  assert.equal(find('http://geist.proxy/', 'geist.proxy'), 'PROXY 127.0.0.1:9999');
  assert.equal(pacFor(['shop.test'], { host: '127.0.0.1', port: 9999 }), value.pacScript.data.replace('"*.cdn.test",', '').replace(',"*.cdn.test"', ''));
  assert.equal(chrome.action.badge.text, 'ON');
  assert.match(chrome.action.badge.title, /shop\.test/);
});

test('after three failed health checks the switch turns itself off and says so', async () => {
  const chrome = fakeChrome();
  let alive = true;
  let probes = 0;
  const sw = createProxySwitch(chrome, { probe: async () => (probes++, alive), wait: async () => {} });
  await sw.on({ server: SERVER, hosts: [] });

  assert.equal((await sw.verify()).on, true);
  assert.equal(probes, 1, 'a proxy that answers is asked once');

  alive = false;
  probes = 0;
  const state = await sw.verify();
  assert.equal(probes, CHECKS_BEFORE_OFF);
  assert.equal(CHECKS_BEFORE_OFF, 3);
  assert.equal(state.on, false);
  assert.match(state.note, /switched itself off.*127\.0\.0\.1:9999 did not answer 3 times/);
  assert.equal(chrome.fake.setting.levelOfControl, 'controllable_by_this_extension');
  assert.deepEqual(chrome.fake.setting.value, { mode: 'system' });
  assert.equal(chrome.action.badge.text, '!');
  // The note stays until the switch is used again.
  assert.match((await sw.state()).note, /switched itself off/);
  alive = true;
  assert.equal((await sw.on({ server: SERVER, hosts: [] })).note, null);
});

test('a single failed check is said and changes nothing yet', async () => {
  const chrome = fakeChrome();
  const sw = createProxySwitch(chrome, { probe: async () => false, wait: async () => {} });
  await sw.on({ server: SERVER, hosts: [] });
  const state = await sw.check();
  assert.equal(state.on, true);
  assert.equal(state.answers, false);
  assert.equal(state.fails, 1);
});

test('what a restart finds is put straight', async () => {
  // The switch says on, and Chrome's setting is no longer the extension's.
  const chrome = fakeChrome({ storage: { proxy: { on: true, hosts: [], server: SERVER, fails: 0, note: null }, proxy_saved: { levelOfControl: 'controllable_by_this_extension', value: { mode: 'system' } } } });
  const sw = createProxySwitch(chrome);
  const state = await sw.sync();
  assert.equal(state.on, false);
  assert.match(state.note, /no longer/);
  // The switch says off, and the setting is still held: it is given back.
  const stale = fakeChrome({ proxy: { value: { mode: 'direct' }, levelOfControl: 'controllable_by_this_extension' } });
  const sw2 = createProxySwitch(stale);
  await sw2.on({ server: SERVER, hosts: [] });
  await stale.storage.local.set({ proxy: { on: false, hosts: [], server: SERVER, fails: 0, note: null } });
  await sw2.sync();
  assert.equal(stale.fake.setting.levelOfControl, 'controllable_by_this_extension');
  assert.deepEqual(stale.fake.setting.value, { mode: 'direct' });
});

test('covers() leaves out what Chrome never sends through a proxy (its implicit bypass rules)', () => {
  const every = { on: true, hosts: [] };
  // net/docs/proxy.md: localhost, *.localhost, [::1], 127.0.0.1/8, 169.254/16, [FE80::]/10,
  // 0.0.0.0, [::] and [::ffff:0.0.0.0].
  for (const url of ['http://localhost/', 'http://LocalHost./x', 'http://app.localhost:3000/', 'http://127.0.0.1/', 'http://127.8.9.10/', 'http://[::1]/', 'http://169.254.169.254/', 'http://[fe80::1]/', 'http://[febf::1]/', 'http://0.0.0.0/', 'http://[::]/', 'http://[::ffff:0.0.0.0]/']) {
    assert.equal(covers(every, url), false, url);
  }
  for (const url of ['https://shop.test/', 'http://10.0.0.1/', 'http://128.0.0.1/', 'http://169.255.0.1/', 'http://[2001:db8::1]/', 'http://[fec0::1]/', 'http://localhost.example.com/', 'http://[::ffff:127.0.0.1]/', 'http://geist.proxy/']) {
    assert.equal(covers(every, url), true, url);
  }
  // With a host list: only those, and never a bypassed one.
  const some = { on: true, hosts: ['*.localhost', 'shop.test'] };
  assert.equal(covers(some, 'http://app.localhost/'), false);
  assert.equal(covers(some, 'https://shop.test/'), true);
  assert.equal(covers(some, 'https://other.test/'), false);
  assert.equal(covers({ on: false, hosts: [] }, 'https://shop.test/'), false);
});
