import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, extname } from 'node:path';

const root = fileURLToPath(new URL('..', import.meta.url));
const manifest = JSON.parse(readFileSync(join(root, 'manifest.json'), 'utf8'));

/** Every file the extension ships: not its tests and tools. */
function shipped(dir = root) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return ['test', 'testing', 'tools'].includes(name) ? [] : shipped(path);
    return [path];
  });
}

test('the manifest asks for exactly what the extension needs', () => {
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.permissions, ['proxy', 'cookies', 'storage', 'declarativeNetRequestWithHostAccess']);
  assert.equal(manifest.host_permissions, undefined, 'no site is read before the person says so');
  assert.deepEqual(manifest.optional_host_permissions, ['<all_urls>']);
  assert.equal(manifest.optional_permissions, undefined);
  assert.equal(manifest.content_scripts, undefined);
  assert.equal(manifest.externally_connectable, undefined);
  assert.equal(manifest.web_accessible_resources, undefined);
  assert.equal(manifest.sandbox, undefined);
  assert.deepEqual(manifest.background, { service_worker: 'service_worker.js', type: 'module' });
  assert.ok(Number(manifest.minimum_chrome_version) >= 116, 'a WebSocket keeps the service worker alive from Chrome 116');
});

test('the content security policy lets in no code and no place to send data but the ones named', () => {
  const policy = Object.fromEntries(manifest.content_security_policy.extension_pages.split(';').map((part) => part.trim()).filter(Boolean).map((part) => {
    const [name, ...values] = part.split(/\s+/);
    return [name, values];
  }));
  assert.deepEqual(policy['default-src'], ["'none'"]);
  assert.deepEqual(policy['script-src'], ["'self'"]);
  assert.deepEqual(policy['object-src'], ["'self'"]);
  assert.deepEqual(policy['connect-src'], ['ws://127.0.0.1:*', 'http:', 'https:']);
  for (const values of Object.values(policy)) {
    for (const value of values) assert.ok(!/unsafe|wasm|data:|blob:|\*$/.test(value) || value === 'ws://127.0.0.1:*', value);
  }
});

test('no shipped file evaluates code, loads anything remote or writes HTML from data', () => {
  const files = shipped();
  const code = files.filter((path) => ['.js', '.html'].includes(extname(path)));
  assert.ok(code.length >= 8, code.join('\n'));
  for (const path of code) {
    const text = readFileSync(path, 'utf8');
    for (const banned of [/\beval\s*\(/, /new\s+Function\b/, /\bFunction\s*\(/, /setTimeout\s*\(\s*['"`]/, /setInterval\s*\(\s*['"`]/, /\bimport\s*\(/, /importScripts/, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/, /<script(?![^>]*\bsrc="[a-z_.\/-]+")[^>]*>/i, /\son[a-z]+\s*=\s*["']/i, /chrome\.scripting|chrome\.tabs\.executeScript|chrome\.debugger/]) {
      assert.ok(!banned.test(text), `${path} matches ${banned}`);
    }
    // The only addresses written down are this machine's and the proxy's own page.
    for (const [url] of text.matchAll(/\b(?:https?|wss?):\/\/[^\s'"`<>)]+/g)) {
      assert.ok(/^(ws:\/\/127\.0\.0\.1:\$\{|http:\/\/geist\.proxy\/|http:\/\/127\.0\.0\.1:\$\{|https?:\/\/\$\{)/.test(url), `${path} names ${url}`);
    }
  }
  // Every file the manifest and the pages name is there.
  const names = files.map((path) => path.slice(root.length));
  for (const wanted of ['service_worker.js', 'popup.html', 'popup.js', 'options.html', 'options.js', manifest.action.default_popup, manifest.options_ui.page, ...Object.values(manifest.icons), ...Object.values(manifest.action.default_icon)]) {
    assert.ok(names.includes(wanted), `${wanted} is missing`);
  }
});

test('the icons are PNGs of the sizes they claim', () => {
  for (const [size, path] of [...Object.entries(manifest.icons), ...Object.entries(manifest.action.default_icon)]) {
    const png = readFileSync(join(root, path));
    assert.deepEqual([...png.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], path);
    assert.equal(png.readUInt32BE(16), Number(size), path);
    assert.equal(png.readUInt32BE(20), Number(size), path);
  }
});
