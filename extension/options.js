// The options: the token, where the proxy is, and the host list.

import { isToken, portOf } from './lib/bridge.js';
import { isHostPattern, parseServer } from './lib/proxy.js';

const $ = (id) => document.getElementById(id);
const say = (text, bad = false) => {
  $('said').textContent = text;
  $('said').className = bad ? 'warn' : '';
};

/** `shop.test` → `*://shop.test/*`; `*.shop.test` → `*://*.shop.test/*`. */
const origin = (host) => `*://${host}/*`;

async function load() {
  const stored = await chrome.storage.local.get(['bridge_token', 'bridge_port', 'proxy_server', 'hosts', 'only_hosts', 'narrow']);
  $('token').value = stored.bridge_token ?? '';
  $('port').value = String(portOf(stored.bridge_port ?? 7778));
  $('server').value = stored.proxy_server ?? '127.0.0.1:9999';
  $('hosts').value = (stored.hosts ?? []).join('\n');
  $('only-hosts').checked = !!stored.only_hosts;
  $('narrow').checked = !!stored.narrow;
}

$('save').addEventListener('click', async () => {
  const token = $('token').value.trim();
  const port = Number($('port').value);
  const server = $('server').value.trim();
  const hosts = $('hosts').value.split('\n').map((line) => line.trim().toLowerCase()).filter(Boolean);
  if (token && !isToken(token)) return say('That is not a token: it is 64 characters, 0-9 and a-f.', true);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return say('The port must be a number from 1 to 65535.', true);
  if (!parseServer(server)) return say('The proxy must be on this machine: 127.0.0.1:PORT.', true);
  const bad = hosts.find((host) => !isHostPattern(host));
  if (bad !== undefined) return say(`"${bad}" is not a host name. Write shop.example.com or *.example.com.`, true);
  const narrow = $('narrow').checked;
  if (narrow && hosts.length === 0) return say('To narrow the access to a host list, the list needs a host.', true);

  // Access first, while this is still the click Chrome wants to see.
  if (narrow) {
    const granted = await chrome.permissions.request({ origins: hosts.map(origin) });
    if (!granted) return say('Chrome did not grant access to these hosts; nothing was saved.', true);
    await chrome.permissions.remove({ origins: ['<all_urls>'] });
  }
  await chrome.storage.local.set({ bridge_port: port, proxy_server: server, hosts, only_hosts: $('only-hosts').checked && hosts.length > 0, narrow });
  if (token) await chrome.storage.local.set({ bridge_token: token });
  else await chrome.storage.local.remove('bridge_token');
  say(token ? 'Saved. The extension connects to the proxy now; the popup says how that went.' : 'Saved. Without a token the extension is not connected to any proxy.');
});

load();
