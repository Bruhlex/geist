// The extension's background: it keeps the connection to Geist, answers what the
// proxy asks through it, and holds the proxy switch. Everything it does is in `lib/`;
// this file only ties those parts to Chrome's events.
//
// It takes orders from two places and no others: the one WebSocket it opened to this
// machine (`lib/bridge.js`), and the extension's own popup and options pages. There are no
// content scripts, and no page of the web can send it a message.

import { createBridge } from './lib/bridge.js';
import { createProxySwitch, covers, isHostPattern, parseServer } from './lib/proxy.js';
import { cookiesFor } from './lib/cookies.js';
import { clearRules, runFetch } from './lib/fetch.js';

const DEFAULT_SERVER = '127.0.0.1:8888';

function browserName() {
  const brands = navigator.userAgentData?.brands ?? [];
  const brand = brands.find((b) => b.brand === 'Google Chrome') ?? brands.find((b) => b.brand === 'Chromium');
  if (brand && /^[0-9]{1,4}$/.test(brand.version)) return `Chrome ${brand.version}`;
  const found = /Chrome\/([0-9]{1,4})/.exec(navigator.userAgent);
  return found ? `Chrome ${found[1]}` : 'Chrome';
}

/** Where the proxy listens: what it said when it was last connected, else what the options say. */
async function server() {
  const stored = await chrome.storage.local.get(['bridge_proxy', 'proxy_server']);
  return [stored.bridge_proxy, stored.proxy_server, DEFAULT_SERVER].find((text) => parseServer(text));
}

let bridge = null;
const proxy = createProxySwitch(chrome, { onChange: (state) => bridge?.tell({ proxy: state }) });

bridge = createBridge({
  chrome,
  WebSocket,
  browser: browserName(),
  handlers: {
    cookies: (command) => cookiesFor(chrome, command.url),
    fetch: async (command) => {
      const state = await proxy.state();
      return runFetch(chrome, command, { proxied: (url) => covers(state, url) });
    },
    proxy: async (command) => {
      const state = command.on ? await proxy.on({ server: await server(), hosts: command.hosts }) : await proxy.off();
      return { ok: true, proxy: state };
    },
  },
  onChange: async (info) => {
    if (info.state === 'connected') return bridge.tell({ proxy: await proxy.state() });
    // The proxy's side hung up while Chrome is being sent through it: is it still there?
    if (info.state === 'disconnected' || info.state === 'refused') return proxy.verify();
  },
});

/** What the popup and the options page may ask. */
async function fromPage(message) {
  switch (message?.type) {
    case 'status':
      return {
        ok: true,
        bridge: bridge.status(),
        proxy: await proxy.state(),
        server: await server(),
        all_sites: await chrome.permissions.contains({ origins: ['<all_urls>'] }),
      };
    case 'on': {
      const hosts = Array.isArray(message.hosts) ? message.hosts : [];
      if (!hosts.every(isHostPattern)) return { ok: false, error: 'the host list holds something that is no host name' };
      return { ok: true, proxy: await proxy.on({ server: await server(), hosts }) };
    }
    case 'off':
      return { ok: true, proxy: await proxy.off() };
    case 'check':
      return { ok: true, proxy: await proxy.check() };
    case 'reconnect':
      await bridge.connect();
      return { ok: true, bridge: bridge.status() };
    default:
      return { ok: false, error: 'unknown request' };
  }
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  // Only the extension's own pages: no content script exists, and nothing else is let in.
  if (sender.id !== chrome.runtime.id || sender.tab || !String(sender.url ?? '').startsWith(chrome.runtime.getURL(''))) return false;
  fromPage(message).then(respond, (e) => respond({ ok: false, error: e?.message ?? String(e) }));
  return true;
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && ('bridge_token' in changes || 'bridge_port' in changes)) bridge.connect();
});

// A page that could not be loaded through the proxy: when the proxy is gone, the switch
// must not keep Chrome pointed at it.
chrome.proxy.onProxyError.addListener((details) => {
  if (details.fatal) proxy.verify();
});

// Being listened to is what has Chrome start the worker at these moments.
chrome.runtime.onStartup.addListener(() => {});
chrome.runtime.onInstalled.addListener(() => {});

// Every start of the worker: nothing is left over from a worker that was stopped, the
// badge says what is the case, and the connection is made.
(async () => {
  try {
    await clearRules(chrome);
  } catch {
    // Without rules to clear there is nothing to clear.
  }
  await proxy.sync();
  await bridge.connect();
})();
