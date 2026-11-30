// A stand-in for the `chrome` object, for the tests: it keeps what real Chrome would keep
// and records every call that changes something. No browser is involved anywhere.

function event() {
  const listeners = [];
  return {
    addListener: (fn) => listeners.push(fn),
    removeListener: (fn) => listeners.splice(listeners.indexOf(fn), 1),
    fire: (...args) => listeners.map((fn) => fn(...args)),
    listeners,
  };
}

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/**
 * `init.proxy`: what Chrome's proxy setting is before the extension touches it
 * (`{ value, levelOfControl }`). `init.cookies`: every cookie in the jar.
 * `init.granted`: origin patterns the extension has been given.
 */
export function fakeChrome(init = {}) {
  const store = structuredClone(init.storage ?? {});
  const calls = [];
  const underlying = structuredClone(init.proxy?.value ?? { mode: 'system' });
  const setting = {
    value: structuredClone(underlying),
    levelOfControl: init.proxy?.levelOfControl ?? 'controllable_by_this_extension',
  };
  const granted = new Set(init.granted ?? []);
  const rules = [];
  const jar = init.cookies ?? [];

  const domainMatches = (cookie, host) => {
    const domain = cookie.domain.replace(/^\./, '');
    return cookie.hostOnly ? host === domain : host === domain || host.endsWith(`.${domain}`);
  };
  const pathMatches = (cookie, path) =>
    path === cookie.path || (path.startsWith(cookie.path) && (cookie.path.endsWith('/') || path[cookie.path.length] === '/'));

  const chrome = {
    runtime: {
      id: 'abcdefghijklmnopabcdefghijklmnop',
      getManifest: () => ({ version: '0.1.0' }),
      getURL: (path) => `chrome-extension://abcdefghijklmnopabcdefghijklmnop/${path}`,
      onMessage: event(),
      onStartup: event(),
      onInstalled: event(),
    },
    storage: {
      local: {
        async get(keys) {
          if (keys == null) return structuredClone(store);
          const names = typeof keys === 'string' ? [keys] : Array.isArray(keys) ? keys : Object.keys(keys);
          const out = {};
          for (const name of names) if (name in store) out[name] = structuredClone(store[name]);
          return out;
        },
        async set(values) {
          calls.push(['storage.set', structuredClone(values)]);
          Object.assign(store, structuredClone(values));
        },
        async remove(keys) {
          for (const name of [].concat(keys)) delete store[name];
        },
      },
      onChanged: event(),
    },
    proxy: {
      settings: {
        async get(details) {
          calls.push(['proxy.get', details]);
          return structuredClone(setting);
        },
        async set(details) {
          if (setting.levelOfControl === 'not_controllable' || setting.levelOfControl === 'controlled_by_other_extensions') {
            throw new Error('this extension cannot control the proxy setting');
          }
          calls.push(['proxy.set', structuredClone(details)]);
          setting.value = structuredClone(details.value);
          setting.levelOfControl = 'controlled_by_this_extension';
        },
        async clear(details) {
          calls.push(['proxy.clear', structuredClone(details)]);
          if (setting.levelOfControl === 'controlled_by_this_extension') {
            setting.value = structuredClone(underlying);
            setting.levelOfControl = 'controllable_by_this_extension';
          }
        },
      },
      onProxyError: event(),
    },
    action: {
      badge: { text: '', color: null, title: '', icon: null },
      async setBadgeText({ text }) {
        chrome.action.badge.text = text;
      },
      async setBadgeBackgroundColor({ color }) {
        chrome.action.badge.color = color;
      },
      async setTitle({ title }) {
        chrome.action.badge.title = title;
      },
      async setIcon({ path }) {
        chrome.action.badge.icon = path;
      },
    },
    cookies: {
      async getAll(details) {
        calls.push(['cookies.getAll', structuredClone(details)]);
        let found = jar;
        // As Chrome: unpartitioned cookies unless a partition key is given; an empty key
        // asks for both.
        if (details.partitionKey === undefined) found = found.filter((c) => !c.partitionKey);
        else if (details.partitionKey.topLevelSite) found = found.filter((c) => c.partitionKey?.topLevelSite === details.partitionKey.topLevelSite);
        if (details.url) {
          const url = new URL(details.url);
          found = found.filter((c) => domainMatches(c, url.hostname) && pathMatches(c, url.pathname) && (!c.secure || url.protocol === 'https:'));
          found = [...found].sort((a, b) => b.path.length - a.path.length);
        }
        if (details.domain) {
          found = found.filter((c) => {
            const domain = c.domain.replace(/^\./, '');
            return domain === details.domain || domain.endsWith(`.${details.domain}`);
          });
        }
        return structuredClone(found);
      },
    },
    permissions: {
      async contains({ origins = [] }) {
        return origins.every((origin) => granted.has(origin) || granted.has('<all_urls>'));
      },
      async request({ origins = [] }) {
        calls.push(['permissions.request', origins]);
        for (const origin of origins) granted.add(origin);
        return true;
      },
      async remove({ origins = [] }) {
        calls.push(['permissions.remove', origins]);
        for (const origin of origins) granted.delete(origin);
        return true;
      },
    },
    declarativeNetRequest: {
      async updateSessionRules({ addRules = [], removeRuleIds = [] }) {
        calls.push(['dnr.update', structuredClone({ addRules, removeRuleIds })]);
        for (const id of removeRuleIds) {
          const at = rules.findIndex((rule) => rule.id === id);
          if (at >= 0) rules.splice(at, 1);
        }
        for (const rule of addRules) {
          if (rules.some((known) => known.id === rule.id)) throw new Error(`Rule with id ${rule.id} does not have a unique ID.`);
          rules.push(structuredClone(rule));
        }
      },
      async getSessionRules() {
        return structuredClone(rules);
      },
    },
    // What the tests look at.
    fake: { store, calls, setting, underlying, rules, granted, same },
  };
  return chrome;
}

/** A WebSocket that goes nowhere: the test plays the proxy's bridge. */
export function fakeSockets() {
  const made = [];
  class FakeWebSocket {
    constructor(url) {
      this.url = url;
      this.sent = [];
      this.readyState = 0;
      made.push(this);
    }
    send(text) {
      if (this.readyState !== 1) throw new Error('not open');
      this.sent.push(JSON.parse(text));
    }
    close() {
      if (this.readyState === 3) return;
      this.readyState = 3;
      this.closedByUs = true;
      this.onclose?.({});
    }
    // The other end:
    open() {
      this.readyState = 1;
      this.onopen?.({});
    }
    say(value) {
      return this.onmessage?.({ data: typeof value === 'string' ? value : JSON.stringify(value) });
    }
    drop() {
      this.readyState = 3;
      this.onclose?.({});
    }
  }
  return { WebSocket: FakeWebSocket, made };
}

/** Timers the test moves by hand. */
export function fakeTimers() {
  let now = 0;
  let next = 1;
  const pending = new Map();
  return {
    setTimeout(fn, ms) {
      pending.set(next, { at: now + ms, fn });
      return next++;
    },
    clearTimeout(id) {
      pending.delete(id);
    },
    now: () => now,
    pending,
    /** Lets `ms` pass, running what falls due, in order. */
    async advance(ms) {
      const until = now + ms;
      for (;;) {
        const due = [...pending.entries()].filter(([, t]) => t.at <= until).sort((a, b) => a[1].at - b[1].at)[0];
        if (!due) break;
        pending.delete(due[0]);
        now = due[1].at;
        await due[1].fn();
      }
      now = until;
    },
  };
}

/** Lets everything that is already resolved run. */
export async function settle() {
  for (let i = 0; i < 20; i++) await new Promise((resolve) => setImmediate(resolve));
}
