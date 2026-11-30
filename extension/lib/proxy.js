// The proxy switch: sends this Chrome profile through Geist and puts back exactly
// what was there.
//
// Before the first `set`, what `chrome.proxy.settings.get` says (the value and who
// controls it) is kept in `chrome.storage.local`. Switching off gives the setting back the
// way it was held: a setting that was not this extension's is cleared (Chrome then shows
// again whatever the system, a policy or the person had), one that was this extension's is
// set to its old value. Then the setting is read once more and compared.
//
// The only proxy ever set is one on this machine. A host list becomes a PAC script made
// here from names that were checked letter by letter; no text from outside is put into it
// in any other way.
//
// Chrome reaches 127.0.0.1 and localhost without a proxy whatever is set here (its implicit
// bypass rules, [`chromeBypasses`]), and that is left so: the extension's own connection
// to the proxy goes there.

export const CHECKS_BEFORE_OFF = 3;
const CHECK_PAUSE_MS = 2000;
const PROBE_TIMEOUT_MS = 3000;
const MAX_HOSTS = 200;
/** The proxy's own page with its certificate: always through the proxy. */
const MAGIC_HOST = 'geist.proxy';

/** A host the switch can be limited to: `shop.example.com` or `*.example.com`. */
export function isHostPattern(text) {
  return typeof text === 'string' && text.length <= 253 && /^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/i.test(text);
}

/** `127.0.0.1:9999` or `localhost:9999` taken apart; `null` for anything else. */
export function parseServer(text) {
  const found = typeof text === 'string' ? /^(127\.0\.0\.1|localhost):([0-9]{1,5})$/.exec(text) : null;
  if (!found) return null;
  const port = Number(found[2]);
  return port >= 1 && port <= 65535 ? { host: found[1], port } : null;
}

/** Whether `hostname` is one of `hosts` (`*.name`: everything below `name`, not `name`). */
export function hostListed(hostname, hosts) {
  const name = String(hostname).toLowerCase();
  return hosts.some((pattern) => {
    const p = pattern.toLowerCase();
    return p.startsWith('*.') ? name.length > p.length - 1 && name.endsWith(p.slice(1)) : name === p;
  });
}

/**
 * Whether Chrome sends a request for `hostname` (as `URL` gives it) directly whatever the
 * proxy setting says: its implicit bypass rules (Chromium's net/docs/proxy.md), which no
 * setting of this extension subtracts (`<-loopback>`): `localhost`, `*.localhost`,
 * `[::1]`, `127.0.0.1/8`, `169.254/16`, `[FE80::]/10`, `0.0.0.0`, `[::]`,
 * `[::ffff:0.0.0.0]`.
 */
export function chromeBypasses(hostname) {
  const name = String(hostname).toLowerCase().replace(/\.$/, '');
  if (name === 'localhost' || name.endsWith('.localhost')) return true;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(name);
  if (v4) {
    const [a, b, c, d] = v4.slice(1).map(Number);
    return a === 127 || (a === 169 && b === 254) || (a === 0 && b === 0 && c === 0 && d === 0);
  }
  if (name.startsWith('[') && name.endsWith(']')) {
    // `URL` writes IPv6 compressed and in lower case: [::ffff:0.0.0.0] is [::ffff:0:0].
    const v6 = name.slice(1, -1);
    if (v6 === '::1' || v6 === '::' || v6 === '::ffff:0:0') return true;
    const first = v6.split(':')[0];
    return first !== '' && (parseInt(first, 16) & 0xffc0) === 0xfe80;
  }
  return false;
}

/** Whether a request for `url` goes through the proxy while the switch is as `state` says. */
export function covers(state, url) {
  if (!state?.on) return false;
  let hostname;
  try {
    hostname = new URL(url).hostname;
  } catch {
    return false;
  }
  if (chromeBypasses(hostname)) return false;
  return state.hosts.length === 0 || hostListed(hostname, state.hosts);
}

/** The PAC script for a host list. `hosts` must have passed `isHostPattern`. */
export function pacFor(hosts, { host, port }) {
  if (!hosts.every(isHostPattern)) throw new Error('a host list with something in it that is no host name');
  const list = JSON.stringify(hosts.map((name) => name.toLowerCase()));
  const proxy = `PROXY ${host}:${Number(port)}`;
  return `function FindProxyForURL(url, host) {
  var hosts = ${list};
  var name = host.toLowerCase();
  if (name === "${MAGIC_HOST}") return "${proxy}";
  for (var i = 0; i < hosts.length; i++) {
    var h = hosts[i];
    if (h.charAt(0) === "*" ? name.length > h.length - 1 && name.slice(1 - h.length) === h.slice(1) : name === h) return "${proxy}";
  }
  return "DIRECT";
}`;
}

/** What `chrome.proxy.settings.set` is given. */
export function configFor(server, hosts) {
  if (hosts.length === 0) {
    return { mode: 'fixed_servers', rules: { singleProxy: { scheme: 'http', host: server.host, port: server.port }, bypassList: [] } };
  }
  return { mode: 'pac_script', pacScript: { data: pacFor(hosts, server), mandatory: true } };
}

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const OFF = { on: false, hosts: [], server: null, fails: 0, note: null };

async function defaultProbe(server) {
  try {
    // Any answer at all means somebody is there. Without access to the address the
    // answer cannot be read, and need not be.
    await fetch(`http://${server}/`, { mode: 'no-cors', cache: 'no-store', credentials: 'omit', signal: AbortSignal.timeout(PROBE_TIMEOUT_MS) });
    return true;
  } catch {
    return false;
  }
}

export function createProxySwitch(chrome, { probe = defaultProbe, wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms)), onChange = () => {} } = {}) {
  let verifying = null;

  async function state() {
    const { proxy } = await chrome.storage.local.get('proxy');
    return { ...OFF, ...(proxy ?? {}) };
  }

  async function show(st) {
    const scope = st.hosts.length ? ` (only ${st.hosts.join(', ')})` : ' (every site)';
    // Pink for ON, red for a problem: both keep white or black badge text above 4:1.
    const [text, color, title, icon] = st.on
      ? ['ON', '#e91e8c', `Chrome is sent through Geist at ${st.server}${scope}`, 'on']
      : st.note
        ? ['!', '#e53e3e', `Geist: off. ${st.note}`, 'off']
        : ['', '#6b7280', 'Geist: off. Chrome is not going through the proxy', 'off'];
    await chrome.action.setBadgeText({ text });
    await chrome.action.setBadgeBackgroundColor({ color });
    await chrome.action.setTitle({ title });
    await chrome.action.setIcon({ path: { 16: `icons/${icon}-16.png`, 32: `icons/${icon}-32.png`, 48: `icons/${icon}-48.png`, 128: `icons/${icon}-128.png` } });
  }

  async function save(st) {
    const kept = { on: st.on, hosts: st.hosts, server: st.server, fails: st.fails, note: st.note };
    await chrome.storage.local.set({ proxy: kept });
    await show(kept);
    await onChange(kept);
    return st;
  }

  /** Sends Chrome through the proxy at `server`: every site, or only `hosts`. */
  async function on({ server, hosts = [] }) {
    const target = parseServer(server);
    if (!target) throw new Error(`the proxy must be on this machine (127.0.0.1:PORT), not ${JSON.stringify(server)}`);
    if (!Array.isArray(hosts) || hosts.length > MAX_HOSTS || !hosts.every(isHostPattern)) {
      throw new Error('the host list must be host names, each like shop.example.com or *.example.com');
    }
    const current = await chrome.proxy.settings.get({ incognito: false });
    if (current.levelOfControl === 'not_controllable') throw new Error('Chrome\'s proxy setting is fixed by a policy: this extension cannot change it');
    if (current.levelOfControl === 'controlled_by_other_extensions') throw new Error('another extension controls Chrome\'s proxy setting: switch that one off first');
    const { proxy_saved: saved } = await chrome.storage.local.get('proxy_saved');
    if (!saved) {
      // What is there now, before the first change: it is what switching off puts back.
      await chrome.storage.local.set({ proxy_saved: { levelOfControl: current.levelOfControl, value: current.value } });
    }
    await chrome.proxy.settings.set({ value: configFor(target, hosts), scope: 'regular' });
    return save({ on: true, hosts, server: `${target.host}:${target.port}`, fails: 0, note: null });
  }

  /** Puts back what was there. `note` says why, when it was not the person who asked. */
  async function off(note = null) {
    const before = await state();
    const { proxy_saved: saved } = await chrome.storage.local.get('proxy_saved');
    let restored = null;
    if (saved?.levelOfControl === 'controlled_by_this_extension') {
      await chrome.proxy.settings.set({ value: saved.value, scope: 'regular' });
    } else {
      await chrome.proxy.settings.clear({ scope: 'regular' });
    }
    if (saved) {
      const after = await chrome.proxy.settings.get({ incognito: false });
      restored = same(after.value, saved.value);
      if (!restored) {
        note = `${note ? `${note} ` : ''}Chrome's proxy setting is not what it was before the switch: something else has changed it meanwhile.`;
      }
      await chrome.storage.local.remove('proxy_saved');
    }
    const st = await save({ on: false, hosts: before.hosts, server: before.server, fails: 0, note });
    return { ...st, restored };
  }

  /** One health check. The third failure in a row switches off. */
  async function check() {
    const st = await state();
    if (!st.on) return st;
    if (await probe(st.server)) return { ...(await save({ ...st, fails: 0 })), answers: true };
    const fails = st.fails + 1;
    if (fails >= CHECKS_BEFORE_OFF) {
      return { ...(await off(`The switch switched itself off: the proxy at ${st.server} did not answer ${CHECKS_BEFORE_OFF} times in a row.`)), answers: false };
    }
    return { ...(await save({ ...st, fails })), answers: false };
  }

  /** Checks until the proxy answers or the switch has turned itself off. */
  function verify() {
    verifying ??= (async () => {
      try {
        let st = await check();
        while (st.on && !st.answers) {
          await wait(CHECK_PAUSE_MS);
          st = await check();
        }
        return st;
      } finally {
        verifying = null;
      }
    })();
    return verifying;
  }

  /** At every start of the service worker: the switch and Chrome's setting are made to agree, and the badge says which. */
  async function sync() {
    const st = await state();
    const current = await chrome.proxy.settings.get({ incognito: false });
    const held = current.levelOfControl === 'controlled_by_this_extension';
    if (st.on && !held) {
      await chrome.storage.local.remove('proxy_saved');
      return save({ ...st, on: false, fails: 0, note: 'Chrome\'s proxy setting is no longer this extension\'s (another extension, a policy or a reinstall took it): the switch is off.' });
    }
    if (!st.on && held) {
      const { proxy_saved: saved } = await chrome.storage.local.get('proxy_saved');
      if (saved) return off(st.note);
      await chrome.proxy.settings.clear({ scope: 'regular' });
    }
    await show(st);
    return st;
  }

  return { on, off, state, check, verify, sync };
}
