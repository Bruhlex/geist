// The extension's one connection to the outside: a WebSocket to Geist's bridge on
// this machine.
//
// It is opened to 127.0.0.1 and nowhere else. The token it was paired with never travels:
// the hello carries a nonce and an HMAC of it, and the first message back must be the
// proxy's own HMAC of the same nonce. Until that has come and is right, nothing that
// arrives is looked at, and a wrong one ends the connection. After it, a message is obeyed
// only when it is one of three commands, each checked field by field; nothing that arrives
// is ever run as code.
//
// A service worker is stopped after 30 s without anything happening. A message every 20 s
// keeps this one, and so the connection, alive; when the connection is lost it is tried
// again after 1, 2, 4, 8, 16 and then every 20 s. Each try begins with a look into
// chrome.storage, which also counts as something happening.

import { isHostPattern, parseServer } from './proxy.js';

export const DEFAULT_PORT = 7778;
export const KEEPALIVE_MS = 20000;
export const BACKOFF_MS = [1000, 2000, 4000, 8000, 16000, 20000];

const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');

/** HMAC-SHA256 over the role and the nonce, keyed with the token's text, as hex. */
export async function proof(token, role, nonce) {
  const encode = (text) => new TextEncoder().encode(text);
  const key = await crypto.subtle.importKey('raw', encode(token), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(new Uint8Array(await crypto.subtle.sign('HMAC', key, encode(`geist-bridge-v1|${role}|${nonce}`))));
}

/** Equal or not, in a time that does not say where they differ. */
function sameText(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let differ = 0;
  for (let i = 0; i < a.length; i++) differ |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return differ === 0;
}

const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);
const only = (object, keys) => Object.keys(object).every((k) => keys.includes(k));

/** The three things the proxy may ask, and what each must look like. A Map: no name a message brings can reach anything else. */
const SHAPES = new Map([
  ['cookies', (m) => only(m, ['id', 'cmd', 'url']) && typeof m.url === 'string'],
  ['proxy', (m) => only(m, ['id', 'cmd', 'on', 'hosts']) && typeof m.on === 'boolean' && Array.isArray(m.hosts) && m.hosts.length <= 200 && m.hosts.every(isHostPattern)],
  ['fetch', (m) => only(m, ['id', 'cmd', 'request', 'marker']) && isObject(m.request)],
]);

export function isToken(text) {
  return typeof text === 'string' && /^[0-9a-f]{64}$/.test(text);
}

export function portOf(value) {
  const port = Number(value);
  return Number.isInteger(port) && port >= 1 && port <= 65535 && String(value) === String(port) ? port : DEFAULT_PORT;
}

export function createBridge({ chrome, WebSocket, timers = globalThis, handlers, browser = 'Chrome', onChange = () => {} }) {
  let ws = null;
  let verified = false;
  let attempt = 0;
  let retry = null;
  let keepalive = null;
  let info = { state: 'unpaired', port: DEFAULT_PORT, proxy: null, why: null };

  const set = (next) => {
    info = { ...info, ...next };
    onChange(info);
  };

  function stopTimers() {
    if (retry !== null) timers.clearTimeout(retry);
    if (keepalive !== null) timers.clearTimeout(keepalive);
    retry = keepalive = null;
  }

  function beat(socket) {
    keepalive = timers.setTimeout(() => {
      keepalive = null;
      if (socket !== ws || socket.readyState !== 1) return;
      socket.send(JSON.stringify({ event: 'ping' }));
      beat(socket);
    }, KEEPALIVE_MS);
  }

  function again() {
    const wait = BACKOFF_MS[Math.min(attempt, BACKOFF_MS.length - 1)];
    attempt += 1;
    retry = timers.setTimeout(() => {
      retry = null;
      return connect();
    }, wait);
  }

  async function obey(socket, message) {
    if (!isObject(message) || !Number.isSafeInteger(message.id) || message.id < 0) return;
    const reply = (body) => {
      if (socket === ws && socket.readyState === 1) socket.send(JSON.stringify({ id: message.id, ...body }));
    };
    const shape = typeof message.cmd === 'string' ? SHAPES.get(message.cmd) : undefined;
    if (!shape || !shape(message)) return reply({ ok: false, error: 'the extension does not know this command, or it is not well formed' });
    try {
      reply(await handlers[message.cmd](message));
    } catch (e) {
      reply({ ok: false, error: String(e) });
    }
  }

  /** Opens the connection, in place of whichever there was. Without a token there is nobody to connect to. */
  async function connect() {
    stopTimers();
    const old = ws;
    ws = null;
    old?.close();
    const stored = await chrome.storage.local.get(['bridge_token', 'bridge_port', 'profile']);
    const token = stored.bridge_token;
    const port = portOf(stored.bridge_port ?? DEFAULT_PORT);
    if (!isToken(token)) return set({ state: 'unpaired', port, why: null });
    let profile = stored.profile;
    if (typeof profile !== 'string' || !/^[A-Za-z0-9_-]{8,64}$/.test(profile)) {
      profile = crypto.randomUUID();
      await chrome.storage.local.set({ profile });
    }
    const nonce = hex(crypto.getRandomValues(new Uint8Array(16)));
    const socket = new WebSocket(`ws://127.0.0.1:${port}/bridge`);
    ws = socket;
    verified = false;
    let helloSent = false;
    set({ state: 'connecting', port, why: null });

    socket.onopen = async () => {
      if (socket !== ws) return;
      const mac = await proof(token, 'client', nonce);
      if (socket !== ws || socket.readyState !== 1) return;
      socket.send(JSON.stringify({ hello: 1, nonce, mac, profile, browser, version: chrome.runtime.getManifest().version }));
      helloSent = true;
    };

    socket.onmessage = async (event) => {
      if (socket !== ws) return;
      let message;
      try {
        message = JSON.parse(event.data);
      } catch {
        message = null;
      }
      if (!verified) {
        // The first message is the proxy's proof of the token, or the end.
        const expected = await proof(token, 'server', nonce);
        if (socket !== ws) return;
        if (!isObject(message) || message.ok !== true || !sameText(message.mac, expected)) {
          set({ state: 'refused', why: 'What answers on this port is not the proxy this extension was paired with.' });
          ws = null;
          socket.close();
          again();
          return;
        }
        verified = true;
        attempt = 0;
        const proxy = parseServer(message.proxy) ? message.proxy : null;
        if (proxy) await chrome.storage.local.set({ bridge_proxy: proxy });
        set({ state: 'connected', proxy, why: null });
        beat(socket);
        return;
      }
      return obey(socket, message);
    };

    socket.onclose = () => {
      if (socket !== ws) return;
      ws = null;
      stopTimers();
      // Hung up on right after the hello: the token is not the proxy's.
      if (helloSent && !verified) set({ state: 'refused', why: 'The proxy did not accept the token. Copy it again from the proxy (Menu, Chrome extension…) into the options.' });
      else set({ state: 'disconnected', why: 'No proxy answers on this port. It is tried again by itself.' });
      again();
    };
    socket.onerror = () => {};
  }

  /** Says how the extension stands, to the proxy that is connected. */
  async function tell(state) {
    if (ws && verified && ws.readyState === 1) ws.send(JSON.stringify({ event: 'state', ...state }));
  }

  return { connect, tell, status: () => ({ ...info }), connected: () => !!ws && verified };
}
