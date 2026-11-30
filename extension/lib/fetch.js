// A request made by Chrome itself, for the proxy's Compose tab: Chrome's cookies, its TLS
// and its HTTP stack.
//
// The command is checked field by field before anything is done; only http(s) URLs of
// sites the extension was given are fetched. Headers `fetch` refuses are set by one
// declarativeNetRequest session rule that matches this URL and method, for requests of no
// tab, and is removed when the request is over, however it ended. What Chrome keeps to
// itself is reported, never dropped in silence.

import { MARKER_HEADER, splitHeaders } from './headers.js';
import { hasAccess, noAccess, webUrl } from './cookies.js';

/** The largest body sent or reported back. */
export const BODY_CAP = 4 * 1024 * 1024;
/** A service worker is stopped when a fetch takes 30 s to answer; this gives up first. */
export const TIMEOUT_MS = 25000;
/** `chrome.tabs.TAB_ID_NONE`: requests that come from no tab, as a service worker's do. */
const TAB_ID_NONE = -1;
const RULE_METHODS = ['connect', 'delete', 'get', 'head', 'options', 'patch', 'post', 'put'];

const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const only = (object, keys) => Object.keys(object).every((k) => keys.includes(k));
const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

function fromBase64(text) {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function toBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

/** The command as what is fetched, or an Error that says what is wrong with it. */
export function validateFetch(command) {
  if (!isObject(command) || !only(command, ['id', 'cmd', 'request', 'marker'])) throw new Error('fetch: the command has fields that are not a fetch\'s');
  const request = command.request;
  if (!isObject(request) || !only(request, ['method', 'url', 'headers', 'body_b64'])) throw new Error('fetch: "request" must be {method, url, headers, body_b64}');
  const method = request.method;
  if (typeof method !== 'string' || method.length > 32 || !TOKEN.test(method)) throw new Error('fetch: the method is not a request method');
  if (['CONNECT', 'TRACE', 'TRACK'].includes(method.toUpperCase())) throw new Error(`fetch: Chrome makes no ${method.toUpperCase()} request for an extension`);
  const url = webUrl(request.url);
  if (!url) throw new Error('fetch: only http:// and https:// URLs are fetched');
  const headers = request.headers ?? [];
  if (!Array.isArray(headers) || headers.length > 256) throw new Error('fetch: "headers" must be a list of [name, value] pairs');
  for (const pair of headers) {
    const ok = Array.isArray(pair) && pair.length === 2 && typeof pair[0] === 'string' && typeof pair[1] === 'string' && TOKEN.test(pair[0]) && !/[\r\n\0]/.test(pair[1]);
    if (!ok) throw new Error('fetch: a header is not a [name, value] pair a request can carry');
  }
  let body = null;
  if (request.body_b64 != null && request.body_b64 !== '') {
    const text = request.body_b64;
    if (typeof text !== 'string' || text.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) throw new Error('fetch: "body_b64" is not base64');
    if (text.length > Math.ceil(BODY_CAP / 3) * 4) throw new Error(`fetch: the body is larger than ${BODY_CAP} bytes`);
    if (['GET', 'HEAD'].includes(method.toUpperCase())) throw new Error(`fetch: Chrome sends no body with a ${method.toUpperCase()} request`);
    body = fromBase64(text);
  }
  const marker = command.marker ?? null;
  if (marker !== null && (typeof marker !== 'string' || !/^[0-9a-f]{32}$/.test(marker))) throw new Error('fetch: the marker is not one');
  return { method, url, headers, body, marker };
}

let nextRule = 1;

/** Removes every session rule: the extension has none but the ones a fetch lives with, and a worker that was stopped in the middle may have left one. */
export async function clearRules(chrome) {
  const stale = await chrome.declarativeNetRequest.getSessionRules();
  if (stale.length) await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: stale.map((rule) => rule.id) });
}

async function readCapped(response) {
  if (!response.body) return { bytes: new Uint8Array(0), truncated: false };
  const reader = response.body.getReader();
  const pieces = [];
  let size = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (size + value.length > BODY_CAP) {
      pieces.push(value.subarray(0, BODY_CAP - size));
      size = BODY_CAP;
      truncated = true;
      await reader.cancel();
      break;
    }
    pieces.push(value);
    size += value.length;
  }
  const bytes = new Uint8Array(size);
  let at = 0;
  for (const piece of pieces) {
    bytes.set(piece, at);
    at += piece.length;
  }
  return { bytes, truncated };
}

/**
 * Answers the proxy's `fetch` command. `env.proxied(url)` says whether Chrome is being
 * sent through the proxy for that URL: only then does the request carry the marker, which
 * the proxy takes off; a site reached directly never sees it.
 *
 * A request that carries the marker is not let follow a redirect (`redirect: 'manual'`):
 * Chrome would send the marker on to wherever it points, which may be a host it reaches
 * directly or one the proxy passes through unread. Nor can the extension follow it hop by
 * hop: what `fetch` hands back for a redirect it did not follow is an opaque redirect,
 * which does not say where it points. So the answer is that redirect, said to be one
 * (`redirect_not_followed`); the exchange the proxy recorded for it has the status and the
 * `Location`. Without the marker, redirects are followed as Chrome follows them.
 */
export async function runFetch(chrome, command, env = {}) {
  const doFetch = env.fetch ?? fetch;
  let asked;
  try {
    asked = validateFetch(command);
  } catch (e) {
    return { ok: false, error: e.message };
  }
  const { method, url, body, marker } = asked;
  if (!(await hasAccess(chrome, url))) return { ok: false, error: noAccess(url) };

  const { direct, byRule, notSet } = splitHeaders(asked.headers);
  const viaProxy = !!env.proxied?.(url.href);
  const markerSent = marker !== null && viaProxy;
  if (markerSent) direct.push([MARKER_HEADER, marker]);

  const target = new URL(url.href);
  target.hash = '';
  let ruleId = null;
  try {
    if (byRule.length) {
      ruleId = nextRule++;
      await chrome.declarativeNetRequest.updateSessionRules({
        removeRuleIds: [ruleId],
        addRules: [{
          id: ruleId,
          priority: 1,
          action: { type: 'modifyHeaders', requestHeaders: byRule.map(([header, value]) => ({ header, operation: 'set', value })) },
          condition: {
            urlFilter: `|${target.href}|`,
            isUrlFilterCaseSensitive: true,
            requestMethods: [RULE_METHODS.includes(method.toLowerCase()) ? method.toLowerCase() : 'other'],
            tabIds: [TAB_ID_NONE],
          },
        }],
      });
    }
    const init = {
      method,
      headers: direct,
      credentials: 'include',
      cache: 'no-store',
      redirect: markerSent ? 'manual' : 'follow',
      signal: AbortSignal.timeout(env.timeoutMs ?? TIMEOUT_MS),
    };
    if (body) init.body = body;
    // What fetch would drop without a word is found out first, and said.
    try {
      const probe = new Request(target.href, { method, headers: direct });
      for (const [name] of direct) {
        if (!probe.headers.has(name)) notSet.push({ name, why: 'Chrome\'s fetch does not take it' });
      }
    } catch {
      // A request fetch will not make is refused by fetch itself, below.
    }
    const response = await doFetch(target.href, init);
    if (response.type === 'opaqueredirect') {
      return {
        ok: true,
        response: { status: 0, status_text: '', url: target.href, redirected: false, headers: [], body_b64: '', truncated: false, redirect_not_followed: true },
        not_set: notSet,
        by_rule: byRule.map(([name]) => name),
        marker_sent: markerSent,
        via_proxy: viaProxy,
      };
    }
    const { bytes, truncated } = await readCapped(response);
    return {
      ok: true,
      response: {
        status: response.status,
        status_text: response.statusText,
        url: response.url,
        redirected: response.redirected,
        headers: [...response.headers],
        body_b64: toBase64(bytes),
        truncated,
      },
      not_set: notSet,
      by_rule: byRule.map(([name]) => name),
      marker_sent: markerSent,
      via_proxy: viaProxy,
    };
  } catch (e) {
    const error = e?.name === 'TimeoutError' ? `Chrome got no answer within ${(env.timeoutMs ?? TIMEOUT_MS) / 1000} s` : `${e?.name ?? 'Error'}: ${e?.message ?? e}`;
    return { ok: false, error, not_set: notSet, marker_sent: markerSent, via_proxy: viaProxy };
  } finally {
    if (ruleId !== null) {
      try {
        await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [ruleId] });
      } catch {
        // Nothing more can be done here; the next start clears what is left.
      }
    }
  }
}
