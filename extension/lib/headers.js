// What becomes of a request header when Chrome makes the request for the extension.
//
// `fetch` refuses a list of header names (the "forbidden request headers"). Some of them a
// declarativeNetRequest session rule can set in fetch's place; the rest stay Chrome's own.
// Nothing is dropped in silence: every header that is not sent as written is reported back
// with its reason. The same two lists are in the proxy (`crates/core/src/bridge.rs`), which
// shows them before a request is sent; a test there compares them.

/** The header that tells the proxy which exchange a fetch became. Never a draft's own. */
export const MARKER_HEADER = 'x-geist-bridge-fetch';

/** Refused by fetch, set by a session rule that lives for the one request. */
export const BY_RULE = ['accept-charset', 'accept-encoding', 'date', 'dnt', 'origin', 'referer', 'user-agent', 'via'];

/** Chrome's own. */
export const CHROMES = ['cookie', 'host', 'content-length', 'connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'te', 'trailer', 'expect', 'set-cookie', 'access-control-request-headers', 'access-control-request-method', 'access-control-request-private-network'];

const CONNECTION = 'it belongs to Chrome\'s own connection';
const PREFLIGHT = 'Chrome sets it on a preflight of its own';
const WHY = new Map([
  ['cookie', 'Chrome sends the cookies it holds for the URL'],
  ['host', 'Chrome sets it from the URL'],
  ['content-length', 'Chrome sets it from the body'],
  ['connection', CONNECTION],
  ['keep-alive', CONNECTION],
  ['transfer-encoding', CONNECTION],
  ['upgrade', CONNECTION],
  ['te', CONNECTION],
  ['trailer', CONNECTION],
  ['expect', CONNECTION],
  ['set-cookie', 'it is not a request header'],
  ['access-control-request-headers', PREFLIGHT],
  ['access-control-request-method', PREFLIGHT],
  ['access-control-request-private-network', PREFLIGHT],
]);

const METHOD_OVERRIDES = ['x-http-method', 'x-http-method-override', 'x-method-override'];
const FORBIDDEN_METHODS = ['CONNECT', 'TRACE', 'TRACK'];

/** `{ kind: 'sent' | 'rule' | 'chromes', why }` for the header `name: value`. */
export function fate(name, value = '') {
  const lower = String(name).toLowerCase();
  if (lower.startsWith(':')) return { kind: 'chromes', why: 'Chrome makes the pseudo-headers from the method and the URL' };
  if (lower.startsWith('sec-')) return { kind: 'chromes', why: 'Chrome sets the Sec- headers itself' };
  if (lower.startsWith('proxy-')) return { kind: 'chromes', why: 'it belongs to Chrome\'s connection to the proxy' };
  if (lower === MARKER_HEADER) return { kind: 'chromes', why: 'it is the proxy\'s own marker' };
  if (WHY.has(lower)) return { kind: 'chromes', why: WHY.get(lower) };
  const overrides = METHOD_OVERRIDES.includes(lower) && String(value).split(',').some((method) => FORBIDDEN_METHODS.includes(method.trim().toUpperCase()));
  if (BY_RULE.includes(lower) || overrides) return { kind: 'rule', why: 'fetch refuses it; a rule sets it for this one request' };
  return { kind: 'sent', why: null };
}

/** The headers of a request, each where it goes: `direct` to fetch, `byRule` into a session rule, `notSet` back to the person. */
export function splitHeaders(headers) {
  const out = { direct: [], byRule: [], notSet: [] };
  for (const [name, value] of headers) {
    const { kind, why } = fate(name, value);
    if (kind === 'sent') out.direct.push([name, value]);
    else if (kind === 'rule') out.byRule.push([name, value]);
    else out.notSet.push({ name, why });
  }
  return out;
}
