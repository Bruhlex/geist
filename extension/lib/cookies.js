// The cookies Chrome holds for a URL, for the proxy's Compose tab.
//
// Which cookies a URL gets is Chrome's own answer (`chrome.cookies.getAll({ url })`): the
// HttpOnly ones are among them, in the order Chrome sends them (longest path first). The
// cookies partitioned for the URL's own site (CHIPS) are added; those of the same host
// that this URL does not get are listed with the reason and without their values.

/** The origin pattern host access is asked for and checked with. */
export function originPattern(url) {
  return `*://${url.hostname}/*`;
}

/** `url` as a URL when it is an http(s) one; `null` otherwise. */
export function webUrl(text) {
  if (typeof text !== 'string') return null;
  let url;
  try {
    url = new URL(text);
  } catch {
    return null;
  }
  return (url.protocol === 'http:' || url.protocol === 'https:') && url.hostname ? url : null;
}

export async function hasAccess(chrome, url) {
  return chrome.permissions.contains({ origins: [originPattern(url)] });
}

export function noAccess(url) {
  return `the extension has no access to ${url.hostname}: open its popup and grant access (all sites, or this host in the options)`;
}

const domainMatches = (cookie, host) => {
  const domain = cookie.domain.replace(/^\./, '').toLowerCase();
  return cookie.hostOnly ? host === domain : host === domain || host.endsWith(`.${domain}`);
};
const pathMatches = (cookie, path) => path === cookie.path || (path.startsWith(cookie.path) && (cookie.path.endsWith('/') || path[cookie.path.length] === '/'));

/** Whether a cookie partitioned for `site` is sent with a request to `url` made on its own. */
function ownPartition(site, url) {
  const top = webUrl(site);
  return !!top && top.protocol === url.protocol && (url.hostname === top.hostname || url.hostname.endsWith(`.${top.hostname}`));
}

const key = (c) => JSON.stringify([c.name, c.domain, c.path, c.partitionKey?.topLevelSite ?? null]);

function shown(c) {
  return {
    name: c.name,
    value: c.value,
    domain: c.domain,
    path: c.path,
    secure: !!c.secure,
    httpOnly: !!c.httpOnly,
    sameSite: c.sameSite ?? 'unspecified',
    hostOnly: !!c.hostOnly,
    session: !!c.session,
    expirationDate: c.expirationDate ?? null,
    partitionKey: c.partitionKey?.topLevelSite ? { topLevelSite: c.partitionKey.topLevelSite } : null,
  };
}

/** Answers the proxy's `cookies` command for `text`, a URL. */
export async function cookiesFor(chrome, text) {
  const url = webUrl(text);
  if (!url) return { ok: false, error: 'cookies are read for http:// and https:// URLs only' };
  if (!(await hasAccess(chrome, url))) return { ok: false, error: noAccess(url) };
  const host = url.hostname.toLowerCase();

  const sent = await chrome.cookies.getAll({ url: url.href });
  const ofHost = await chrome.cookies.getAll({ domain: host });
  let partitioned = [];
  let note = null;
  try {
    // An empty partition key asks for the partitioned cookies beside the others.
    partitioned = (await chrome.cookies.getAll({ domain: host, partitionKey: {} })).filter((c) => c.partitionKey?.topLevelSite);
  } catch (e) {
    note = `partitioned cookies could not be read (${e?.message ?? e})`;
  }

  const gets = (c) => domainMatches(c, host) && pathMatches(c, url.pathname) && (!c.secure || url.protocol === 'https:');
  const own = partitioned.filter((c) => gets(c) && ownPartition(c.partitionKey.topLevelSite, url));
  const included = [...sent, ...own];
  const taken = new Set(included.map(key));

  const why = (c) => {
    if (c.secure && url.protocol !== 'https:') return 'it is Secure and the URL is http';
    if (!pathMatches(c, url.pathname)) return `its path ${c.path} does not match ${url.pathname}`;
    if (c.partitionKey?.topLevelSite && !ownPartition(c.partitionKey.topLevelSite, url)) return `it is partitioned for ${c.partitionKey.topLevelSite}`;
    return 'Chrome does not send it to this URL';
  };
  const left_out = [...ofHost, ...partitioned]
    .filter((c) => domainMatches(c, host) && !taken.has(key(c)))
    .map((c) => ({ name: c.name, domain: c.domain, path: c.path, why: why(c) }));

  const reply = { ok: true, cookies: included.map(shown), header: included.map((c) => `${c.name}=${c.value}`).join('; '), left_out };
  if (note) reply.note = note;
  return reply;
}
