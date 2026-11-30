// The popup: whether Chrome is being sent through the proxy, the switch, and what is
// wrong when something is. Everything is asked of the service worker; text is put into
// the page as text, never as markup.

const $ = (id) => document.getElementById(id);
const ask = (message) => chrome.runtime.sendMessage(message);

function text(id, value) {
  $(id).textContent = value;
}

async function hostList() {
  const { hosts = [], only_hosts: only = false } = await chrome.storage.local.get(['hosts', 'only_hosts']);
  return { hosts, only };
}

async function render(checked) {
  const [status, { hosts, only }] = await Promise.all([ask({ type: 'status' }), hostList()]);
  if (!status?.ok) {
    text('line', 'The extension\'s background did not answer. Reload the extension on chrome://extensions.');
    return;
  }
  const proxy = checked ?? status.proxy;
  const pill = $('state');
  pill.textContent = proxy.on ? 'ON' : 'OFF';
  pill.className = proxy.on ? 'pill on' : 'pill';

  if (proxy.on) {
    const scope = proxy.hosts.length ? `Only ${proxy.hosts.join(', ')}` : 'Every site';
    text('line', `Chrome is sent through Geist at ${proxy.server}. ${scope}.`);
  } else {
    text('line', `Chrome is not going through the proxy. Switching on sends it to ${status.server}.`);
  }
  $('switch').textContent = proxy.on ? 'Switch off' : 'Send Chrome through the proxy';
  $('switch').dataset.on = proxy.on ? '1' : '';

  // What went wrong, and the way out of it.
  const note = $('note');
  const silent = proxy.on && proxy.answers === false;
  if (silent) {
    note.textContent = `The proxy at ${proxy.server} does not answer (${proxy.fails} of 3 checks failed). Pages will not load while the switch is on; after the third failed check it switches itself off.`;
  } else if (!proxy.on && proxy.note) {
    note.textContent = proxy.note;
  }
  note.hidden = !(silent || (!proxy.on && proxy.note));
  $('off-now').hidden = !silent;

  $('scope-hosts-label').textContent = hosts.length ? `Only the hosts in the options (${hosts.length})` : 'Only the hosts in the options (none yet)';
  $('scope-hosts').disabled = hosts.length === 0;
  const useHosts = proxy.on ? proxy.hosts.length > 0 : only && hosts.length > 0;
  $('scope-hosts').checked = useHosts;
  $('scope-all').checked = !useHosts;
  $('scope-all').disabled = $('scope-hosts').disabled = proxy.on || hosts.length === 0;

  const bridge = status.bridge;
  const said = {
    connected: `Connected to the proxy's bridge on 127.0.0.1:${bridge.port}. Compose can use Chrome's cookies and send through Chrome.`,
    connecting: `Connecting to 127.0.0.1:${bridge.port}…`,
    disconnected: `No proxy answers on 127.0.0.1:${bridge.port}. Start it with the bridge on (the window does; or geist run --bridge). It is tried again by itself.`,
    refused: bridge.why ?? 'The proxy did not accept the token.',
    unpaired: 'Not paired yet. Copy the token from the proxy (Menu, Chrome extension…) and paste it into the options.',
  };
  text('bridge', said[bridge.state] ?? '');
  $('bridge').dataset.state = bridge.state; // only for its colour (pages.css)
  $('reconnect').hidden = bridge.state === 'connected' || bridge.state === 'unpaired';

  text('access', status.all_sites
    ? 'The extension may read cookies and send requests on every site. The options can narrow that to a list of hosts.'
    : 'Cookies and requests through Chrome need access to the sites they are for. The switch itself needs none.');
  $('grant').hidden = status.all_sites;
}

$('switch').addEventListener('click', async () => {
  const on = $('switch').dataset.on === '1';
  const { hosts } = await hostList();
  const reply = on ? await ask({ type: 'off' }) : await ask({ type: 'on', hosts: $('scope-hosts').checked ? hosts : [] });
  if (!reply?.ok) {
    $('note').textContent = reply?.error ?? 'The switch could not be changed.';
    $('note').hidden = false;
    return;
  }
  await render();
});

$('off-now').addEventListener('click', async () => {
  await ask({ type: 'off' });
  await render();
});

$('reconnect').addEventListener('click', async () => {
  await ask({ type: 'reconnect' });
  setTimeout(render, 600);
});

// Asked for by a click, as Chrome wants it: this is where the person says yes.
$('grant').addEventListener('click', async () => {
  await chrome.permissions.request({ origins: ['<all_urls>'] });
  await render();
});

(async () => {
  await render();
  // With the popup open and the switch on: is the proxy there?
  const status = await ask({ type: 'status' });
  if (status?.ok && status.proxy.on && status.bridge.state !== 'connected') {
    const checked = await ask({ type: 'check' });
    if (checked?.ok) await render(checked.proxy);
  }
})();
