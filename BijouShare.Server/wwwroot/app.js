'use strict';

const $ = selector => document.querySelector(selector);
const tabs = ['overview', 'groups', 'shares', 'devices', 'invites', 'federation', 'activity', 'applications', 'settings'];
const entityNames = { shares: 'share', devices: 'device', pendingDevices: 'device request', invites: 'invite' };
const permissionLabels = {
  ListDirectory: 'List folders', ReadData: 'Read files', WriteData: 'Write files',
  CreateFiles: 'Create files', CreateDirectories: 'Create folders', Delete: 'Delete',
  Rename: 'Rename and move', ReadAttributes: 'Read attributes',
  WriteAttributes: 'Write attributes', ReadPermissions: 'Read permissions'
};
let csrf = '', state = null, tab = 'overview', editorSave = null, editorBusy = false;
let pendingDeletion = null, toastTimer;
let viewEpoch = 0, stateLoadSequence = 0;
let listPollBusy = false, loadingState = 0;
const liveLists = ['devices', 'invites', 'shares'];
let setupRequired = false;
let disposeView;
let shareSearch = '', shareType = '', shareSource = '', shareStatus = '', inviteSearch = '', inviteFilter = '';

const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, character =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[character]));
const nameOf = (list, id) => list.find(item => item.id === id)?.name ?? 'Unknown';
const enabled = value => value ? badge('Enabled') : badge('Disabled', 'gray');
const protocolLabel = protocol => ({1: 'TCP', 2: 'UDP', 3: 'TCP + UDP'})[protocol];
const shareKinds = {filesystem: 'File system', network: 'Network service', vpn: 'VPN', printer: 'Printer', drop: 'Data Drop'};
const shareIcon = kind => ({network: 'network', vpn: 'shield', printer: 'printer', drop: 'drop'})[kind] ?? 'folder';
function shareTarget(share, withListener = false) {
  if (share.kind === 'drop') return 'Transfers between group members';
  if (share.publisher) return share.publisher + (share.kind === 'filesystem' ? ' · Read only' : '') +
    (share.kind === 'network' ? ' · ' + protocolLabel(share.protocol) + ' ' + share.port : '') +
    (share.enabled && !share.online && !(withListener && share.listenerStatus === 'Waiting') ? ' · Offline' : '');
  if (share.kind === 'vpn') return share.subnet;
  if (share.kind === 'printer') return share.queueName;
  if (share.kind !== 'network') return share.localPath;
  const host = share.host.includes(':') && !share.host.startsWith('[') ? '[' + share.host + ']' : share.host;
  return `${host}:${share.port} · ${protocolLabel(share.protocol)}`;
}
function serverListenerStatus(share) {
  if (!share.publisher || share.kind !== 'network' || share.listenerPort == null) return '';
  const status = {
    Listening: 'Listening', Waiting: 'Waiting for device', Disabled: 'Disabled',
    PortInUse: 'Port in use', Unavailable: 'Unavailable'
  }[share.listenerStatus] ?? 'Unavailable';
  return `<small class="listener-status">Server <code>127.0.0.1:${escapeHtml(share.listenerPort)}</code> · ${escapeHtml(status)}</small>`;
}
const icon = name => `<span class="bi bi-${name}" aria-hidden="true"></span>`;
const tile = (symbol, color = 'blue') => `<span class="ui-tile ${color}">${icon(symbol)}</span>`;
const badge = (label, color = 'mint') => `<span class="ui-badge ${color}">${escapeHtml(label)}</span>`;
const shareColor = kind => ({network:'mint', printer:'amber', vpn:'violet', all:'gray'})[kind] ?? 'blue';
const pageActions = (...items) => `<div class="page-actions">${items.join('')}</div>`;
const pageLink = (target, symbol, text) => `<a class="button-link" href="#${target}">${icon(symbol)}${text}</a>`;
function metrics(items) {
  return `<div class="stats">${items.map(([target, symbol, color, label, value, id]) => {
    const content = `${tile(symbol, color)}<span><strong${id ? ` id="${id}"` : ''}>${escapeHtml(value)}</strong><span>${label}</span></span>`;
    return target ? `<a class="stat" href="#${target}">${content}${icon('chevron')}</a>` : `<div class="stat">${content}</div>`;
  }).join('')}</div>`;
}
const empty = (title, text) => `<div class="empty"><strong>${escapeHtml(title)}</strong><p>${escapeHtml(text)}</p></div>`;
const heading = (title, text, action = '') => `<div class="page-heading"><div><h1 tabindex="-1">${title}</h1><p class="muted">${text}</p></div>${action}</div>`;
const newButton = (label, entity, reason = '') => `<button class="primary" data-new="${entity}" ${reason ? `disabled title="${escapeHtml(reason)}"` : ''}>${icon('plus')} ${label}</button>`;
const shortFingerprint = value => value.slice(0, state?.folderIdLength ?? 8);
const serverFolderName = () => `${state.serverName}_${shortFingerprint(state.serverId)}`;

function isLoopbackAddress(host) {
  if (!host) return false;
  try {
    const name = linkAddress(host).replace(/^\[|\]$|\.$/g, '');
    return name === 'localhost' || name.endsWith('.localhost') || name.startsWith('127.') ||
      name === '::1' || /^::ffff:7f[\da-f]{2}:/.test(name);
  } catch { return false; }
}

function renderServerIdentity(editable = false) {
  const rename = editable ? `<form id="rename-server" class="password-form">
      <label for="rename-input">Server name</label>
      <div class="host-field"><input id="rename-input" name="name" required maxlength="100" pattern="[A-Za-z0-9\\-]+" spellcheck="false" value="${escapeHtml(state.serverName)}" aria-describedby="rename-hint">
        <button type="submit">Save name</button></div>
      <p id="rename-hint" class="hint">Use letters, numbers and dashes. Renaming changes the client folder on reconnect. Links and fingerprints stay valid.</p>
      <p id="rename-error" class="error" role="alert"></p></form>` : '';
  return `<section class="panel server-identity"><div class="panel-title"><h2>${icon('fingerprint')}Server identity</h2><button type="button" class="quiet small-button" data-copy-fingerprint>${icon('copy')}Copy fingerprint</button></div>
    <div class="panel-body">${rename}<dl><div><dt>Verification fingerprint</dt><dd class="mono server-id" id="server-fingerprint">${escapeHtml(state.serverId)}</dd></div><div><dt>Folder on the client drive</dt><dd><code class="server-folder-name">${escapeHtml(serverFolderName())}</code></dd></div></dl></div></section>`;
}

function linkAddress(host) {
  const invalid = new Error('Enter a hostname or IP address without a scheme, port or path.');
  if (!host || /[\s@/?#\\%]/.test(host) || host.length > 253) throw invalid;
  const authority = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  let parsed;
  try { parsed = new URL(`http://${authority}:7443/`); } catch { throw invalid; }
  const name = parsed.hostname;
  if (!name || parsed.port !== '7443' || parsed.username || parsed.password || parsed.pathname !== '/') throw invalid;
  if (name.startsWith('[')) {
    if (name === '[::]' || name.startsWith('[ff')) throw invalid;
  } else {
    if (name.replace(/\.$/, '').split('.').some(label => !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) throw invalid;
    if (/^[\d.]+$/.test(name) && (name !== host || name.startsWith('0.') || Number(name.split('.')[0]) >= 224)) throw invalid;
  }
  return name;
}

function connectionUri(host, code = '') {
  if (!/^[a-f0-9]{64}$/.test(state.serverId)) throw new Error('The server verification fingerprint is unavailable.');
  return `wad://${linkAddress(host)}:${state.filePort}/${state.serverId}${code ? '#' + encodeURIComponent(code) : ''}`;
}

function renderConnectionLink(settings = false) {
  const host = state.linkHost ?? '';
  let uri = '';
  try { uri = connectionUri(host); } catch { /* Allow the administrator to supply a usable host. */ }
  const title = settings ? 'Client links' : state.inviteOnly ? 'Reconnect an approved device' : 'Connect a client';
  const hint = settings ? 'Use this address for new invites and connection links. The server adds the port.'
    : state.inviteOnly ? 'For a new device, <a href="#invites">create an invite</a>.'
    : 'Share this link privately. Approve new requests in <a href="#devices">Devices</a>.';
  const field = `<label for="connection-host">${settings ? 'Default hostname or IP address' : 'Server hostname or IP address'}</label>
    <div class="host-field"><input id="connection-host" value="${escapeHtml(host)}" placeholder="files.example.com" required maxlength="253" autocomplete="off" spellcheck="false" aria-describedby="connection-host-hint connection-error">
    ${settings ? '<button type="submit" class="primary" disabled>Save address</button>' : ''}</div>`;
  return `<section class="panel connection-panel"><div class="panel-title"><h2>${icon('link')}${title}</h2></div>
    <div class="panel-body"><p id="connection-host-hint" class="muted">${hint}</p>
    ${settings ? `<form id="link-host-form">${field}</form>` : field}
    <p id="connection-local-warning" class="address-warning" role="status" ${isLoopbackAddress(host) ? '' : 'hidden'}>This address only works on the server itself.</p>
    <p id="connection-error" class="error" role="alert"></p>
    <output id="connection-uri" class="mono">${escapeHtml(uri)}</output><div class="connection-actions"><button type="button" data-copy-connection ${uri ? '' : 'disabled'}>${icon('copy')}Copy link</button><a id="connection-link" class="button-link quiet" ${uri ? `href="${escapeHtml(uri)}"` : 'aria-disabled="true"'}>Open BijouShare${icon('arrow')}</a></div></div></section>`;
}

function shareActions(share) {
  const name = escapeHtml(share.name);
  return `<div class="actions"><button class="quiet icon-button" data-edit="shares" data-id="${share.id}" aria-label="Edit share ${name}" title="Edit share">${icon('edit')}</button><button class="quiet icon-button danger" data-delete="shares" data-id="${share.id}" aria-label="Remove share ${name}" title="Remove share">${icon('trash')}</button></div>`;
}

function table(headers, rows, title = '', message = 'Add an item to get started.') {
  const label = title || `${tab[0].toUpperCase() + tab.slice(1)} list`;
  return `<div class="panel">${title ? `<div class="panel-title"><h2>${escapeHtml(title)}</h2><span>${rows.length} total</span></div>` : ''}${rows.length
    ? `<div class="table-wrap" tabindex="0" role="region" aria-label="${escapeHtml(label)}"><table><thead><tr>${headers.map(header => `<th scope="col">${header || '<span class="sr-only">Actions</span>'}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`
    : empty('Nothing here yet', message)}</div>`;
}

async function api(path, method = 'GET', body, signal) {
  const epoch = viewEpoch;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 30000);
  try {
    const response = await fetch('/api' + path, {
      method, credentials: 'same-origin', redirect: 'error', signal: signal ? AbortSignal.any([signal, controller.signal]) : controller.signal,
      headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrf, 'X-BijouShare-Console': sessionStorage.getItem('BijouShare.Server.Access') || '' },
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    // An old request must never dismiss a later administrator session.
    if (epoch !== viewEpoch || signal?.aborted) throw new Error('Request cancelled.');
    if (response.status === 403) {
      throw new Error('Open BijouShare Server from the system tray to verify your Windows account.');
    }
    if (response.status === 401) {
      const message = path === '/login' ? 'Administrator name or password is incorrect.' : 'Your session ended. Sign in to continue.';
      showLogin();
      $('#login-error').textContent = message;
      throw new Error(message);
    }
    const text = await response.text();
    if (epoch !== viewEpoch || signal?.aborted) throw new Error('Request cancelled.');
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { /* Handle non-JSON error pages below. */ }
    if (!response.ok) {
      const fallback = response.status === 429 ? 'Too many sign-in attempts. Try again in a minute.'
        : response.status >= 500 ? 'The server could not complete this request. Check its logs and refresh.'
          : `Request failed (${response.status}).`;
      throw new Error(data?.error ?? fallback);
    }
    return data;
  } catch (error) {
    if (error.name === 'AbortError') throw new Error('The server did not respond in time. Refresh its state before retrying a change.', { cause: error });
    if (error instanceof TypeError) throw new Error('Cannot reach the server. Check the connection and refresh its state before retrying a change.', { cause: error });
    throw error;
  } finally { clearTimeout(timeout); }
}

async function session() {
  const result = await api('/session');
  for (const label of document.querySelectorAll('[data-version]'))
    label.textContent = result.version ? ' · v' + result.version : '';
  csrf = result.csrfToken;
  $('#crypto-warning').hidden = result.cryptoSupported !== false;
  $('#retry-session').hidden = true;
  setupRequired = result.setupRequired === true;
  $('#admin-name').textContent = result.name ?? '';
  const words = (result.name ?? '').trim().split(/\s+/);
  $('.account-icon').textContent = words.slice(0, 2).map(word => Array.from(word)[0]).join('').toUpperCase();
  return result;
}

function showLogin() {
  disposeView?.();
  disposeView = null;
  viewEpoch++;
  stateLoadSequence++;
  state = null;
  loadingState = 0;
  shareSearch = shareType = shareSource = shareStatus = inviteSearch = inviteFilter = '';
  clearTimeout(toastTimer);
  $('#toast').hidden = true;
  $('#toast').textContent = '';
  $('[data-tab="devices"] .nav-badge')?.remove();
  $('#requests-link').classList.remove('has-pending');
  $('#requests-link').title = 'Device requests';
  $('#requests-link').setAttribute('aria-label', 'Device requests');
  closeMobileNavigation();
  resetGroupWorkspace();
  resetDeviceWorkspace();
  $('#content').replaceChildren();
  $('#admin-name').textContent = '';
  $('.account-icon').textContent = '';
  $('#server-name').textContent = 'Server';
  $('#server-name').removeAttribute('title');
  $('#app').hidden = true;
  $('#server-loading').hidden = true;
  $('#login-screen').hidden = false;
  $('#setup-screen').hidden = true;
  clearSetupSecrets();
  $('#login').elements.password.value = '';
  resetPasswordVisibility('#login');
  releaseEditor();
  $('#web-restarting').close();
  $('#confirmation').close();
  setBusy($('#confirmation-form'), false);
  $('#confirmation-error').textContent = '';
  $('#confirmation-name').textContent = $('#confirmation-id').textContent = $('#confirmation-detail').textContent = '';
  closeInviteDetails();
  pendingDeletion = null;
  document.title = 'BijouShare · Sign in';
}

function clearSetupSecrets() {
  $('#setup-password').value = '';
  $('#setup-confirmation').value = '';
  $('#setup-confirmation').setCustomValidity('');
  resetPasswordVisibility('#setup');
}

function resetPasswordVisibility(container) {
  document.querySelectorAll(`${container} [data-password-toggle]`).forEach(button => {
    const input = document.getElementById(button.dataset.passwordToggle);
    input.type = 'password'; button.setAttribute('aria-pressed', 'false'); button.textContent = 'Show';
    button.setAttribute('aria-label', input.id === 'setup-confirmation' ? 'Show password confirmation' : 'Show password');
  });
}
document.querySelectorAll('[data-password-toggle]').forEach(button => button.addEventListener('click', () => {
  const input = document.getElementById(button.dataset.passwordToggle), visible = input.type === 'password';
  input.type = visible ? 'text' : 'password';
  button.setAttribute('aria-pressed', String(visible)); button.textContent = visible ? 'Hide' : 'Show';
  button.setAttribute('aria-label', `${visible ? 'Hide' : 'Show'} ${input.id === 'setup-confirmation' ? 'password confirmation' : 'password'}`);
}));

function showSetup() {
  showLogin();
  $('#login-screen').hidden = true;
  $('#setup-screen').hidden = false;
  $('#setup-error').textContent = '';
  document.title = 'BijouShare · Set up server';
  $('#setup-server-name').focus();
}

function validateSetupFields() {
  const admin = $('#setup-admin-name'), password = $('#setup-password'), confirmation = $('#setup-confirmation');
  const host = $('#setup-link-host');
  try { if (host.value) linkAddress(host.value.trim()); host.setCustomValidity(''); }
  catch (error) { host.setCustomValidity(error.message); }
  admin.setCustomValidity(admin.value !== admin.value.trim() || /[\u0000-\u001f\u007f-\u009f]/.test(admin.value)
    ? 'Use an administrator name without surrounding whitespace or control characters.' : '');
  confirmation.setCustomValidity(confirmation.value && confirmation.value !== password.value ? 'The passwords do not match.' : '');
}
$('#setup').addEventListener('input', validateSetupFields);
$('#setup').addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.currentTarget;
  validateSetupFields();
  if (!form.reportValidity()) return;
  const values = new FormData(form);
  setBusy(form, true); $('#setup-error').textContent = '';
  try {
    const current = await session();
    if (!current.setupRequired) {
      showLogin(); $('#login-error').textContent = 'This server is already configured. Sign in to continue.'; return;
    }
    await api('/setup', 'POST', {
      serverName: values.get('serverName'), adminName: values.get('adminName'), linkHost: values.get('linkHost').trim(),
      password: values.get('password'), confirmPassword: values.get('confirmPassword')
    });
    const administrator = values.get('adminName');
    form.reset(); clearSetupSecrets(); setupRequired = false;
    showLogin(); $('#login').elements.name.value = administrator;
    await session();
    $('#login-error').textContent = '';
    toast('Server created. Sign in with your administrator account.');
    $('#login').elements.password.focus();
  } catch (error) {
    clearSetupSecrets();
    if ($('#setup-screen').hidden) $('#login-error').textContent = error.message;
    else { $('#setup-error').textContent = error.message; $('#setup-password').focus(); }
  } finally { setBusy(form, false); }
});

async function reload(keepSettings = false, owner = tab) {
  const epoch = viewEpoch, sequence = ++stateLoadSequence;
  const previousHeading = $('#content h1');
  loadingState = sequence;
  try {
    const updated = await api('/state?summary=true');
    if (epoch !== viewEpoch || sequence !== stateLoadSequence) return false;
    state = updated;
    // A delayed save must not replace a different page or reset unrelated settings forms.
    if (owner !== tab || previousHeading !== $('#content h1') || (keepSettings && tab === 'settings')) updateSidebar();
    else render();
    return true;
  } finally {
    if (loadingState === sequence) loadingState = 0;
  }
}
async function enter() {
  if (await reload()) { $('#server-loading').hidden = true; $('#login-screen').hidden = true; $('#setup-screen').hidden = true; $('#app').hidden = false; }
}

function canRefreshList() {
  return state && !loadingState && liveLists.includes(tab) && !document.hidden && !editorBusy && !$('#refresh').disabled &&
    (tab !== 'devices' || !deviceWorkspaceEditing()) &&
    !$('#editor').open && !$('#confirmation').open && !$('#invite-result').open &&
    !document.activeElement?.closest('#content :is(button, a, input, select, textarea, summary, [contenteditable])');
}
async function refreshLists() {
  if (!state || document.hidden) return;
  updateInviteExpiry();
  if (listPollBusy || !canRefreshList()) return;
  listPollBusy = true;
  const epoch = viewEpoch, sequence = ++stateLoadSequence, page = tab;
  const current = () => epoch === viewEpoch && sequence === stateLoadSequence && page === tab && canRefreshList();
  try {
    const directory = page === 'shares';
    const updated = await api(directory ? '/share-directory' : '/state?summary=true');
    if (!current()) return;
    $('#access-notice').hidden = true;
    const changed = directory ? JSON.stringify(state.shares) !== JSON.stringify(updated.shares) :
      state.inviteOnly !== updated.inviteOnly || state.serverName !== updated.serverName ||
      state.serverId !== updated.serverId || JSON.stringify(state.pendingDevices) !== JSON.stringify(updated.pendingDevices) ||
      JSON.stringify(state.groups) !== JSON.stringify(updated.groups) ||
      (tab === 'devices' ? JSON.stringify(state.devices) !== JSON.stringify(updated.devices) ||
          JSON.stringify(state.connectedIds) !== JSON.stringify(updated.connectedIds)
        : JSON.stringify(state.invites) !== JSON.stringify(updated.invites));
    state = directory ? {...state, ...updated} : updated;
    if (changed) {
      const headingFocused = document.activeElement === $('#content h1');
      render();
      if (headingFocused) $('#content h1')?.focus({preventScroll:true});
    }
  } catch (error) {
    if (current()) {
      $('#access-notice').textContent = 'This list may be out of date. ' + error.message;
      $('#access-notice').hidden = false;
    }
  }
  finally { listPollBusy = false; }
}
setInterval(refreshLists, 5000);
document.addEventListener('visibilitychange', refreshLists);

function toast(message) {
  clearTimeout(toastTimer);
  $('#toast').textContent = message;
  $('#toast').hidden = false;
  toastTimer = setTimeout(() => { $('#toast').hidden = true; }, 6500);
}

function setBusy(form, busy) {
  form.setAttribute('aria-busy', String(busy));
  form.querySelectorAll('button').forEach(button => { button.disabled = busy; });
  if (form.id === 'editor-form') $('#editor-fields').inert = busy;
}

$('#login').addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.currentTarget, fields = new FormData(form);
  setBusy(form, true); $('#login-error').textContent = '';
  try {
    const current = await session();
    if (current.setupRequired) { showSetup(); return; }
    await api('/login', 'POST', { name: fields.get('name').trim(), password: fields.get('password') });
    form.elements.password.value = '';
    await session(); await enter();
  } catch (error) { $('#login-error').textContent = error.message; form.elements.password.focus(); }
  finally { setBusy(form, false); }
});

$('#logout').addEventListener('click', async () => {
  $('#logout').disabled = true;
  try { await api('/logout', 'POST'); showLogin(); await session(); }
  catch (error) { toast(error.message); }
  finally { $('#logout').disabled = false; }
});
$('#refresh').addEventListener('click', async () => {
  $('#refresh').disabled = true;
  try { await reload(); toast('Server state refreshed.'); }
  catch (error) { toast(error.message); }
  finally { $('#refresh').disabled = false; }
});
$('#skip-navigation').addEventListener('click', event => { event.preventDefault(); $('#content').focus(); });
const navToggle = $('#nav-toggle');
function closeMobileNavigation() {
  navToggle.setAttribute('aria-expanded', 'false');
}
navToggle.addEventListener('click', () => navToggle.setAttribute('aria-expanded', String(navToggle.getAttribute('aria-expanded') === 'false')));
window.addEventListener('hashchange', () => {
  if (!state) return;
  closeMobileNavigation();
  render();
  if (tab === 'shares') void refreshLists();
  $('#content h1')?.focus({preventScroll: true});
  const section = location.hash === '#settings/enrollment' ? $('#invite-only') :
    location.hash === '#settings/retention' ? $('#retention-count') : null;
  if (section) {
    section.closest('.panel').scrollIntoView({block:'center'});
    section.focus({preventScroll:true});
  } else window.scrollTo(0, 0);
});
$('#rail-body nav').addEventListener('click', event => {
  if (event.target.closest('a')?.getAttribute('aria-current') === 'page' && navToggle.getAttribute('aria-expanded') === 'true') {
    closeMobileNavigation();
    $('#content h1')?.focus();
  }
});

function permissionText(mask) {
  const all = state.permissions.reduce((value, permission) => value | permission.value, 0);
  if (mask === all) return 'Full control';
  if (!mask) return 'None';
  return state.permissions.filter(permission => (mask & permission.value) !== 0)
    .map(permission => permissionLabels[permission.name] ?? permission.name).join(', ');
}

function updateVpnOverview(vpns) {
  const list = $('#vpn-overview-list');
  const status = $('#vpn-overview-status');
  const description = vpns.length
    ? `${vpns.filter(v => v.enabled).length} of ${vpns.length} enabled · ${vpns.reduce((n, v) => n + v.members.length, 0)} connected`
    : 'No VPNs configured.';
  if (status.textContent !== description) status.textContent = description;
  const remaining = new Map(Array.from(list.children, node => [node.dataset.id, node]));
  for (const [index, vpn] of vpns.entries()) {
    let network = remaining.get(vpn.id);
    if (!network) {
      network = document.createElement('details');
      network.dataset.id = vpn.id;
      network.open = vpn.members.length > 0;
    }
    remaining.delete(vpn.id);
    if (list.children[index] !== network) list.insertBefore(network, list.children[index] ?? null);
    // Keep the disclosure, focus and selected fingerprint stable while counters change.
    const {members, ...config} = vpn;
    const key = JSON.stringify([config, members.map(m => [m.name, m.fingerprint, m.address])]);
    if (network.snapshot !== key) {
      network.snapshot = key;
      const summary = network.querySelector('summary') ?? network.appendChild(document.createElement('summary'));
      summary.innerHTML = `${icon('chevron')}<strong><bdi>${escapeHtml(vpn.name)}</bdi></strong>
        <code>${escapeHtml(vpn.subnet)}</code><span>${members.length} connected</span>${enabled(vpn.enabled)}`;
      const body = network.querySelector('div') ?? network.appendChild(document.createElement('div'));
      const free = Math.max(0, vpn.capacity - vpn.reserved - members.length);
      body.innerHTML = `<div class="vpn-overview-info"><span>Router <code>${escapeHtml(vpn.gateway)}</code></span>
        <span>Broadcast <code>${escapeHtml(vpn.broadcast)}</code></span>
        <span>DHCP · ${free.toLocaleString()} of ${vpn.capacity.toLocaleString()} free${vpn.reserved ? ' · ' + vpn.reserved.toLocaleString() + ' reserved' : ''}</span></div>
        ${members.length ? `<table aria-label="${escapeHtml(vpn.name)} connected devices">
          <thead><tr><th>Device and fingerprint</th><th>VPN address</th><th>Connected for</th><th>From device</th><th>To device</th><th>Dropped packets</th></tr></thead>
          <tbody>${members.map(member => `<tr>
            <td><strong><bdi>${escapeHtml(member.name)}</bdi></strong><code class="fingerprint">${escapeHtml(member.fingerprint)}</code></td>
            <td><code>${escapeHtml(member.address)}</code></td><td data-label="Connected for"></td>
            <td data-label="From device"></td><td data-label="To device"></td><td data-label="Dropped packets"></td>
          </tr>`).join('')}</tbody></table>` : ''}`;
    }
    const rows = network.querySelectorAll('tbody tr');
    members.forEach((member, i) => {
      const s = member.connectedSeconds;
      const duration = s < 60 ? s + 's' : s < 3600 ? Math.floor(s / 60) + 'm ' + s % 60 + 's'
        : Math.floor(s / 3600) + 'h ' + Math.floor(s / 60) % 60 + 'm';
      const stats = [duration, formatTransferSize(member.fromDevice), formatTransferSize(member.toDevice), member.dropped.toLocaleString()];
      stats.forEach((text, j) => {
        const cell = rows[i].cells[j + 2];
        if (cell.textContent !== text) cell.textContent = text;
      });
    });
  }
  for (const node of remaining.values()) node.remove();
}

function updateLiveDevices(devices, connectedIds, vpns, uptime, identities) {
  const connected = new Set(connectedIds);
  const online = devices.filter(device => connected.has(device.id));
  const list = $('#online-devices');
  const text = (element, value) => { if (element.textContent !== value) element.textContent = value; };
  const count = online.length.toLocaleString();
  text($('#online-count'), count + ' / ' + devices.length.toLocaleString());
  text($('#online-total'), count);
  text($('#vpn-count'), vpns.reduce((n, vpn) => n + vpn.members.length, 0).toLocaleString());
  if (Number.isFinite(uptime)) {
    const minutes = Math.floor(uptime / 60), hours = Math.floor(minutes / 60);
    const duration = hours >= 24 ? `${Math.floor(hours / 24)}d ${hours % 24}h` : hours ? `${hours}h ${minutes % 60}m` : minutes ? minutes + 'm' : '< 1m';
    text($('#uptime'), ' · Up for ' + duration);
  }
  $('#online-empty').hidden = online.length !== 0;
  const old = new Map(Array.from(list.children, row => [row.dataset.id, row]));
  online.forEach(({id, name, traffic}, index) => {
    let row = old.get(id);
    if (!row) {
      row = document.createElement('li');
      row.dataset.id = id;
      row.innerHTML = `${tile('monitor', deviceTone(identities.get(id)))}<bdi></bdi>
        <svg aria-hidden="true" viewBox="0 0 118 30"><polyline fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg><span class="device-rate"></span>`;
    }
    old.delete(id);
    if (list.children[index] !== row) list.insertBefore(row, list.children[index] ?? null);
    const label = row.querySelector('bdi');
    text(label, name);
    const title = identities.has(id) ? name + ' · ' + shortFingerprint(identities.get(id)) : name;
    if (label.title !== title) label.title = title;
    const values = traffic.samples.map(sample => sample.readBytes + sample.writeBytes);
    text(row.lastElementChild, formatTransferSize(values.at(-1) ?? 0) + '/s');
    const peak = Math.max(1, ...values);
    const points = values.length > 1 ? values.map((v, i) => (60 - values.length + i) * 2 + ',' + Math.round(28 - 26 * v / peak)).join(' ') : '0,28 118,28';
    const line = row.querySelector('polyline');
    if (line.getAttribute('points') !== points) line.setAttribute('points', points);
  });
  for (const row of old.values()) row.remove();
  text($('#vpn-summary'), vpns.length === 1 ? vpns[0].name + ' · ' + vpns[0].subnet : vpns.length ? vpns.length + ' private networks' : 'No VPNs configured');
}

function monitorOverview() {
  const aggregate = new TransferChart($('#all-transfers'), 'File transfers');
  const list = $('#device-transfers'), status = $('#transfer-status'), emptyList = $('#transfers-empty');
  const cards = new Map();
  const identities = new Map(state.devices.map(d => [d.id, d.fingerprint || d.publicIdentity]));
  $('#vpn-jump').addEventListener('click', () => {
    $('#vpn-overview').scrollIntoView({block:'start'});
    $('#vpn-overview-heading').focus({preventScroll:true});
  });
  // Prepare charts just before they scroll into view. Each update carries the full minute of history.
  const observer = typeof IntersectionObserver === 'function' ? new IntersectionObserver(entries => {
    for (const {target, isIntersecting} of entries) {
      const card = cards.get(target.dataset.deviceId);
      if (card?.host === target) card.chart.setHistoryVisible(isIntersecting);
    }
  }, {rootMargin: '400px 0px'}) : null;
  const stop = watchTransfers(signal => api('/transfers', 'GET', undefined, signal), ({aggregate: traffic, devices, connectedIds = [], uptimeSeconds, vpns = []}) => {
    state.connectedIds = connectedIds;
    updateLiveDevices(devices, connectedIds, vpns, uptimeSeconds, identities);
    $('#overview-live').textContent = 'Online';
    $('#overview-live').classList.remove('retrying');
    aggregate.update(traffic);
    updateVpnOverview(vpns);
    status.hidden = true;
    emptyList.hidden = devices.length !== 0;
    const ids = new Set(devices.map(device => device.id));
    for (const [id, card] of cards) {
      if (!ids.has(id)) {
        observer?.unobserve(card.host);
        card.host.remove();
        cards.delete(id);
      }
    }
    const names = new Set(), repeatedNames = new Set();
    for (const {name} of devices) {
      if (names.has(name)) repeatedNames.add(name);
      names.add(name);
    }
    devices.forEach(({id, name, traffic}, index) => {
      const title = repeatedNames.has(name) ? name + ' · ' + shortFingerprint(identities.get(id) || id) : name;
      let card = cards.get(id);
      if (!card) {
        const host = document.createElement('section');
        host.dataset.deviceId = id;
        card = {host, chart: new TransferChart(host, title, {headingLevel: 3})};
        cards.set(id, card);
        if (observer) {
          card.chart.setHistoryVisible(false);
          observer.observe(host);
        }
      }
      if (list.children[index] !== card.host) list.insertBefore(card.host, list.children[index] ?? null);
      card.chart.setTitle(title);
      card.chart.update(traffic);
    });
  }, () => {
    $('#overview-live').textContent = 'Reconnecting';
    $('#overview-live').classList.add('retrying');
    status.textContent = 'Transfer updates interrupted. Retrying…';
    $('#vpn-overview-status').textContent = 'VPN status may be outdated. Retrying…';
    status.hidden = false;
  });
  return () => {
    stop();
    observer?.disconnect();
    cards.clear();
  };
}

function renderOverview() {
  const { devices, pendingDevices, activity } = state;
  const shares = state.shares.filter(share => !share.isAggregate);
  const pending = pendingDevices.filter(device => !device.rejected).length;
  const stats = [
    ['devices', 'devices', 'blue', 'Connected devices', '— / ' + devices.length, 'online-count'],
    ['shares', 'folder', 'violet', 'Active shares', shares.filter(s => s.enabled && (!s.publisher || s.online)).length],
    [null, 'shield', 'mint', 'VPN peers', '—', 'vpn-count'],
    state.inviteOnly ? ['invites', 'key', 'amber', 'Active invites', state.invites.filter(invite => inviteStatus(invite) === 'Active').length]
      : ['devices', 'clock', 'amber', pending === 1 ? 'Pending request' : 'Pending requests', pending]
  ];
  const events = activity.slice(0, 4).map(event => {
    const date = new Date(event.time);
    return `<tr><td><time datetime="${escapeHtml(event.time)}" title="${escapeHtml(date.toLocaleString())}">${escapeHtml(date.toLocaleTimeString([], {hour12:false}))}</time></td>
      <td>${activityActor(event)}</td><td>${escapeHtml(event.action.replace(/([a-z])([A-Z])/g, '$1 $2'))}</td>
      <td><bdi>${escapeHtml(event.target)}</bdi></td><td>${activityResult(event.result)}</td></tr>`;
  }).join('');
  const host = state.linkHost && state.linkHost.includes(':') && !state.linkHost.startsWith('[') ? '[' + state.linkHost + ']' : state.linkHost;
  return `<div class="page-heading"><div><h1 id="overview-title" tabindex="-1">${escapeHtml(state.serverName)}
      <span id="overview-live" class="ui-badge mint">Online</span></h1><p class="muted">${host ? escapeHtml(host) + ':' : 'TCP '}${state.filePort}<span id="uptime"></span></p></div>
      <div class="page-actions"><button type="button" data-new="invites">${icon('key')}Create invite</button>${newButton('Add share', 'shares')}</div></div>
    ${metrics(stats)}
    <div class="overview-live">
      <section id="all-transfers"></section>
      <section class="panel live-panel"><div class="panel-title"><h2>Connected devices <span class="count" id="online-total">—</span></h2><a class="text-link" href="#devices">View all${icon('arrow')}</a></div>
        <ul id="online-devices"></ul><p id="online-empty" class="muted" hidden>No connected devices.</p>
        <button id="vpn-jump" type="button">${tile('shield','mint')}<strong id="vpn-summary">VPNs</strong><span class="text-link">VPN status ${icon('arrow')}</span></button>
      </section>
    </div>
    <p id="transfer-status" class="hint" role="status">Waiting for transfer data…</p>
    <section class="panel recent-events"><div class="panel-title"><h2>Recent activity</h2><a class="text-link" href="#activity">View activity${icon('arrow')}</a></div>
      ${events ? `<div class="table-wrap" role="region" aria-label="Recent activity" tabindex="0"><table><thead><tr><th>Time</th><th>Actor</th><th>Operation</th><th>Resource</th><th>Result</th></tr></thead><tbody>${events}</tbody></table></div>` : empty('No recent events', 'Connections and file operations will appear here.')}</section>
    <section id="vpn-overview" class="panel" aria-labelledby="vpn-overview-heading">
      <div class="panel-title"><h2 id="vpn-overview-heading" tabindex="-1">${icon('shield')}VPN status</h2>
        <span id="vpn-overview-status" role="status">Checking VPNs…</span>
        <a class="text-link" href="#shares">Manage shares${icon('arrow')}</a></div>
      <div id="vpn-overview-list"></div>
    </section>
    <section class="device-transfers-section" aria-labelledby="device-transfers-heading"><h2 id="device-transfers-heading">Transfers by device</h2>
      <p id="transfers-empty" class="hint" hidden>No enrolled devices.</p><div id="device-transfers"></div></section>
    <div class="overview-grid">${renderConnectionLink()}${renderServerIdentity()}</div>`;
}

function activeOptions(share) {
  return [share.compression && 'Compression', share.kind === 'filesystem' && share.prefetch && 'Prefetching'].filter(Boolean).join(' · ');
}

function renderSharesTable() {
  const groups = new Map(state.groups.map(group => [group.id, group.name]));
  const assignments = new Map();
  for (const rule of state.rules) {
    if (!groups.has(rule.groupId)) continue;
    if (!assignments.has(rule.shareId)) assignments.set(rule.shareId, new Set());
    assignments.get(rule.shareId).add(groups.get(rule.groupId));
  }
  const rows = state.shares.map(share => {
    const kind = share.kind || 'filesystem', options = activeOptions(share);
    const name = `<div class="share-name">${tile(share.isAggregate ? 'layers' : shareIcon(kind), shareColor(kind))}<div><strong>${escapeHtml(share.name)}</strong>${options ? `<small>${options}</small>` : ''}</div></div>`;
    const assigned = [...(assignments.get(share.id) ?? [])].map(escapeHtml).join(' · ') || '—';
    return share.isAggregate
      ? `<tr><td>${name}</td><td>All shares</td><td>All current and future shares</td><td data-label="Group rules">${assigned}</td><td>${badge('Built-in','blue')}</td><td></td></tr>`
      : `<tr><td>${name}</td><td>${shareKinds[kind]}</td><td class="mono" data-label="Source">${escapeHtml(shareTarget(share, true))}${serverListenerStatus(share)}</td><td data-label="Group rules">${assigned}</td><td>${enabled(share.enabled)}</td><td>${shareActions(share)}</td></tr>`;
  });
  const filters = rows.length > 1 ? `<div class="share-filters">
    <input type="search" id="share-search" placeholder="Find a share, group or target" aria-label="Find a share, group or target" autocomplete="off">
    <select id="share-type" aria-label="Filter by share type"><option value="">All types</option>
      ${Object.entries(shareKinds).map(([kind, label]) => `<option value="${kind}">${label}</option>`).join('')}</select>
    <select id="share-source" aria-label="Filter by source"><option value="">All sources</option><option value="server">This server</option><option value="device">Devices</option></select>
    <select id="share-status" aria-label="Filter by status"><option value="">All statuses</option><option value="enabled">Enabled</option><option value="disabled">Disabled</option></select>
    <span class="muted" id="share-count" role="status"></span>
  </div>` : '';
  return `<div id="share-directory" class="panel">${filters}${table(['Share', 'Type', 'Source', 'Group rules', 'Status', ''], rows, '', 'Add a share to get started.')}
    <div class="callout" id="no-shares" hidden>No matching shares. <button type="button" class="quiet">Clear filters</button></div></div>`;
}

function bindShareFilters() {
  const search = $('#share-search'), type = $('#share-type');
  const source = $('#share-source'), status = $('#share-status');
  if (!search) { shareSearch = shareType = shareSource = shareStatus = ''; return; }
  const rows = Array.from($('#share-directory tbody').rows, (row, index) => ({
    row, kind: state.shares[index].kind || 'filesystem',
    source: state.shares[index].isAggregate ? '' : state.shares[index].publisher ? 'device' : 'server',
    status: state.shares[index].isAggregate ? '' : state.shares[index].enabled ? 'enabled' : 'disabled',
    text: Array.from(row.cells).slice(0, 4).map(cell => cell.textContent).join(' ').toLowerCase()
  }));
  function apply() {
    shareSearch = search.value;
    shareType = type.value;
    shareSource = source.value;
    shareStatus = status.value;
    const query = shareSearch.trim().toLowerCase();
    let found = 0;
    for (const item of rows) {
      const hidden = (shareType !== '' && item.kind !== shareType) || (shareSource !== '' && item.source !== shareSource) ||
        (shareStatus !== '' && item.status !== shareStatus) || !item.text.includes(query);
      if (item.row.hidden !== hidden) item.row.hidden = hidden;
      if (!hidden) found++;
    }
    $('#share-count').textContent = found + ' of ' + rows.length;
    $('#no-shares').hidden = found !== 0;
    $('#share-directory .panel').hidden = !found;
  }
  search.value = shareSearch;
  type.value = shareType;
  source.value = shareSource;
  status.value = shareStatus;
  source.addEventListener('change', apply);
  status.addEventListener('change', apply);
  search.addEventListener('input', apply);
  type.addEventListener('change', apply);
  $('#no-shares button').addEventListener('click', () => {
    search.value = type.value = source.value = status.value = '';
    apply();
    search.focus();
  });
  apply();
}

const formattedFingerprint = value => String(value ?? '').match(/.{1,8}/g)?.join(' ') ?? '';
const deviceGroups = device => device.groupIds.map(id => `<span class="pill">${escapeHtml(nameOf(state.groups, id))}</span>`).join(' ') || '<span class="muted">No groups — no access</span>';
const timeText = value => `<time datetime="${escapeHtml(value)}">${escapeHtml(new Date(value).toLocaleString())}</time>`;

const inviteIsUsedUp = invite => invite.maxUses != null && invite.uses >= invite.maxUses;
const canRemoveInvite = invite => invite.revoked || inviteIsUsedUp(invite);

function inviteStatus(invite) {
  if (invite.revoked) return 'Revoked';
  if (inviteIsUsedUp(invite)) return 'Used up';
  if (invite.expiresUtc && new Date(invite.expiresUtc).getTime() <= Date.now()) return 'Expired';
  return 'Active';
}

function updateInviteExpiry() {
  if (tab === 'overview' && state.inviteOnly) {
    const count = $('#content .stat[href="#invites"] strong');
    const active = state.invites.filter(invite => inviteStatus(invite) === 'Active').length.toLocaleString();
    if (count && count.textContent !== active) count.textContent = active;
  } else if (tab === 'invites') {
    let changed = false;
    for (const pill of document.querySelectorAll('[data-expires]')) {
      if (Date.parse(pill.dataset.expires) > Date.now()) continue;
      pill.textContent = 'Expired';
      pill.className = 'ui-badge amber';
      delete pill.dataset.expires;
      changed = true;
    }
    if (changed) {
      $('#invite-stats').innerHTML = inviteStats();
      $('#invite-filter').dispatchEvent(new Event('change'));
    }
  }
}

function inviteStats() {
  const invites = state.invites;
  return metrics([
    [null, 'key', 'blue', 'Active invites', invites.filter(i => inviteStatus(i) === 'Active').length],
    [null, 'devices', 'mint', 'Recorded uses', invites.reduce((n, item) => n + item.uses, 0)],
    [null, 'clock', 'amber', 'Expired invites', invites.filter(i => inviteStatus(i) === 'Expired').length],
    ['settings/enrollment', 'shield', 'violet', 'Invite-only enrollment', state.inviteOnly ? 'On' : 'Off']
  ]);
}

function renderInvites() {
  const actions = pageActions(pageLink('settings/enrollment','settings','Enrollment settings'), newButton('Create invite','invites'));
  return heading('Invites', 'Invite links grant the selected groups when a new device enrolls.', actions) +
    `<div id="invite-stats">${inviteStats()}</div><section class="panel" id="invite-directory"><div class="share-filters">
      <input type="search" id="invite-search" aria-label="Find by group or invite" placeholder="Find by group or invite">
      <select id="invite-filter" aria-label="Invite status"><option value="">All statuses</option>
      ${['Active','Used up','Expired','Revoked'].map(status => `<option>${status}</option>`).join('')}</select>
      <span class="muted" id="invite-count" role="status"></span></div>` +
    table(['Invite', 'Groups', 'Uses', 'Expires', 'Status', ''], state.invites.map(invite => {
      const status = inviteStatus(invite), removable = canRemoveInvite(invite);
      const action = removable ? 'Remove' : 'Revoke';
      const expiry = status === 'Active' && invite.expiresUtc ? ' data-expires="' + escapeHtml(invite.expiresUtc) + '"' : '';
      const tone = {Active:'mint', Revoked:'red', Expired:'amber'}[status] || 'gray';
      return `<tr data-invite-id="${escapeHtml(invite.id)}"><td><div class="share-name">${tile('key', status === 'Active' ? 'blue' : 'gray')}<div><strong>${escapeHtml(invite.name)}</strong><small>Created ${timeText(invite.createdUtc)}</small></div></div></td>
        <td><div class="invite-groups">${deviceGroups(invite)}</div></td><td data-label="Uses">${invite.uses} / ${invite.maxUses ?? '∞'}</td><td data-label="Expires">${invite.expiresUtc ? timeText(invite.expiresUtc) : 'Never'}</td>
        <td><span class="ui-badge ${tone}"${expiry}>${status}</span></td>
        <td><button type="button" class="quiet danger" ${removable ? 'data-remove-record' : 'data-delete'}="invites" data-id="${escapeHtml(invite.id)}" aria-label="${action} invite ${escapeHtml(invite.name)}">${action}</button></td></tr>`;
    }), '', 'Create an invite and share its link with the devices you want to enroll.') +
    '<div id="no-invites" class="callout" hidden>No matching invites. <button type="button" class="quiet">Clear filters</button></div></section><p class="hint">Copy the private link when you create an invite. The full code is shown only once. Existing memberships and blocks stay in place.</p>';
}

function bindInviteFilters() {
  const search = $('#invite-search'), status = $('#invite-filter');
  const rows = Array.from(document.querySelectorAll('[data-invite-id]'));
  function apply() {
    inviteSearch = search.value;
    inviteFilter = status.value;
    const query = inviteSearch.trim().toLocaleLowerCase();
    let found = 0;
    for (const row of rows) {
      row.hidden = (!!inviteFilter && row.cells[4].textContent !== inviteFilter) ||
        !(row.cells[0].textContent + ' ' + row.cells[1].textContent).toLocaleLowerCase().includes(query);
      if (!row.hidden) found++;
    }
    const noMatches = rows.length > 0 && found === 0;
    $('#invite-count').textContent = found + ' of ' + rows.length;
    $('#no-invites').hidden = !noMatches;
    $('#invite-directory .panel').hidden = noMatches;
  }
  search.value = inviteSearch;
  status.value = inviteFilter;
  search.addEventListener('input', apply);
  status.addEventListener('change', apply);
  $('#no-invites button').addEventListener('click', () => {
    search.value = status.value = '';
    apply();
    search.focus();
  });
  apply();
}

function bindRamCache() {
  const form = $('#ram-cache'), toggle = form.elements.ramCache, limit = form.elements.limitMiB;
  const error = $('#ram-error'), usage = $('#ram-usage'), submit = form.querySelector('button');
  let saved = state.performance ?? { ramCache: false, limitMiB: 256 };
  let stop, latest;
  function sync() {
    limit.disabled = $('#ram-options').hidden = !toggle.checked;
    const same = toggle.checked === saved.ramCache && (!toggle.checked || limit.valueAsNumber === saved.limitMiB);
    submit.disabled = same || form.inert;
    showCacheUsage(usage, same && toggle.checked && latest, saved.limitMiB);
  }
  function monitor() {
    stop?.();
    latest = null;
    sync();
    if (saved.ramCache) stop = watchTransfers(
      signal => api('/server/cache-usage', 'GET', undefined, signal),
      snapshot => { latest = snapshot; sync(); },
      () => { latest = null; sync(); }, 3000);
  }
  monitor();
  form.addEventListener('input', () => { error.textContent = ''; sync(); });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (submit.disabled) return;
    const epoch = viewEpoch;
    const options = { ramCache: toggle.checked, limitMiB: toggle.checked ? limit.valueAsNumber : saved.limitMiB };
    error.textContent = '';
    form.inert = true;
    setBusy(form, true);
    try {
      await api('/server/performance', 'POST', options);
      if (!state || viewEpoch !== epoch) return;
      state.performance = saved = options;
      limit.value = saved.limitMiB;
      if (form.isConnected) monitor();
      toast('Cache settings saved.');
    } catch (e) { error.textContent = e.message; }
    finally { form.inert = false; setBusy(form, false); sync(); }
  });
  return () => stop?.();
}

function renderSettings() {
  const browserPort = Number(location.port || (location.protocol === 'https:' ? 443 : 80));
  const canChangeWebPort = browserPort === state.webPort && state.webPortEditable !== false;
  let webPortHint = 'This page will reopen on the new port when the web UI is ready.';
  if (state.webPort == null) webPortHint = 'The web listener is managed by the server’s hosting configuration.';
  else if (!canChangeWebPort) webPortHint = 'To change this port, open the console directly from the BijouShare Server tray icon.';
  const cache = `<section class="panel"><div class="panel-title"><h2>${icon('layers')}File read cache</h2></div>
      <form id="ram-cache" class="password-form">
        <label class="perf-option"><span><span id="ram-label">Cache in RAM</span>
          <span class="hint" id="ram-hint">Reuse frequently read data across authorized clients while the file is open.</span></span>
          <input type="checkbox" role="switch" name="ramCache" aria-labelledby="ram-label" aria-describedby="ram-hint" aria-controls="ram-options" ${state.performance?.ramCache ? 'checked' : ''}></label>
        <div id="ram-options" hidden>
          <label for="ram-limit">Cache limit (MiB)</label>
          <input id="ram-limit" name="limitMiB" type="number" min="16" max="8192" required value="${escapeHtml(state.performance?.limitMiB ?? 256)}">
          <div class="cache-usage" id="ram-usage" hidden></div>
        </div>
        <p id="ram-error" class="error" role="alert"></p><button class="primary" type="submit" disabled>Save cache settings</button>
      </form></section>`;
  const enrollment = `<section class="panel"><div class="panel-title"><h2>${icon('devices')}Device enrollment</h2><a class="text-link" href="#invites">Manage invites${icon('arrow')}</a></div>
      <form id="device-enrollment" class="password-form">
        <label class="perf-option">Invite only<input type="checkbox" role="switch" id="invite-only" name="inviteOnly" aria-describedby="enrollment-hint" ${state.inviteOnly ? 'checked' : ''}></label>
        <p id="enrollment-hint" class="hint">Require a valid invite link for each new device. This pauses manual approvals. Approved devices can reconnect as usual.</p>
        <div class="settings-pair"><div><label for="request-lifetime">Request lifetime (minutes)</label>
        <input id="request-lifetime" name="pendingLifetimeMinutes" type="number" min="1" max="525600" required value="${escapeHtml(state.pendingLifetimeMinutes)}" aria-describedby="lifetime-hint">
        <p id="lifetime-hint" class="hint">Measured from the first request. Reconnecting does not extend it. Explicit blocks never expire.</p>
        </div><div><label for="requests-per-address">Pending requests per address</label>
        <input id="requests-per-address" name="maxPendingPerAddress" type="number" min="1" max="2147483647" required value="${escapeHtml(state.maxPendingPerAddress)}" aria-describedby="quota-hint">
        <p id="quota-hint" class="hint">Each IPv4 address or IPv6 /64 has its own queue. New requests replace the oldest when full. Lower limits apply immediately.</p>
        </div></div><p id="enrollment-error" class="error" role="alert"></p><button class="primary" type="submit">Save enrollment settings</button>
      </form></section>`;
  const ports = `<section class="panel"><div class="panel-title"><h2>${icon('link')}Listening ports</h2></div>
      <form id="server-ports" class="password-form">
        <div class="settings-pair"><div><label for="file-port">File service port</label><input id="file-port" name="filePort" type="number" min="1" max="65535" required value="${escapeHtml(state.filePort)}" aria-describedby="file-port-hint">
        <p id="file-port-hint" class="hint">Clients use this TCP port to connect. Update your firewall and saved links if you change it.</p>
        </div><div><label for="web-port">Web UI port</label><input id="web-port" name="webPort" type="number" min="1" max="65535" ${canChangeWebPort ? 'required' : 'disabled'} value="${escapeHtml(state.webPort)}" aria-describedby="web-port-hint">
        <p id="web-port-hint" class="hint">${webPortHint}</p>
        </div></div><p id="ports-error" class="error" role="alert"></p><button class="primary" type="submit">Save ports</button>
      </form></section>`;
  const password = `<div class="panel"><div class="panel-title"><h2>${icon('key')}Administrator password</h2></div><form id="password-form" class="password-form">
      <label>Current password<input name="currentPassword" type="password" autocomplete="current-password" required maxlength="1024"></label>
      <div class="settings-pair"><label>New password<input name="newPassword" type="password" autocomplete="new-password" minlength="14" maxlength="1024" required aria-describedby="password-hint"></label>
      <label>Confirm new password<input name="confirmation" type="password" autocomplete="new-password" minlength="14" maxlength="1024" required></label>
      </div><span class="hint" id="password-hint">At least 14 characters. Changing it ends existing administrator sessions.</span><p id="password-error" class="error" role="alert"></p><button type="submit" class="primary">Update password</button></form></div>`;
  return heading('Settings', 'Manage server identity, client access and performance.') +
    `<div class="settings-grid server-settings">
       <div class="settings-stack">${renderServerIdentity(true)}${ports}${password}</div>
       <div class="settings-stack">${renderConnectionLink(true)}${enrollment}${renderRetention()}${cache}</div>
     </div>`;
}

function render() {
  if (location.hash === '#permissions') history.replaceState(history.state, '', '#groups');
  const requested = location.hash.slice(1).split('/')[0] || 'overview';
  if (requested !== 'shares') shareSearch = shareType = shareSource = shareStatus = '';
  if (requested !== 'invites') inviteSearch = inviteFilter = '';
  tab = tabs.includes(requested) ? requested : 'overview';
  const label = tab[0].toUpperCase() + tab.slice(1);
  document.querySelectorAll('[data-tab]').forEach(link => {
    link.classList.toggle('active', link.dataset.tab === tab);
    if (link.dataset.tab === tab) link.setAttribute('aria-current', 'page'); else link.removeAttribute('aria-current');
  });
  $('#crumb').textContent = label;
  updateSidebar();
  const renderers = {
    federation: federationPage, overview: renderOverview, groups: renderGroupWorkspace,
    applications: applicationsPage,
    shares: () => heading('Shares', 'Publish items from this server or a connected device. Groups control access.', pageActions(pageLink('groups','users','Manage groups'), newButton('Add share', 'shares'))) + renderSharesTable() +
      (state.storageAccount && state.shares.some(s => s.localPath) ? `<p class="hint">To let devices create files or folders on this server, give <strong>${escapeHtml(state.storageAccount)}</strong> NTFS write access to the destination folder.</p>` : ''),
    devices: renderDeviceWorkspace, invites: renderInvites, activity: renderActivity, settings: renderSettings
  };
  disposeView?.();
  $('#content').innerHTML = renderers[tab]();
  if (liveLists.includes(tab)) {
    const notice = document.createElement('p');
    notice.id = 'access-notice';
    notice.className = 'callout';
    notice.hidden = true;
    notice.setAttribute('role', 'status');
    $('#content .page-heading').after(notice);
  }
  disposeView = null;
  if (tab === 'overview') disposeView = monitorOverview();
  else if (tab === 'federation') disposeView = bindFederation();
  else if (tab === 'applications') disposeView = bindApplications();
  else if (tab === 'shares') bindShareFilters();
  else if (tab === 'invites') bindInviteFilters();
  else if (tab === 'activity') disposeView = showActivity();
  else if (tab === 'settings') {
    bindRetention();
    disposeView = bindRamCache();
  }
  $('#device-enrollment')?.addEventListener('submit', changeEnrollment);
  $('#link-host-form')?.addEventListener('submit', saveLinkHost);
  $('#rename-server')?.addEventListener('submit', changeServerName);
  $('#server-ports')?.addEventListener('submit', changeServerPorts);
  $('#password-form')?.addEventListener('submit', changePassword);
}

function updateSidebar() {
  const pendingCount = state.pendingDevices.filter(device => !device.rejected).length;
  const deviceLink = document.querySelector('[data-tab="devices"]');
  let badge = deviceLink.querySelector('.nav-badge');
  if (pendingCount && !state.inviteOnly) {
    if (!badge) { badge = document.createElement('span'); badge.className = 'nav-badge'; deviceLink.append(badge); }
    badge.textContent = pendingCount;
    badge.setAttribute('aria-label', `${pendingCount} pending device ${pendingCount === 1 ? 'request' : 'requests'}`);
  } else if (badge) badge.remove();
  $('#requests-link').classList.toggle('has-pending', !!pendingCount && !state.inviteOnly);
  $('#requests-link').title = badge?.isConnected ? badge.getAttribute('aria-label') : 'Device requests';
  $('#requests-link').setAttribute('aria-label', $('#requests-link').title);
  $('#server-name').textContent = state.serverName;
  $('#server-name').title = serverFolderName();
  document.title = `${state.serverName} · ${$('#crumb').textContent} · BijouShare`;
}

function field(name, label, value = '', hint = '') {
  const id = `editor-${name}`;
  return `<label for="${id}">${label}</label><input id="${id}" name="${name}" value="${escapeHtml(value)}" required maxlength="${name === 'localPath' || name === 'path' ? '2048' : '100'}" ${hint ? `aria-describedby="${id}-hint"` : ''}>${hint ? `<span class="hint" id="${id}-hint">${hint}</span>` : ''}`;
}

function inviteGroupFields() {
  const groups = state.groups.filter(group => !group.isAdministrator && !group.inherited);
  return `<fieldset class="memberships"><legend>Group memberships</legend><div class="check-grid">${groups.map(group => `<label class="check"><input type="checkbox" name="group" value="${group.id}">${escapeHtml(group.name)}</label>`).join('') || '<p class="hint">Create a custom group to include permissions in an invite.</p>'}</div></fieldset><p class="hint">Administrator can only be assigned directly to a device. An invite without groups enrolls a device without granting access to shares.</p>`;
}

function releaseEditor() {
  editorSave = null;
  editorBusy = false;
  $('#editor').close();
  $('#editor-fields').replaceChildren();
  $('#editor-error').textContent = '';
  setBusy($('#editor-form'), false);
}

function openEditor(title, fields, save, buttonLabel = 'Save changes') {
  $('#editor-title').textContent = title; $('#editor-fields').innerHTML = fields;
  $('#editor-error').textContent = ''; $('#editor-submit').textContent = buttonLabel;
  editorSave = save;
  $('#editor').showModal();
  $('#editor').scrollTop = 0;
  $('#editor-fields').scrollTop = 0;
  $('#editor-name')?.focus({preventScroll:true});
}

function localDateTime(value) {
  const date = new Date(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

function createInvite() {
  openEditor('Create invite', field('name', 'Invite name') + inviteGroupFields() +
    `<div class="invite-limits"><fieldset><legend>Number of uses</legend><label class="check"><input type="checkbox" name="unlimitedUses">Unlimited uses</label><label for="invite-max-uses">Use limit</label><input id="invite-max-uses" name="maxUses" type="number" min="1" max="1000000" step="1" value="1" required><p class="hint">Each newly enrolled device uses one. Reconnecting an enrolled device uses none.</p></fieldset><fieldset><legend>Expiration</legend><label class="check"><input type="checkbox" name="neverExpires">Never expires</label><label for="invite-expires">Expires at</label><input id="invite-expires" name="expiresUtc" type="datetime-local" value="${localDateTime(Date.now() + 7 * 24 * 60 * 60 * 1000)}" required><p class="hint">Shown in your local time zone. The server checks expiration on enrollment.</p></fieldset></div>`,
    async form => {
      const values = new FormData(form);
      const maxUses = values.has('unlimitedUses') ? null : Number(values.get('maxUses'));
      if (maxUses !== null && (!Number.isSafeInteger(maxUses) || maxUses < 1 || maxUses > 1000000)) throw new Error('Choose a whole-number use limit from 1 to 1,000,000.');
      const expires = values.has('neverExpires') ? null : new Date(values.get('expiresUtc'));
      if (expires !== null && (!Number.isFinite(expires.getTime()) || expires.getTime() <= Date.now())) throw new Error('Choose an expiration in the future, or select Never expires.');
      const invite = await api('/invites', 'POST', { name: values.get('name').trim(), groupIds: values.getAll('group'), maxUses, expiresUtc: expires?.toISOString() ?? null });
      return { invite };
    }, 'Create invite');
}

function updateConnectionLink() {
  const host = $('#connection-host');
  if (!host) return;
  const connectionHost = host.value.trim();
  const save = $('#link-host-form button');
  if (save) save.disabled = host.readOnly || connectionHost === state.linkHost;
  const localOnly = isLoopbackAddress(connectionHost);
  $('#connection-local-warning').hidden = !localOnly;
  host.setAttribute('aria-describedby', 'connection-host-hint' + (localOnly ? ' connection-local-warning' : ''));
  try {
    const uri = connectionUri(connectionHost);
    $('#connection-uri').textContent = uri; $('#connection-link').href = uri;
    $('#connection-link').removeAttribute('aria-disabled'); $('#connection-error').textContent = '';
    $('[data-copy-connection]').disabled = false;
  } catch (error) {
    if (save) save.disabled = true;
    $('#connection-uri').textContent = ''; $('#connection-link').removeAttribute('href');
    $('#connection-link').setAttribute('aria-disabled', 'true'); $('#connection-error').textContent = error.message;
    $('[data-copy-connection]').disabled = true;
  }
}

async function saveLinkHost(event) {
  event.preventDefault();
  const form = event.currentTarget, host = form.querySelector('input'), epoch = viewEpoch;
  if (host.readOnly || form.querySelector('button').disabled) return;
  host.readOnly = true;
  setBusy(form, true);
  try {
    const result = await api('/server/link-host', 'POST', {linkHost:host.value.trim()});
    if (!state || epoch !== viewEpoch) return;
    state.linkHost = host.value = result.linkHost;
    if (form.isConnected) updateConnectionLink();
    toast('Address saved for new links.');
  } catch (error) {
    if (form.isConnected) $('#connection-error').textContent = error.message;
  } finally {
    host.readOnly = false;
    setBusy(form, false);
    form.querySelector('button').disabled = host.value.trim() === state?.linkHost;
  }
}

function updateInviteLink() {
  if (!state || !$('#invite-result').open) return;
  $('#invite-copy-status').textContent = '';
  const localOnly = isLoopbackAddress($('#invite-link-host').value.trim());
  $('#invite-local-warning').hidden = !localOnly;
  $('#invite-link-host').setAttribute('aria-describedby', 'invite-host-hint' + (localOnly ? ' invite-local-warning' : ''));
  try {
    const uri = connectionUri($('#invite-link-host').value.trim(), $('#invite-code').value);
    $('#invite-uri').value = uri; $('#open-invite-link').href = uri;
    $('#open-invite-link').removeAttribute('aria-disabled'); $('#invite-link-error').textContent = '';
    $('[data-copy-invite-link]').disabled = false;
  } catch (error) {
    $('#invite-uri').value = ''; $('#open-invite-link').removeAttribute('href');
    $('#open-invite-link').setAttribute('aria-disabled', 'true'); $('#invite-link-error').textContent = error.message;
    $('[data-copy-invite-link]').disabled = true;
  }
}

function showCreatedInvite(invite) {
  $('#invite-code').value = invite.code;
  $('#invite-link-host').value = state.linkHost ?? '';
  $('#invite-result').showModal();
  updateInviteLink();
  ($('#invite-uri').value ? $('[data-copy-invite-link]') : $('#invite-link-host')).focus();
}

async function copyField(selector, label) {
  const field = $(selector), value = field.value ?? field.textContent;
  const current = () => field.isConnected && value === (field.value ?? field.textContent);
  function notify(message) {
    if (!current()) return;
    if ($('#invite-result').open) $('#invite-copy-status').textContent = message;
    else toast(message);
  }
  try {
    if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
    await navigator.clipboard.writeText(value);
    notify(`${label} copied.`);
  } catch {
    if (!current()) return;
    if (field.select) { field.focus(); field.select(); }
    else { const range = document.createRange(); range.selectNodeContents(field); const selection = window.getSelection(); selection.removeAllRanges(); selection.addRange(range); }
    try { if (document.execCommand('copy')) { notify(`${label} copied.`); return; } } catch { /* Keep the text selected for manual copying. */ }
    notify(`Copy the selected ${label.toLowerCase()} with Ctrl+C.`);
  }
}

document.addEventListener('input', event => {
  if (event.target.id === 'connection-host') updateConnectionLink();
  if (event.target.id === 'invite-link-host') updateInviteLink();
});
$('#editor-form').addEventListener('change', event => {
  if (event.target.name === 'unlimitedUses') {
    $('#invite-max-uses').disabled = event.target.checked; $('#invite-max-uses').required = !event.target.checked;
  }
  if (event.target.name === 'neverExpires') {
    $('#invite-expires').disabled = event.target.checked; $('#invite-expires').required = !event.target.checked;
  }
});
function clearInviteDetails() {
  $('#invite-code-details').open = false;
  $('#invite-copy-status').textContent = '';
  $('#invite-code').value = ''; $('#invite-uri').value = ''; $('#invite-link-host').value = '';
  $('#open-invite-link').removeAttribute('href'); $('#invite-link-error').textContent = '';
}
function closeInviteDetails() {
  clearInviteDetails();
  $('#invite-result').close();
}
$('#close-invite-result').addEventListener('click', closeInviteDetails);
$('#done-invite-result').addEventListener('click', closeInviteDetails);
$('#invite-result').addEventListener('cancel', clearInviteDetails);
$('#invite-result').addEventListener('close', () => { if (!$('#invite-result').open) clearInviteDetails(); });

function vpnMaskOptions(selected) {
  return Array.from({length: 15}, (_, i) => {
    const prefix = i + 16, mask = 65536 - 2 ** (32 - prefix);
    return `<option value="${prefix}"${String(prefix) === selected ? ' selected' : ''}>255.255.${mask >> 8}.${mask & 255} (/${prefix})</option>`;
  }).join('');
}

function vpnPoolPreview(address, prefix) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(address.trim());
  if (!match || match.slice(1).some(token => String(Number(token)) !== token)) return '';
  const [a, b, c, d] = match.slice(1).map(Number);
  if (prefix < 16 || prefix > 30 || Math.max(a, b, c, d) > 255 ||
    !(a === 10 || a === 172 && b >= 16 && b <= 31 || a === 192 && b === 168)) return '';
  const size = 2 ** (32 - prefix), offset = c * 256 + d;
  if (offset % size) return '';
  const ip = n => `${a}.${b}.${Math.floor(n / 256)}.${n % 256}`;
  const pool = size === 4 ? ip(offset + 2) : `${ip(offset + 2)} – ${ip(offset + size - 2)}`;
  return `Gateway ${ip(offset + 1)} · ${(size - 3).toLocaleString()} client address${size === 4 ? '' : 'es'}\nDHCP range ${pool}`;
}

function showServerListener(source) {
  const slot = $('#device-listener');
  if (!source) { slot.replaceChildren(); return; }
  slot.innerHTML = `<details class="share-advanced" open>
    <summary>${icon('chevron')}Advanced settings<span class="active-options"></span></summary>
    <label class="perf-option"><span><span id="listener-label">Listen on this server</span>
      <span class="hint" id="listener-hint">Any user or app on this server can connect directly through 127.0.0.1. Device group permissions do not apply to these connections.</span></span>
      <input type="checkbox" role="switch" name="listenOnServer" aria-labelledby="listener-label" aria-describedby="listener-hint" ${source.listenerPort != null ? 'checked' : ''}></label>
    <label for="listener-port">Server port</label>
    <div class="listener-endpoint"><code>127.0.0.1:</code>
      <input id="listener-port" name="listenerPort" type="number" min="1" max="65535" step="1" required value="${escapeHtml(source.listenerPort ?? source.port)}">
    </div>
  </details>`;
  const toggle = slot.querySelector('[name="listenOnServer"]'), port = $('#listener-port');
  function update() {
    port.disabled = !toggle.checked;
    slot.querySelector('.active-options').textContent = toggle.checked
      ? port.validity.valid ? `127.0.0.1:${port.valueAsNumber}` : 'Check server port'
      : '';
  }
  toggle.addEventListener('change', update);
  port.addEventListener('input', update);
  update();
}

function serverListenerPort(values) {
  if (!values.has('listenOnServer')) return null;
  const port = Number(values.get('listenerPort'));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Enter a server port from 1 to 65535.');
  return port;
}

function presentShareEditor(share) {
  const host = $('#editor-fields');
  const controls = document.createElement('div');
  controls.className = 'share-controls';
  controls.append(...host.childNodes);
  host.append(controls);
  // Moving the field into the two-column layout detaches the focused node.
  controls.querySelector('#editor-name')?.focus({preventScroll:true});
  const kind = controls.querySelector('#share-kind');
  if (kind) {
    controls.querySelector('[for="share-kind"]').className = 'sr-only';
    kind.hidden = true;
    const choices = document.createElement('div');
    choices.className = 'kind-picker';
    choices.setAttribute('role','group');
    choices.setAttribute('aria-label','Share type');
    for (const option of kind.options) {
      const button = document.createElement('button');
      button.type = 'button';
      button.dataset.kind = option.value;
      button.innerHTML = icon(option.value === 'device' ? 'devices' : shareIcon(option.value)) + escapeHtml(option.text);
      button.addEventListener('click', () => {
        if (kind.value === option.value) return;
        kind.value = option.value;
        kind.dispatchEvent(new Event('change', {bubbles:true}));
      });
      choices.append(button);
    }
    host.prepend(choices);
  }
  const preview = document.createElement('section');
  preview.className = 'share-preview panel';
  host.append(preview);
  const input = $('#editor-form').elements;
  function update() {
    const key = kind?.value ?? share.kind;
    const source = key === 'device' ? $('#device-source').selectedOptions[0].text : '';
    const target = share.publisher ? shareTarget(share, true) :
      key === 'network' ? [input.host.value.trim(), input.port.value, protocolLabel(input.protocol.value)].filter(Boolean).join(' · ') :
      key === 'filesystem' ? input.localPath.value.trim() :
      key === 'printer' ? input.queueName.value :
      key === 'vpn' ? (input.vpnAddress.value && input.vpnAddress.value + '/' + input.vpnPrefix.value) :
      key === 'drop' ? 'Transfers between group members' : source;
    for (const button of host.querySelectorAll('[data-kind]'))
      button.setAttribute('aria-pressed', String(button.dataset.kind === key));
    preview.innerHTML = `<div class="panel-title"><h2>Share preview</h2></div>
      <div class="panel-body"><div class="share-name">${tile(key === 'device' ? 'devices' : shareIcon(key), shareColor(key))}
      <div><strong><bdi>${escapeHtml(input.namedItem('name').value.trim() || 'Untitled share')}</bdi></strong><small>${shareKinds[key] ?? 'From a device'}</small></div></div>
      <p class="mono">${escapeHtml(target || 'No target selected')}</p>${enabled(input.enabled.checked)}</div>
      <div class="panel-body"><h3>Group access</h3><p class="hint">${key === 'vpn' ? 'Set port and broadcast permissions in Groups.' : 'Set permissions in Groups. Administrator and existing All rules apply when this share is enabled.'}</p></div>`;
  }
  controls.addEventListener('input', update);
  controls.addEventListener('change', update);
  update();
  return update;
}

function editShare(id) {
  const existing = state.shares.find(share => share.id === id);
  const share = existing ?? { id: crypto.randomUUID(), enabled: true, kind: 'filesystem' };
  const offers = state.offers ?? [];
  if (share.publisher) {
    openEditor('Edit device share',
      field('name', 'Share name', share.name) + `<p class="hint">${escapeHtml(shareTarget(share, true))}</p>${serverListenerStatus(share)}
        <label class="perf-option enable-share">Enabled<input type="checkbox" role="switch" name="enabled" ${share.enabled ? 'checked' : ''}></label>
        <div id="device-listener"></div>`,
      async form => {
        const values = new FormData(form);
        const selection = {name: values.get('name').trim(), enabled: values.has('enabled')};
        if (share.kind === 'network') selection.listenerPort = serverListenerPort(values);
        await api(`/peer-shares/${share.id}`, 'PUT', selection);
        return 'Device share saved.';
      });
    if (share.kind === 'network') showServerListener(share);
    presentShareEditor(share);
    return;
  }
  const [vpnAddress, vpnPrefix = '24'] = (share.subnet ?? '').split('/');
  const fields = (!existing ? `<label for="share-kind">Share type</label><select id="share-kind" name="kind">${Object.entries(shareKinds).map(([key, label]) => `<option value="${key}">${label}</option>`).join('')}<option value="device">From a device (${offers.length})</option></select>` : '') +
    field('name', 'Share name', share.name) +
    `<fieldset class="share-fields" data-share-kind="drop"><p class="hint">Members can send files to other members who turn on receiving. Assign access in Groups after saving.</p></fieldset>
    <fieldset class="share-fields" data-share-kind="device">
      <label for="device-source">Published by a connected device</label>
      <select id="device-source" name="source" required><option value="">Choose a device share</option>
      ${offers.map((o, i) => `<option value="${i}">${escapeHtml(o.name)} · ${escapeHtml(o.device)} (${escapeHtml(o.fingerprint.slice(0, 10))}) · ${o.kind === 'File' ? o.directory ? 'Folder · Read only' : 'File · Read only' : o.kind === 'Network' ? protocolLabel(o.protocol) + ' ' + o.port : 'Printer'}</option>`).join('')}</select>
      <p class="hint" id="publisher-detail">${offers.length ? 'Verify the source device before granting access. Existing All rules apply.' : 'No new items available. Publish an item from a connected device, then reopen this dialog.'}</p>
    </fieldset>` +
    `<fieldset class="share-fields" data-share-kind="filesystem"><legend class="sr-only">File system target</legend>${field('localPath', 'Absolute server path', share.localPath, 'Examples: D:\\, D:\\Team, or D:\\Reports\\summary.pdf')}</fieldset>
    <fieldset class="share-fields" data-share-kind="network"><legend class="sr-only">Network service target</legend>
      <p class="address-warning" id="relay-warning"><strong>Check the destination before sharing.</strong> Connections come from this server. A local address or a change in DNS can give clients access to private services. Share only trusted hosts and ports.</p>
      <label for="service-host">Destination host</label><input id="service-host" aria-describedby="relay-warning" name="host" maxlength="254" placeholder="printer.lan" value="${escapeHtml(share.host)}" required>
      <label for="service-port">Destination port</label><input id="service-port" name="port" type="number" min="1" max="65535" step="1" value="${escapeHtml(share.port)}" required>
      <label for="service-protocol">Protocol</label><select id="service-protocol" name="protocol">${[1, 2, 3].map(value => `<option value="${value}"${value === share.protocol ? ' selected' : ''}>${protocolLabel(value)}</option>`).join('')}</select>
    </fieldset>
    <fieldset class="share-fields" data-share-kind="vpn"><legend class="sr-only">VPN network</legend>
      <div class="vpn-network">
        <label>Network address (IPv4)<input id="vpn-address" name="vpnAddress" class="mono" maxlength="15" autocomplete="off" spellcheck="false" placeholder="10.88.0.0" value="${escapeHtml(vpnAddress)}" aria-describedby="vpn-subnet-help vpn-pool" required></label>
        <label>Subnet mask<select id="vpn-mask" name="vpnPrefix" aria-describedby="vpn-subnet-help vpn-pool" required>${vpnMaskOptions(vpnPrefix)}</select></label>
      </div>
      <output for="vpn-address vpn-mask" id="vpn-pool" class="mono"></output>
      <p id="vpn-subnet-help" class="hint">Choose a private network that does not overlap other VPNs or client networks. The server reserves the first host address and assigns the rest through DHCP.</p>
      <p class="hint">Set TCP and UDP permissions in Groups. All joined members can ping each other and see device names, fingerprints and IPs on the router’s status page.</p>
    </fieldset>
    <fieldset class="share-fields" data-share-kind="printer"><legend class="sr-only">Printer target</legend>
      <label for="printer-queue">Server printer queue</label><select id="printer-queue" name="queueName" required aria-describedby="printer-status"></select>
      <span id="printer-status" class="hint" role="status"></span>
    </fieldset>` +
    `<label class="perf-option enable-share">Enabled<input type="checkbox" role="switch" name="enabled" ${share.enabled ? 'checked' : ''}></label>
     <details class="share-advanced" id="share-options" open>
       <summary>${icon('chevron')}Advanced settings<span class="active-options" id="active-options"></span></summary>
       <label class="perf-option"><span><span id="compression-label">Compression</span>
         <span class="hint" id="compression-hint"></span></span>
         <input type="checkbox" role="switch" name="compression" aria-labelledby="compression-label" aria-describedby="compression-hint compression-warning" ${share.compression ? 'checked' : ''}></label>
       <p id="compression-warning" class="address-warning" hidden>Encrypted packet sizes can reveal patterns. Avoid compression for sensitive data.</p>
       <fieldset class="share-fields" data-share-kind="filesystem">
         <label class="perf-option"><span><span id="prefetch-label">Allow adaptive prefetching</span>
           <span class="hint" id="prefetch-hint">Windows clients that opt in can read ahead during sequential access.</span></span>
           <input type="checkbox" role="switch" name="prefetch" aria-labelledby="prefetch-label" aria-describedby="prefetch-hint" ${share.prefetch ? 'checked' : ''}></label>
       </fieldset>
     </details><div id="device-listener"></div>`;
  openEditor(`${existing ? 'Edit' : 'Add'} share`, fields, async form => {
    const values = new FormData(form);
    const name = values.get('name').trim();
    if (!name) throw new Error('Enter a name with at least one non-space character.');
    const common = { id: share.id, name, enabled: values.has('enabled'), compression: values.has('compression') };
    const kind = values.get('kind') ?? share.kind;
    if (kind === 'device' || kind === 'drop') {
      const selection = {name, enabled: common.enabled};
      if (kind === 'device') {
        const offer = offers[values.get('source')];
        if (!offer) throw new Error('Choose a device share.');
        Object.assign(selection, {deviceId: offer.deviceId, enrollmentId: offer.enrollmentId, sourceId: offer.sourceId});
        if (offer.kind === 'Network') selection.listenerPort = serverListenerPort(values);
      }
      await api(`/peer-shares/${share.id}`, 'PUT', selection);
    } else if (kind === 'printer') {
      if (!values.get('queueName')) throw new Error('Select an installed printer queue.');
      await api(`/printers/${share.id}`, 'PUT', {...common, queueName: values.get('queueName')});
    } else if (kind === 'network') {
      await api(`/network-services/${share.id}`, 'PUT', {...common, host: values.get('host').trim(), port: Number(values.get('port')), protocol: Number(values.get('protocol'))});
    } else if (kind === 'vpn') {
      const subnet = `${values.get('vpnAddress').trim()}/${values.get('vpnPrefix')}`;
      await api(`/vpns/${share.id}`, 'PUT', {...common, subnet});
    } else {
      await api(`/shares/${share.id}`, 'PUT', {...common, localPath: values.get('localPath').trim(), prefetch: values.has('prefetch')});
    }
    return existing ? 'Share updated.' : 'Share added.';
  }, existing ? 'Save changes' : 'Add share');
  const updatePreview = presentShareEditor(share);
  const address = $('#vpn-address'), mask = $('#vpn-mask'), pool = $('#vpn-pool');
  function updatePool() {
    pool.textContent = vpnPoolPreview(address.value, Number(mask.value));
    address.setCustomValidity(address.value && !pool.textContent
      ? 'Enter a private IPv4 network address aligned with the selected subnet mask.' : '');
    $('#editor-error').textContent = '';
  }
  updatePool();
  address.addEventListener('input', updatePool);
  mask.addEventListener('change', updatePool);
  const queue = $('#printer-queue'), status = $('#printer-status');
  let loading = false;
  async function loadQueues() {
    if (loading) return;
    loading = true;
    const selected = queue.value || share.queueName;
    queue.replaceChildren(new Option('Choose a printer', ''));
    if (selected) queue.add(new Option(selected, selected, true, true));
    status.textContent = 'Checking installed printers…';
    try {
      const names = await api('/printer-queues');
      if (!queue.isConnected) return;
      queue.replaceChildren(new Option('Choose a printer', ''));
      for (const name of names) queue.add(new Option(name, name, false, name === selected));
      if (selected && !names.includes(selected)) queue.add(new Option(`${selected} (unavailable)`, selected, true, true));
      status.textContent = names.length ? '' : 'Windows reports no available printers for the server service account.';
    } catch (error) { status.textContent = error.message; }
    finally { loading = false; if (queue.isConnected) updatePreview(); }
  }
  const { compression, prefetch } = $('#editor-form').elements;
  function updateOptions() {
    const kind = $('#share-kind')?.value ?? share.kind;
    $('#active-options').textContent = activeOptions({kind, compression:compression.checked, prefetch:prefetch.checked});
    $('#compression-warning').hidden = !compression.checked;
    $('#compression-hint').textContent = {
      filesystem: 'Reduce bandwidth for reads and writes. Reopen files to apply changes.',
      network: 'Compress new connections before BijouShare encrypts them. Services that already use TLS, such as HTTPS, usually see little benefit.',
      printer: 'Reduce the size of new print jobs before encryption.',
      vpn: 'Reduce bandwidth for new VPN sessions. Extra processing can add latency.'
    }[kind];
  }
  compression.addEventListener('change', updateOptions);
  prefetch.addEventListener('change', updateOptions);
  const publisherHint = $('#publisher-detail').textContent;
  // Keep unsaved listener choices separate for each source. Detached controls
  // cannot affect form validation or leak into a different share's payload.
  const listeners = new Map(), slot = $('#device-listener');
  function selectSource(kind) {
    const offer = kind === 'device' ? offers[$('#device-source').value] : null;
    if (listeners.has(offer)) slot.replaceChildren(listeners.get(offer));
    else if (offer?.kind === 'Network') {
      showServerListener(offer);
      listeners.set(offer, slot.firstElementChild);
    } else slot.replaceChildren();
    const input = $('#editor-form').elements.namedItem('name');
    if (!input.value.trim() || input.value === input.dataset.suggested) {
      input.value = input.dataset.suggested = offer?.name ?? '';
      input.setCustomValidity('');
    }
    $('#publisher-detail').textContent = offer ? publisherHint + ' Fingerprint  ' + offer.fingerprint : publisherHint;
  }
  function showKind(kind) {
    $('#share-options').hidden = kind === 'drop' || kind === 'device';
    selectSource(kind);
    for (const fields of $('#editor-fields').querySelectorAll('[data-share-kind]'))
      fields.hidden = fields.disabled = fields.dataset.shareKind !== kind;
    updateOptions();
    if (kind === 'printer') void loadQueues();
  }
  showKind(share.kind);
  updatePreview();
  $('#device-source').addEventListener('change', () => selectSource('device'));
  $('#share-kind')?.addEventListener('change', event => { showKind(event.target.value); updatePreview(); });
}

function confirmDeletion(entity, id, removeRecord = false) {
  const item = state[entity].find(value => value.id === id);
  if (!item) return;
  const name = item.name;
  let title = `Delete ${entityNames[entity]}?`, detail = '', button = 'Delete';
  if (entity === 'shares') { title = 'Remove share?'; button = 'Remove share'; detail = `Clients will lose access to this share. Removing it also removes ${state.rules.filter(rule => rule.shareId === id).length} permission rule(s).`; }
  if (entity === 'devices') { title = 'Block device?'; button = 'Block device'; detail = 'This device loses access immediately. Its identity and groups are retained. Expand its name and select Enabled to allow it to reconnect.'; }
  if (entity === 'pendingDevices') { title = 'Block device?'; button = 'Block device'; detail = 'Blocked devices cannot enroll, even with a valid invite link.'; }
  if (entity === 'invites') { title = 'Revoke invite?'; button = 'Revoke invite'; detail = 'This code will no longer enroll devices. Devices already enrolled keep their current groups and permissions.'; }
  if (removeRecord) {
    if (entity === 'invites' && canRemoveInvite(item)) {
      title = item.revoked ? 'Remove revoked invite?' : 'Remove used-up invite?';
      button = 'Remove invite';
      detail = item.revoked ? 'Permanently remove this invite from the list. Its code stays revoked.'
        : 'This invite has reached its use limit. Permanently remove it from the list?';
    } else if ((entity === 'devices' && !item.enabled) || (entity === 'pendingDevices' && item.rejected)) {
      title = 'Forget blocked device?'; button = 'Forget device';
      const effect = entity === 'devices' ? 'This permanently removes the device and its group memberships and clears its block.'
        : 'This permanently removes the rejected request and clears the device’s block.';
      const enrollment = state.inviteOnly ? 'Invite-only enrollment is on, so the device needs a valid invite to enroll again.'
        : 'The device can request approval again or enroll with a valid invite.';
      detail = effect + ' ' + enrollment;
    } else return;
  }
  $('#confirmation-title').textContent = title; $('#confirmation-name').textContent = name;
  $('#confirmation-id').hidden = !removeRecord;
  $('#confirmation-id').textContent = removeRecord ? 'Record ID ' + id : '';
  $('#confirmation-detail').textContent = detail; $('#confirm-delete').textContent = button;
  $('#confirmation-error').textContent = ''; pendingDeletion = { entity, id, removeRecord };
  $('#confirmation').showModal(); $('#cancel-deletion').focus();
}
$('#confirm-delete').addEventListener('click', async () => {
  const form = $('#confirmation-form');
  if (!pendingDeletion || form.getAttribute('aria-busy') === 'true') return;
  const { entity, id, removeRecord } = pendingDeletion;
  const epoch = viewEpoch, owner = tab;
  const message = removeRecord ? (entity === 'invites' ? 'Invite removed.' : 'Device forgotten. Its block has been cleared.')
    : entity === 'devices' || entity === 'pendingDevices' ? 'Device blocked.' : entity === 'shares' ? 'Share removed.' : entity === 'invites' ? 'Invite revoked.' : 'Item deleted.';
  setBusy(form, true);
  try {
    const endpoint = entity === 'pendingDevices' ? 'pending-devices' : entity;
    await api(`/${endpoint}/${encodeURIComponent(id)}${removeRecord ? '/record' : ''}`, 'DELETE');
  } catch (error) {
    if (epoch === viewEpoch) $('#confirmation-error').textContent = error.message;
    return;
  } finally {
    if (epoch === viewEpoch) setBusy(form, false);
  }
  if (!state || epoch !== viewEpoch) return;
  $('#confirmation').close();
  pendingDeletion = null;
  if (removeRecord) {
    state[entity] = state[entity].filter(item => item.id !== id);
    if (owner === tab) render();
  }
  toast(message);
  try { await reload(false, owner); }
  catch (error) {
    if (epoch === viewEpoch) toast(`${message} The list could not be refreshed. ${error.message}`);
  }
});
$('#cancel-deletion').addEventListener('click', () => $('#confirmation').close());
$('#confirmation').addEventListener('cancel', event => { if ($('#confirmation-form').getAttribute('aria-busy') === 'true') event.preventDefault(); });
$('#confirmation').addEventListener('close', () => { if (!$('#confirmation').open) pendingDeletion = null; });

document.addEventListener('click', event => {
  const button = event.target.closest('button');
  if (!button || button.disabled || !state) return;
  if (button.dataset.new === 'invites') createInvite();
  else if (button.dataset.new === 'shares' || button.dataset.edit === 'shares') editShare(button.dataset.id);
  else if (button.dataset.removeRecord) confirmDeletion(button.dataset.removeRecord, button.dataset.id, true);
  else if (button.dataset.delete) confirmDeletion(button.dataset.delete, button.dataset.id);
  else if (button.hasAttribute('data-copy-connection')) copyField('#connection-uri', 'Server link');
  else if (button.hasAttribute('data-copy-fingerprint')) copyField('#server-fingerprint', 'Server fingerprint');
  else if (button.hasAttribute('data-copy-invite-code')) copyField('#invite-code', 'Invite code');
  else if (button.hasAttribute('data-copy-invite-link')) copyField('#invite-uri', 'Invite link');
});
$('#editor-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (editorBusy || !editorSave || !state) return;
  const form = event.currentTarget, save = editorSave, epoch = viewEpoch, owner = tab;
  const name = form.elements.namedItem('name');
  if (name && !name.value.trim()) {
    name.setCustomValidity('Enter a name with at least one non-space character.');
    name.reportValidity();
    return;
  }
  editorBusy = true;
  setBusy(form, true);
  $('#editor-error').textContent = '';
  let saved;
  try {
    saved = await save(form);
  } catch (error) {
    if (editorSave !== save || epoch !== viewEpoch) return;
    editorBusy = false;
    setBusy(form, false);
    $('#editor-error').textContent = error.message;
    $('#editor-error').scrollIntoView({block:'nearest'});
    return;
  }
  if (editorSave !== save || epoch !== viewEpoch) return;
  releaseEditor();
  const message = typeof saved === 'string' ? saved : saved.message ?? 'Invite created.';
  // The invite code is returned exactly once. Show it before any secondary fetch.
  if (saved.invite) showCreatedInvite(saved.invite);
  else toast(message);
  try {
    await reload(false, owner);
  } catch (error) {
    if (epoch === viewEpoch) toast(`${message} Refresh to see the latest changes. ${error.message}`);
  }
});
$('#editor-form').addEventListener('input', event => {
  if (event.target.id === 'editor-name') event.target.setCustomValidity('');
});
function closeEditor() { if (!editorBusy) releaseEditor(); }
$('#editor').addEventListener('cancel', event => {
  event.preventDefault();
  closeEditor();
});
$('#close-editor').addEventListener('click', closeEditor);
$('#cancel-editor').addEventListener('click', closeEditor);

async function changeServerName(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const input = form.elements.name, epoch = viewEpoch;
  if (input.readOnly) return;
  const name = input.value;
  const error = $('#rename-error');
  error.textContent = '';
  input.readOnly = true;
  setBusy(form, true);
  try {
    await api('/server/name', 'POST', {name});
    if (!state || epoch !== viewEpoch) return;
    state.serverName = name;
    input.defaultValue = name;
    updateSidebar();
    if (form.isConnected) $('.server-folder-name').textContent = serverFolderName();
    toast('Server name updated.');
  } catch (exception) { error.textContent = exception.message; }
  finally { input.readOnly = false; setBusy(form, false); }
}

async function changeEnrollment(event) {
  event.preventDefault();
  const form = event.currentTarget, input = form.elements.inviteOnly;
  if (input.disabled) return;
  const epoch = viewEpoch, error = $('#enrollment-error');
  error.textContent = '';
  const settings = {
    inviteOnly: input.checked,
    pendingLifetimeMinutes: form.elements.pendingLifetimeMinutes.valueAsNumber,
    maxPendingPerAddress: form.elements.maxPendingPerAddress.valueAsNumber
  };
  const fields = form.querySelectorAll('input');
  fields.forEach(field => { field.disabled = true; });
  setBusy(form, true);
  try {
    const saved = await api('/server/enrollment', 'POST', settings);
    if (!state || viewEpoch !== epoch) return;
    // Saving can expire or replace existing requests. Refresh the badge and list too.
    Object.assign(state, settings);
    try { if (!await reload(true, 'settings')) return; }
    catch {
      if (state && viewEpoch === epoch) toast('Settings saved. Refresh to update device requests.');
      return;
    }
    toast(saved.replaced ? `Settings saved. Requests replaced: ${saved.replaced}.` : 'Enrollment settings saved.');
  } catch (exception) {
    if (error.isConnected) error.textContent = exception.message;
    else if (viewEpoch === epoch) toast(exception.message);
  } finally {
    fields.forEach(field => { field.disabled = false; });
    setBusy(form, false);
  }
}

$('#web-restarting').addEventListener('cancel', event => event.preventDefault());
async function changeServerPorts(event) {
  event.preventDefault();
  const form = event.currentTarget;
  if (form.getAttribute('aria-busy') === 'true') return;
  const epoch = viewEpoch;
  const fileInput = form.elements.filePort, webInput = form.elements.webPort;
  const expectedFilePort = Number(fileInput.defaultValue);
  const expectedWebPort = webInput.defaultValue ? Number(webInput.defaultValue) : null;
  const filePort = fileInput.valueAsNumber;
  const webPort = webInput.disabled ? expectedWebPort : webInput.valueAsNumber;
  const webPortChanged = webPort !== expectedWebPort;
  const error = $('#ports-error'), dialog = $('#web-restarting');
  error.textContent = '';
  if (filePort === webPort) {
    error.textContent = 'Choose a different port for each listener.';
    fileInput.focus();
    return;
  }
  if (!webPortChanged && filePort === expectedFilePort) { toast('The listening ports are unchanged.'); return; }
  setBusy(form, true);
  fileInput.readOnly = webInput.readOnly = true;
  if (webPortChanged) {
    $('#restart-port').textContent = webPort;
    dialog.showModal();
  }
  try {
    const saved = await api('/server/ports', 'POST', { filePort, webPort, expectedFilePort, expectedWebPort });
    if (webPortChanged) {
      // The server acknowledges only after the new listener is ready.
      if (saved?.webPort !== webPort || !/^[0-9A-F]{64}$/.test(saved?.launchTicket)) throw new Error('Could not confirm the new web UI port. Reopen the console from the server tray icon.');
      const destination = new URL('/launch', location.origin);
      destination.port = String(webPort);
      destination.hash = saved.launchTicket + '.settings';
      location.replace(destination.href);
      return;
    }
    if (state) {
      state.filePort = saved.filePort;
      fileInput.defaultValue = String(saved.filePort);
      updateConnectionLink();
      updateInviteLink();
    }
    toast('File service port updated.');
  } catch (exception) {
    if (epoch !== viewEpoch) return;
    if (dialog.open) dialog.close();
    const message = webPortChanged && exception.cause
      ? 'The server did not confirm the port change. Use the BijouShare Server tray icon to open the current web UI.'
      : exception.message;
    if (error.isConnected) {
      error.textContent = message;
      if (webPortChanged) webInput.focus();
    } else toast(message);
  } finally {
    fileInput.readOnly = webInput.readOnly = false;
    setBusy(form, false);
  }
}

async function changePassword(event) {
  event.preventDefault();
  const form = event.currentTarget, values = new FormData(form);
  $('#password-error').textContent = '';
  if (values.get('newPassword') !== values.get('confirmation')) {
    $('#password-error').textContent = 'The new passwords do not match.'; form.elements.confirmation.focus(); return;
  }
  setBusy(form, true);
  try {
    await api('/admin/password', 'POST', { currentPassword: values.get('currentPassword'), newPassword: values.get('newPassword') });
    form.reset(); showLogin(); toast('Password updated. Sign in again.'); await session();
  } catch (error) { if ($('#password-error')) $('#password-error').textContent = error.message; else toast(error.message); }
  finally { if (form.isConnected) setBusy(form, false); }
}

async function startSession() {
  const button = $('#retry-session'); button.disabled = true;
  try {
    const result = await session(); button.hidden = true;
    if (result.setupRequired) showSetup(); else if (result.authenticated) await enter(); else showLogin();
    $('#login-error').textContent = '';
  } catch (error) { showLogin(); $('#login-error').textContent = error.message; button.hidden = false; }
  finally { button.disabled = false; }
}
$('#retry-session').addEventListener('click', startSession);
startSession();
