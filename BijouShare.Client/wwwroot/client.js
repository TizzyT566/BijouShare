'use strict';
const $ = selector => document.querySelector(selector);
const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, character => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[character]));
let state, csrf = '', busy = false, selectedRemoval = null, toastTimer;
const shortServerId = id => id.slice(0, state?.folderIdLength ?? 8);
let stateSequence = 0, polling = false, activeView = '', stateSignature, letterSignature, pendingSignature;
let transferChart, stopTransfers, performanceDirty = false;
const driveViews = new Map();
const accessKey = 'bijoushare.managementAccess';
const launch = new URLSearchParams(location.hash.slice(1));
if (launch.has('access')) {
  sessionStorage.setItem(accessKey, launch.get('access'));
  history.replaceState(null, '', location.pathname + location.search);
}
const descriptions = {
  ServerBusy: ['Server busy', 'The server has reached its connection limit. Retrying automatically.', 'waiting'],
  RelayUnavailable: ['Relay offline', 'Direct access and the parent relay are unavailable. Retrying automatically.', 'waiting'],
  PendingApproval: ['Awaiting approval', 'An administrator must approve this device and choose its groups.', 'waiting'],
  EnrollmentReplaced: ['Request replaced', 'Too many enrollment requests came from this address. A newer request replaced yours. Try again later or use a valid invite link.', 'waiting'],
  InviteRequired: ['Invite only', 'This server is invite only. Ask its administrator for a valid invite link, then paste the complete link into Connect a server.', 'blocked'],
  DeviceRejected: ['Blocked', 'An administrator must explicitly approve this device before it can connect.', 'blocked'],
  DeviceBlocked: ['Blocked', 'An administrator must enable this device before it can connect.', 'blocked'],
  InvalidInvite: ['Invite unavailable', 'The invite is invalid, expired, revoked, or has no uses remaining. Ask for a new link.', 'blocked'],
  InviteInvalid: ['Invite unavailable', 'The invite is invalid, expired, revoked, or has no uses remaining. Ask for a new link.', 'blocked'],
  InviteExpired: ['Invite expired', 'Ask the server administrator for a new invitation.', 'blocked'],
  InviteExhausted: ['Invite used up', 'Ask the server administrator for a new invitation.', 'blocked'],
  ServerIdentityChanged: ['Fingerprint mismatch', 'Check the address and full fingerprint with the administrator. To trust an intentional identity change, disconnect this entry and add the verified link.', 'blocked'],
  ServerIdentityConflict: ['Server identity conflict', 'A shortened folder ID conflicts with another server. Access remains blocked.', 'blocked'],
  ServerUpgradeRequired: ['Server update required', 'This server needs an update before it can appear on the drive.', 'blocked'],
  AuthenticationFailed: ['Authentication failed', 'The server could not prove its identity. Check the endpoint with its administrator.', 'blocked'],
  HybridUnavailable: ['Cryptography unavailable', 'ML-KEM-768 or SHA3-256 is unavailable. Check your Windows updates and install the BijouShare edition for your operating system.', 'blocked'],
  ConfigurationError: ['Configuration error', 'The client or server could not access its saved configuration. Check the service log and data directory.', 'blocked'],
  Disconnected: ['Offline', 'Its drive folder is temporarily hidden. Retrying automatically; other connected servers stay available.', ''],
  Waiting: ['Connecting', 'Waiting for an authenticated connection.', 'waiting']
};

async function apiFetch(path, method, body, options) {
  const response = await fetch('/api' + path, {method, credentials:'same-origin', ...options,
    headers:{'Content-Type':'application/json','X-CSRF-TOKEN':csrf, Authorization:'Bearer ' + (sessionStorage.getItem(accessKey) || '')},
    body:body === undefined ? undefined : JSON.stringify(body)});
  if (response.ok) return response;
  const result = await response.json().catch(() => ({}));
  const error = new Error(response.status === 403 || response.status === 401
    ? 'Open BijouShare Client from the system tray in your Windows session to reconnect this console.'
    : result.error || `Request failed (${response.status}). Refresh and try again.`);
  error.status = response.status;
  throw error;
}

async function api(path, method = 'GET', body, signal) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), (path === '/printers' || path.startsWith('/updates/')) && method === 'POST' ? 180000 : 20000);
  try {
    const response = await apiFetch(path, method, body, {signal:signal ? AbortSignal.any([signal, controller.signal]) : controller.signal});
    return response.status === 204 ? undefined : await response.json();
  } catch (error) {
    if (error.name === 'AbortError') throw new Error('The client did not respond in time. Refresh before retrying.');
    if (error instanceof TypeError) throw new Error('Cannot reach the client service. Start BijouShare on this computer, then refresh.');
    throw error;
  } finally { clearTimeout(timer); }
}
function validateName(input) {
  input.setCustomValidity(input.value !== input.value.trim() || /[\u0000-\u001f\u007f]/.test(input.value) ? 'Use a name without surrounding whitespace or control characters.' : '');
  return input.reportValidity();
}

function newDriveView(mountPoint) {
  const id = 'drive-' + mountPoint[0].toUpperCase();
  const tab = document.createElement('button');
  tab.type = 'button';
  tab.id = 'tab-' + id;
  tab.setAttribute('role', 'tab');
  tab.setAttribute('aria-controls', id);
  const icon = document.createElement('span');
  icon.className = 'bi bi-drives';
  icon.setAttribute('aria-hidden', 'true');
  const label = document.createElement('span');
  label.className = 'tab-drive-name';
  const letter = document.createElement('span');
  letter.textContent = mountPoint.slice(0, 2);
  letter.className = 'tab-drive-letter';
  tab.append(icon, label, letter);
  $('#drive-tabs').append(tab);

  const panel = $('#drive-template').content.firstElementChild.cloneNode(true);
  panel.id = id;
  panel.dataset.mountPoint = mountPoint;
  panel.setAttribute('aria-labelledby', tab.id);
  const connect = panel.querySelector('.show-connect');
  const connection = panel.querySelector('.add-panel');
  connection.id = id + '-connect';
  connect.setAttribute('aria-controls', connection.id);
  function showConnect(open, focus = true) {
    if (!open) {
      connection.querySelector('form').reset();
      connection.querySelector('.server-error').textContent = '';
    }
    connection.hidden = !open;
    connect.setAttribute('aria-expanded', String(open));
    if (focus) (open ? connection.querySelector('[name="uri"]') : connect).focus();
  }
  connect.addEventListener('click', () => {
    if (!connection.querySelector('form').inert) showConnect(connection.hidden);
  });
  connection.querySelector('.cancel-connect').addEventListener('click', () => showConnect(false));
  connection.addEventListener('keydown', event => {
    if (event.key === 'Escape') { event.preventDefault(); showConnect(false); }
  });
  panel.querySelector('.copy-drive').addEventListener('click', () => copyText(panel.querySelector('.drive-path'), 'Drive path'));
  const rename = panel.querySelector('.rename-drive');
  const form = panel.querySelector('.rename-drive-form');
  form.id = id + '-rename';
  rename.setAttribute('aria-controls', form.id);
  function toggleRename(open) {
    form.hidden = !open;
    rename.setAttribute('aria-expanded', String(open));
    if (open) {
      form.elements.name.value = label.textContent;
      form.querySelector('.rename-error').textContent = '';
      form.elements.name.focus();
      form.elements.name.select();
    } else rename.focus();
  }
  rename.addEventListener('click', () => { if (!form.inert) toggleRename(form.hidden); });
  form.querySelector('.cancel-rename').addEventListener('click', () => toggleRename(false));
  form.addEventListener('keydown', event => {
    if (event.key === 'Escape') { event.preventDefault(); toggleRename(false); }
  });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    await submit(form.querySelector('[type="submit"]'), form.querySelector('.rename-error'), async () => {
      render(await api('/drives', 'PUT', {mountPoint, name:form.elements.name.value}));
      toggleRename(false);
      toast('Drive renamed.');
    });
  });
  const remove = panel.querySelector('.remove-drive');
  remove.setAttribute('aria-label', 'Remove drive ' + mountPoint.slice(0, 2));
  panel.querySelector('.remove-help').id = id + '-remove-help';
  remove.setAttribute('aria-describedby', id + '-remove-help');
  const elevated = panel.querySelector('.elevated-access');
  const status = panel.querySelector('.elevated-status');
  status.id = id + '-elevated-status';
  elevated.setAttribute('aria-describedby', status.id);
  elevated.addEventListener('click', async () => {
    await submit(elevated, panel.querySelector('.elevated-error'), async () => {
      render(await api('/drives/elevated-access', 'POST', {mountPoint, enabled:elevated.dataset.action === 'enable'}));
    });
  });
  $('#drive-panels').append(panel);
  return {tab, label, panel, showConnect, signature:'', routes:[]};
}

function selectView(id, remember = true, reviewUpdate = false) {
  const changed = activeView !== id;
  activeView = id;
  for (const tab of $('#sidebar-tabs').querySelectorAll('[role="tab"]')) {
    const panelId = tab.getAttribute('aria-controls');
    const selected = panelId === id;
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
    document.getElementById(panelId).hidden = !selected;
    if (selected) {
      $('#view-name').textContent = tab.getAttribute('aria-label') || tab.textContent.trim();
      if (changed) tab.scrollIntoView({block:'nearest', inline:'nearest'});
    }
  }
  $('#refresh').hidden = !id.startsWith('drive-');
  monitorTransfers(id === 'transfers');
  networkServiceView.show(id === 'network-services');
  vpnView.show(id === 'vpns');
  printerView.show(id === 'printers');
  sharingView.show(id);
  $('#update-review').hidden = id === 'settings' || !state.pendingUpdate;
  if (!$('#update-review').hidden) $('#update-ready').textContent = 'BijouShare ' + state.pendingUpdate + ' is ready';
  if (id === 'settings' && (changed || reviewUpdate)) void refreshUpdates(reviewUpdate);
  if (remember) history.replaceState(null, '', '#' + id);
  if (changed && remember) window.scrollTo(0, 0);
}

function monitorTransfers(visible) {
  if (!visible) {
    stopTransfers?.();
    stopTransfers = undefined;
    return;
  }
  if (stopTransfers) return;
  transferChart ??= new TransferChart($('#transfers-chart'), 'All drives');
  const status = $('#transfers-status');
  stopTransfers = watchTransfers(signal => api('/transfers', 'GET', undefined, signal), snapshot => {
    transferChart.update(snapshot);
    status.hidden = true;
  }, error => {
    status.textContent = error.message;
    status.hidden = false;
  });
}

function updateRoutes(view, servers) {
  view.routes.forEach((node, index) => {
    const {route, pingMs} = servers[index];
    const timing = Number.isFinite(pingMs) && pingMs >= 0 ? pingMs + ' ms ping'
      : Number.isFinite(route?.setupMs) ? route.setupMs + ' ms setup' : '';
    const text = [route?.type, timing].filter(Boolean).join(' · ');
    if (node.textContent !== text) node.textContent = text;
  });
}

function renderDrive(view, drive, servers) {
  const panel = view.panel;
  // Latency and route changes must not replace the user's selected fingerprint or focused actions.
  const signature = JSON.stringify([drive, servers.map(({pingMs, route, ...server}) => server),
    state.mountPoint, state.drives.length, state.deviceName, state.canOfferElevatedAccess]);
  if (signature === view.signature) return updateRoutes(view, servers);
  if (!view.signature) view.showConnect(!servers.length, false);
  view.signature = signature;
  const name = drive.name ?? 'BijouShare';
  const title = name + ' (' + drive.mountPoint.slice(0, 2) + ')';
  view.label.textContent = name;
  view.tab.title = title;
  view.tab.setAttribute('aria-label', title);
  panel.querySelector('.drive-title').textContent = title;
  panel.querySelector('.drive-name').textContent = name;
  panel.querySelector('.drive-path').textContent = drive.mountPoint;
  panel.querySelector('.drive-status').textContent = drive.error ? 'Check your drive settings.' :
    drive.mounted ? 'Mounted in File Explorer on ' + state.deviceName + '.' : 'Preparing the drive in File Explorer…';
  const mount = panel.querySelector('.mount-state');
  mount.className = 'mount-state ui-badge ' + (drive.error ? 'red' : drive.mounted ? 'mint' : 'amber');
  mount.textContent = drive.error ? 'Mount needs attention' : drive.mounted ? 'Mounted' : 'Mounting';
  const notice = panel.querySelector('.drive-notice');
  notice.hidden = !drive.error;
  notice.textContent = drive.error || '';
  const elevated = panel.querySelector('.elevated-access');
  const elevatedStatus = panel.querySelector('.elevated-status');
  const pending = drive.elevatedAccess === 'Pending';
  const enabled = drive.elevatedAccess === 'Enabled';
  const saved = drive.elevatedAccessSaved;
  elevated.hidden = !(saved || (state.canOfferElevatedAccess && drive.mounted));
  panel.querySelector('.elevated-row').hidden = elevated.hidden;
  if (pending) elevated.removeAttribute('aria-pressed');
  else elevated.setAttribute('aria-pressed', String(Boolean(enabled || saved)));
  elevated.dataset.action = pending || enabled || saved ? 'disable' : 'enable';
  elevated.textContent = pending ? 'Cancel request' : enabled || saved ? 'Turn off elevated access' : 'Allow elevated apps';
  elevated.title = elevated.textContent;
  elevatedStatus.hidden = elevated.hidden;
  elevatedStatus.textContent = drive.elevatedError || (pending ? 'Waiting for Windows approval…' :
    enabled ? (drive.explorerElevation ? 'Elevated apps can use this drive. Access is restored when you sign in again.' :
      'Open programs on this drive from an elevated terminal. Explorer elevation requires a local NTFS profile with a supported path length.') :
    saved ? (drive.mounted ? 'Restoring saved elevated access for this Windows account…' : 'Approval saved. Access will resume when the drive mounts.') :
    'Allow elevated apps under your Windows account to use this drive after restart. Windows will ask for approval.');
  const connected = servers.filter(server => server.connected).length;
  const count = panel.querySelector('.count');
  count.className = 'count ui-badge ' + (connected ? 'mint' : 'gray');
  count.textContent = `${connected} of ${servers.length} connected`;
  const linkTarget = panel.querySelector('.link-target');
  linkTarget.hidden = state.drives.length < 2;
  linkTarget.textContent = state.drives.length < 2 ? '' : 'Links opened outside this page target drive ' + state.mountPoint.slice(0, 2) + ' after you confirm.';
  panel.querySelector('.remove-drive').disabled = servers.length > 0;
  panel.querySelector('.remove-help').textContent = servers.length ? 'Disconnect all servers to remove this drive.' : '';
  const list = panel.querySelector('.server-list');
  const firstRender = !list.childElementCount;
  const openDetails = new Set([...list.querySelectorAll('.server-card details[open]')].map(details => {
    const card = details.closest('.server-card'); return `${card.dataset.host}\n${card.dataset.port}`;
  }));
  const actions = ['[data-copy-fingerprint]', '[data-remove]', '[data-restore-children]', '[data-copy-path]', 'summary'];
  const focusedControl = list.contains(document.activeElement) ? document.activeElement.closest(actions.join(',')) : null;
  const focusedCard = focusedControl?.closest('.server-card');
  const focusedKey = focusedCard ? `${focusedCard.dataset.host}\n${focusedCard.dataset.port}` : null;
  const focusSelector = actions.find(selector => focusedControl?.matches(selector));
  list.innerHTML = servers.length ? servers.map(server => {
    const [label, detail, style] = server.connected
      ? ['Connected', '', 'connected']
      : (descriptions[server.error] || descriptions.Waiting);
    const origin = server.parentId ? `Linked through ${server.parentName || shortServerId(server.parentId)}` : `${server.host}:${server.port}`;
    const endpointAttributes = `data-host="${escapeHtml(server.host)}" data-port="${server.port}"`;
    const folder = server.folderName ? `<div class="folder"><span class="bi bi-folder" aria-hidden="true"></span>
      <code>${escapeHtml(drive.mountPoint)}${escapeHtml(server.folderName)}\\</code>
      <button type="button" class="quiet icon-button" data-copy-path title="Copy folder path" aria-label="Copy folder path for ${escapeHtml(server.serverName || server.host)}"><span class="bi bi-copy" aria-hidden="true"></span></button>
      ${server.connected ? '' : '<span class="folder-note">Available when connected</span>'}</div>` : '';
    const expanded = openDetails.has(`${server.host}\n${server.port}`) || (firstRender && servers.length === 1);
    const trustDetails = server.trustedServerId ? `<details${expanded ? ' open' : ''}>
      <summary>${server.connected ? 'Verified server fingerprint' : 'Server fingerprint from link'}</summary>
      <div class="folder"><code class="server-digest">${escapeHtml(server.trustedServerId)}</code>
      <button type="button" data-copy-fingerprint class="quiet icon-button" title="Copy fingerprint" aria-label="Copy server fingerprint"><span class="bi bi-copy" aria-hidden="true"></span></button></div>
    </details>` : '';
    const tone = {connected:'mint', waiting:'amber', blocked:'red'}[style] || 'gray';
    return `<article class="server-card" ${endpointAttributes}>
      <div class="server-heading">
        <div class="item"><span class="ui-tile ${tone}"><span class="bi bi-server" aria-hidden="true"></span></span>
          <div class="server-identity"><h3>${escapeHtml(server.serverName || server.host)}</h3><p class="server-endpoint muted">${escapeHtml(origin)}</p></div></div>
        <div class="server-actions">
          <span data-route aria-live="off"></span>
          <span class="ui-badge status ${tone} ${style}">${label}</span>
          <button type="button" data-remove ${endpointAttributes} aria-label="Disconnect ${escapeHtml(server.serverName || server.host)}">Disconnect</button>
        </div>
      </div>
      ${detail ? `<p class="server-description">${escapeHtml(detail)}</p>` : ''}
      <div class="server-info">${folder}${trustDetails}${server.hiddenChildren ? `<button type="button" data-restore-children ${endpointAttributes}>Restore linked servers (${server.hiddenChildren})</button>` : ''}</div>
      </article>`;
  }).join('') : '<div class="empty item"><span class="ui-tile blue"><span class="bi bi-server" aria-hidden="true"></span></span><div><strong>No servers on this drive</strong><p>Connect a server to see its folders in File Explorer.</p></div></div>';
  view.routes = list.querySelectorAll('[data-route]');
  updateRoutes(view, servers);
  if (focusedKey) [...list.querySelectorAll('.server-card')]
    .find(card => `${card.dataset.host}\n${card.dataset.port}` === focusedKey)?.querySelector(focusSelector)?.focus({preventScroll:true});
}

function previewDrive() {
  const name = $('#new-drive-name').value.trim() || 'Drive name';
  const letter = $('#new-letter').value.slice(0, 2);
  $('#drive-preview-name').textContent = letter ? `${name} (${letter})` : name;
}
$('#new-drive-name').addEventListener('input', previewDrive);
$('#new-letter').addEventListener('change', previewDrive);

function renderAddDrive() {
  const available = state.availableDriveLetters;
  const select = $('#new-letter');
  const signature = JSON.stringify(available);
  if (signature !== letterSignature) {
    letterSignature = signature;
    const chosen = select.value;
    select.replaceChildren(...available.map(letter => new Option(letter, letter)));
    if (!available.length) select.add(new Option('No letters available', ''));
    if (available.includes(chosen)) select.value = chosen;
  }
  select.disabled = !available.length;
  $('#add-drive-button').disabled = !available.length;
  $('#letter-help').hidden = available.length > 0;
  $('#add-title').textContent = state.drives.length ? 'Add a drive' : 'Add your first drive';

  previewDrive();
  const pending = state.servers.filter(server => !server.mountPoint);
  $('#drive-preview-hint').textContent = pending.length
    ? 'Servers without a drive will appear on your first drive.'
    : 'After adding this drive, connect a server to see its shared folders.';
  $('#pending').hidden = !pending.length;
  const endpoints = JSON.stringify(pending.map(({host, port, parentId, serverName}) => [host, port, parentId, serverName]));
  if (endpoints === pendingSignature) return;
  pendingSignature = endpoints;
  $('#pending-list').replaceChildren(...pending.map(server => {
    const row = document.createElement('li');
    const label = document.createElement('span');
    label.textContent = server.parentId ? server.serverName + ' · Linked server' : server.host + ':' + server.port;
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = 'Remove';
    button.setAttribute('aria-label', 'Remove queued server ' + label.textContent);
    button.dataset.host = server.host;
    button.dataset.port = server.port;
    row.append(label, button);
    return row;
  }));
}

function render(next) {
  // Most background polls are identical. Leave text selections, input carets and tab focus alone.
  const { cacheUsage, ...configuration } = next;
  const signature = JSON.stringify(configuration);
  const notice = $('#service-notice');
  if (!notice.hidden) notice.hidden = true;
  if (signature === stateSignature) {
    state.cacheUsage = cacheUsage;
    if (state.setupComplete && state.performance?.diskCache) syncPerformance();
    return;
  }
  const previous = state;
  state = next;
  $('#loading').hidden = true;
  $('#setup').hidden = state.setupComplete;
  $('#dashboard').hidden = !state.setupComplete;
  const links = state.pendingLinks ?? [];
  $('#setup-links').hidden = !links.length;
  $('#link-review').hidden = !links.length;
  $('#link-count').textContent = links.length === 1 ? 'Server link awaiting review' : links.length + ' server links awaiting review';
  $('#link-next').textContent = links.length ? linkAddress(links[0]) : '';
  if (!state.setupComplete) {
    monitorTransfers(false);
    networkServiceView.show(false);
    vpnView.show(false);
    printerView.show(false);
    sharingView.show(null);
    if (!previous || previous.setupComplete) {
      $('#setup-name').value = state.deviceName;
      $('#setup-name').focus();
    }
    stateSignature = signature;
    return;
  }
  $('#sidebar-name').textContent = state.deviceName;
  $('.profile').title = state.deviceName + ' · Device settings';
  if ($('#device-id').textContent !== state.deviceId) $('#device-id').textContent = state.deviceId;
  if (state.performance) {
    const changed = JSON.stringify(previous?.performance) !== JSON.stringify(state.performance);
    if (previous?.setupComplete && changed && performanceDirty && !$('#performance-form').inert)
      $('#performance-conflict').hidden = false;
    syncPerformance(!previous?.setupComplete || (changed && !performanceDirty));
  }
  document.title = state.deviceName + ' · BijouShare';
  if (!previous?.setupComplete || $('#device-name').value === previous.deviceName)
    $('#device-name').value = state.deviceName;

  const byDrive = new Map(state.drives.map(drive => [drive.mountPoint, []]));
  for (const server of state.servers) byDrive.get(server.mountPoint)?.push(server);
  for (const [letter, view] of driveViews) {
    if (byDrive.has(letter)) continue;
    view.tab.remove();
    view.panel.remove();
    driveViews.delete(letter);
  }
  for (const drive of state.drives) {
    if (!driveViews.has(drive.mountPoint)) driveViews.set(drive.mountPoint, newDriveView(drive.mountPoint));
    renderDrive(driveViews.get(drive.mountPoint), drive, byDrive.get(drive.mountPoint));
  }

  renderAddDrive();
  const preferred = activeView || location.hash.slice(1);
  const preferredTab = document.getElementById('tab-' + preferred);
  const fallback = driveViews.values().next().value?.panel.id || 'add';
  selectView(preferredTab?.getAttribute('role') === 'tab' ? preferred : fallback, false);
  if (links.length && !previous?.setupComplete) reviewLink();
  if (previous) {
    const rejected = state.servers.find(server => server.error === 'InviteRequired' &&
      !previous.servers.some(old => old.mountPoint === server.mountPoint && old.host === server.host &&
        old.port === server.port && old.error === 'InviteRequired'));
    if (rejected) toast(`${rejected.host}:${rejected.port} is invite only. Ask its administrator for a valid invite link.`);
  }
  stateSignature = signature;
}

const linkDialog = $('#link-dialog');
let linkExpiry;
function checkLinkExpiry() {
  if (!linkDialog.open || linkDialog.hasAttribute('aria-busy')) return;
  const expired = Date.now() >= Number(linkDialog.dataset.expires);
  $('#link-confirm').disabled = $('#link-dismiss').disabled = expired;
  $('#link-later').textContent = expired ? 'Close' : 'Later';
  if (expired) $('#link-error').textContent = 'This review window has expired. Open the server link again to reconnect.';
}
for (const dialog of [linkDialog, $('#remove-dialog')]) {
  dialog.addEventListener('cancel', event => {
    if (dialog.hasAttribute('aria-busy')) event.preventDefault();
  });
}
function linkAddress(link) {
  return (link.host.includes(':') ? '[' + link.host + ']' : link.host) + ':' + link.port;
}
function reviewLink() {
  const link = state.pendingLinks?.[0];
  if (!link || linkDialog.open) return;
  // Keep the exact selection for the lifetime of this dialog, including across polls in flight.
  linkDialog.dataset.id = link.id;
  $('#link-address').textContent = linkAddress(link);
  $('#link-fingerprint').textContent = link.fingerprint;
  $('#link-drive').textContent = link.mountPoint || 'No drive yet. Services, VPNs and printers are available now. Files will appear on your first drive.';
  $('#link-invite').textContent = link.hasInvite ? 'Included. Connecting replaces any saved invite for this server on this drive.' : 'None. Any saved invite will be kept.';
  const expiry = new Date(link.expiresAt);
  $('#link-expires').textContent = expiry.toLocaleTimeString();
  linkDialog.dataset.expires = expiry.getTime();
  $('#link-error').textContent = '';
  linkDialog.showModal();
  checkLinkExpiry();
  linkExpiry = setTimeout(checkLinkExpiry, Math.max(0, expiry.getTime() - Date.now()));
}
$('#review-link').addEventListener('click', reviewLink);
$('#link-later').addEventListener('click', () => linkDialog.close());
linkDialog.addEventListener('close', () => { clearTimeout(linkExpiry); if (!busy) pollState(); });
document.addEventListener('visibilitychange', checkLinkExpiry);
for (const action of ['confirm', 'dismiss']) {
  const button = $('#link-' + action);
  button.addEventListener('click', () => submit(button, $('#link-error'), async () => {
    const next = await api('/pending-links/' + action, 'POST', {id:linkDialog.dataset.id});
    linkDialog.close();
    render(next);
    toast(action === 'confirm' ? 'Server saved. Connecting…' : 'Server link dismissed.');
  }));
}

async function reload() {
  const sequence = ++stateSequence;
  const next = await api('/state');
  if (sequence === stateSequence) render(next);
}
function toast(message) {
  clearTimeout(toastTimer);
  $('#toast').textContent = message;
  $('#toast').hidden = false;
  toastTimer = setTimeout(() => {$('#toast').hidden = true;}, 5500);
}
// Lock only the submitted form. The rest of the console remains usable during a slow save.
function setSaving(form, saving) {
  if (!form) return;
  form.inert = saving;
  if (saving) form.setAttribute('aria-busy', 'true');
  else form.removeAttribute('aria-busy');
}
async function submit(button, errorElement, operation) {
  if (busy) { toast('Another change is in progress. Try again when it finishes.'); return; }
  busy = true;
  stateSequence++;
  const form = button.form;
  setSaving(form, true);
  const dialog = button.closest('dialog');
  const controls = dialog ? dialog.querySelectorAll('button:enabled') : [button];
  dialog?.setAttribute('aria-busy', 'true');
  for (const control of controls) control.disabled = true;
  errorElement.textContent = '';
  try {await operation();}
  catch (error) {
    errorElement.textContent = error.message;
    if (errorElement.closest('[hidden]')) toast(error.message);
  } finally {
    setSaving(form, false);
    for (const control of controls) control.disabled = control.dataset.unavailable === 'true';
    dialog?.removeAttribute('aria-busy');
    if (dialog === linkDialog) checkLinkExpiry();
    if (state?.setupComplete) $('#add-drive-button').disabled = !state.availableDriveLetters.length;
    busy = false;
  }
}

const narrowLayout = window.matchMedia('(max-width: 700px)');
function syncTabOrientation() {
  $('#sidebar-tabs').setAttribute('aria-orientation', narrowLayout.matches ? 'horizontal' : 'vertical');
}
narrowLayout.addEventListener('change', syncTabOrientation);
syncTabOrientation();
$('#sidebar-tabs').addEventListener('click', event => {
  const tab = event.target.closest('[role="tab"]');
  if (tab) selectView(tab.getAttribute('aria-controls'));
});
$('#dashboard').addEventListener('click', event => {
  const button = event.target.closest('button[data-view]');
  if (!button) return;
  selectView(button.dataset.view);
  document.getElementById('tab-' + activeView).focus();
});
$('#sidebar-tabs').addEventListener('keydown', event => {
  const tabs = [...$('#sidebar-tabs').querySelectorAll('[role="tab"]')];
  const index = tabs.indexOf(event.target);
  if (index < 0) return;
  let next;
  switch (event.key) {
    case 'ArrowDown': case 'ArrowRight': next = (index + 1) % tabs.length; break;
    case 'ArrowUp': case 'ArrowLeft': next = (index + tabs.length - 1) % tabs.length; break;
    case 'Home': next = 0; break;
    case 'End': next = tabs.length - 1; break;
    default: return;
  }
  event.preventDefault();
  selectView(tabs[next].getAttribute('aria-controls'));
  tabs[next].focus();
});

$('#setup-name').addEventListener('input', () => $('#setup-name').setCustomValidity(''));
$('#device-name').addEventListener('input', () => $('#device-name').setCustomValidity(''));
async function copyText(element, label) {
  try {
    await navigator.clipboard.writeText(element.textContent);
    toast(label + ' copied.');
  } catch {
    if (!element.isConnected) { toast('Could not copy. Please try again.'); return; }
    const range = document.createRange();
    range.selectNodeContents(element);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    toast(label + ' selected. Press Ctrl+C to copy it.');
  }
}
$('#copy-device-id').addEventListener('click', () => copyText($('#device-id'), 'Device fingerprint'));
$('#setup-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!validateName($('#setup-name'))) return;
  await submit($('#finish-setup'), $('#setup-error'), async () => {
    render(await api('/device', 'PUT', {deviceName:$('#setup-name').value}));
    document.getElementById('tab-' + activeView).focus();
    toast('Setup complete.');
  });
});
let updateRequest;
$('#review-update').addEventListener('click', () => selectView('settings', true, true));
function showChangelog(info) {
  const section = $('#update-notes');
  const version = info.available && info.pending;
  section.hidden = !version;
  const history = $('#release-history');
  // Polling must leave open releases, text selection and keyboard focus intact.
  const key = version ? version + (info.changelog ? '-loaded' : '-retry') : '';
  if (section.dataset.key === key) return;
  section.dataset.key = key;
  history.replaceChildren();
  if (!version) return;
  $('#update-notes-title').textContent = 'What’s new in ' + version;
  $('#update-current').textContent = 'Installed version ' + info.current;
  if (!info.changelog?.length) {
    const hint = document.createElement('p');
    hint.textContent = info.changelog ? 'This update did not include release notes.' :
      'Could not load the release notes. The client will retry automatically.';
    history.append(hint);
    return;
  }
  for (const release of info.changelog) {
    const list = document.createElement('ul');
    for (const change of release.changes) {
      const item = document.createElement('li');
      const title = document.createElement('strong');
      title.textContent = change.title;
      const description = document.createElement('p');
      description.textContent = change.description;
      item.append(title, description);
      list.append(item);
    }
    if (release.version === version) history.append(list);
    else {
      const details = document.createElement('details');
      const summary = document.createElement('summary');
      summary.textContent = 'Also included from ' + release.version;
      details.append(summary, list);
      history.append(details);
    }
  }
}
function showUpdates(info) {
  const toggle = $('#update-toggle');
  toggle.dataset.unavailable = String(!info.available);
  toggle.disabled = !info.available;
  toggle.setAttribute('aria-checked', String(info.enabled));
  toggle.textContent = info.enabled ? 'On' : 'Off';
  showChangelog(info);
  const install = $('#update-install');
  install.dataset.version = info.pending || '';
  $('#update-actions').hidden = install.hidden = !info.available || !info.enabled || !info.pending;
  $('#update-status').textContent = !info.available ? info.unavailableReason || 'Automatic updates are unavailable.' :
    !info.enabled ? 'Automatic downloads and installation are paused.' :
    [info.pending && 'Version ' + info.pending + ' is ready for the next Windows restart.', info.progress]
      .filter(Boolean).join(' ') || 'Waiting for a newer signed release from a connected server.';
  if (info.enabled && info.status) $('#update-status').textContent += ' ' + info.status;
  $('#update-service-error').textContent = info.enabled && info.error || '';
}
async function refreshUpdates(review = false) {
  if (updateRequest && !review) return;
  updateRequest?.abort();
  const request = updateRequest = new AbortController();
  try {
    const info = await api('/updates', 'GET', undefined, request.signal);
    if (request === updateRequest) {
      showUpdates(info);
      if (review && activeView === 'settings') {
        const panel = $('.update-panel');
        panel.focus({preventScroll:true});
        panel.scrollIntoView({block:'start'});
      }
    }
  } catch (error) {
    if (request === updateRequest) $('#update-service-error').textContent = error.message;
  } finally { if (request === updateRequest) updateRequest = null; }
}
for (const button of [$('#update-toggle'), $('#update-install')]) {
  button.addEventListener('click', event => {
    if (!event.isTrusted) return;
    const action = button.id === 'update-install' ? 'install' :
      button.getAttribute('aria-checked') === 'true' ? 'disable' : 'enable';
    void submit(button, $('#update-error'), async () => {
      updateRequest?.abort();
      updateRequest = null;
      const version = action === 'install' ? '?version=' + encodeURIComponent(button.dataset.version) : '';
      try { showUpdates(await api('/updates/' + action + version, 'POST')); }
      catch (error) {
        if (error.status === 409) {
          await refreshUpdates(true);
          toast(error.message);
          return;
        }
        throw error;
      }
      toast(action === 'install' ? 'Installation requested. Reopen the console from the tray after the update.' : 'Update settings saved.');
    });
  });
}
function performanceValues() {
  const diskCache = $('#disk-cache').checked;
  return { diskCache, prefetch: $('#prefetch').checked,
    folder: diskCache ? $('#cache-folder').value.trim() : state.performance.folder,
    limitMiB: diskCache ? $('#cache-limit').valueAsNumber : state.performance.limitMiB };
}
function syncPerformance(reset = false) {
  const saved = state.performance;
  if (reset) {
    $('#performance-conflict').hidden = true;
    $('#disk-cache').checked = saved.diskCache;
    $('#cache-folder').value = saved.folder;
    $('#cache-limit').value = saved.limitMiB;
    $('#prefetch').checked = saved.prefetch;
  }
  const edit = performanceValues();
  const sameCache = edit.folder === saved.folder && edit.limitMiB === saved.limitMiB && edit.diskCache === saved.diskCache;
  $('#cache-options').hidden = !edit.diskCache;
  $('#cache-folder').disabled = $('#cache-limit').disabled = !edit.diskCache;
  const unavailable = sameCache && saved.diskCache && !state.cacheUsage;
  $('#cache-status').hidden = !unavailable;
  if (unavailable) $('#cache-status').textContent = 'Disk cache unavailable. Check the folder and free space, then retry. Reads continue from the server.';
  showCacheUsage($('#disk-usage'), sameCache && saved.diskCache && state.cacheUsage, saved.limitMiB);
  const button = $('#performance-form button');
  const unchanged = sameCache && edit.prefetch === saved.prefetch;
  performanceDirty = !unchanged;
  if (unchanged) $('#performance-conflict').hidden = true;
  button.disabled = button.form.inert || (unchanged && !unavailable);
  button.textContent = unavailable && unchanged ? 'Retry disk cache' : 'Save file settings';
}
$('#reload-performance').addEventListener('click', () => {
  syncPerformance(true);
  $('#performance-error').textContent = '';
  $('#disk-cache').focus();
});
$('#performance-form').addEventListener('input', () => {
  $('#performance-error').textContent = '';
  syncPerformance();
});
$('#performance-form').addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.currentTarget, settings = performanceValues();
  if (busy || form.querySelector('button').disabled) return;
  const enablePrefetch = settings.prefetch && !state.performance.prefetch;
  await submit(form.querySelector('button'), $('#performance-error'), async () => {
    render(await api('/performance', 'PUT', settings));
    syncPerformance(true);
    toast(enablePrefetch ? 'File settings saved. Reopen files to use prefetching.' : 'File settings saved.');
  });
  syncPerformance();
});
$('#device-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!validateName($('#device-name'))) return;
  await submit(event.currentTarget.querySelector('button'), $('#device-error'), async () => {
    render(await api('/device', 'PUT', {deviceName:$('#device-name').value}));
    $('#device-name').value = state.deviceName;
    toast('Device name saved.');
  });
});
$('#add-drive').addEventListener('submit', async event => {
  event.preventDefault();
  const mountPoint = $('#new-letter').value;
  if (!mountPoint) return;
  await submit($('#add-drive-button'), $('#drives-error'), async () => {
    render(await api('/drives', 'POST', {mountPoint, name:$('#new-drive-name').value}));
    $('#new-drive-name').value = '';
    previewDrive();
    const view = driveViews.get(mountPoint);
    if (view && activeView === 'add') {
      selectView(view.panel.id);
      view.tab.focus();
    }
    toast('Drive ' + mountPoint.slice(0, 2) + ' added.');
  });
});
$('#pending-list').addEventListener('click', event => {
  const button = event.target.closest('button[data-host]');
  if (button) confirmServerRemoval(button);
});
$('#drive-panels').addEventListener('submit', async event => {
  if (!event.target.matches('.connect-form')) return;
  event.preventDefault();
  const form = event.target;
  const panel = form.closest('.drive-panel');
  const input = form.elements.uri;
  await submit(form.querySelector('[type=submit]'), form.querySelector('.server-error'), async () => {
    const uri = input.value.trim();
    const next = await api('/servers', 'POST', {uri, mountPoint:panel.dataset.mountPoint});
    toast('Server saved. Checking the connection…');
    render(next);
    driveViews.get(panel.dataset.mountPoint)?.showConnect(false, activeView === panel.id);
  });
});
$('#drive-panels').addEventListener('click', async event => {
  const panel = event.target.closest('.drive-panel');
  if (!panel) return;
  const copy = event.target.closest('[data-copy-path]');
  if (copy) return copyText(copy.closest('.folder').querySelector('code'), 'Folder path');
  const key = event.target.closest('[data-copy-fingerprint]');
  if (key) return copyText(key.closest('.folder').querySelector('code'), 'Server fingerprint');
  const removeDrive = event.target.closest('.remove-drive');
  if (removeDrive) {
    await submit(removeDrive, panel.querySelector('.remove-drive-error'), async () => {
      render(await api('/drives/remove', 'POST', {mountPoint:panel.dataset.mountPoint}));
      if (!document.activeElement || document.activeElement === document.body) {
        selectView(activeView);
        document.getElementById('tab-' + activeView).focus();
      }
      toast('Drive removed.');
    });
    return;
  }
  const restore = event.target.closest('[data-restore-children]');
  if (restore) {
    await submit(restore, panel.querySelector('.remove-drive-error'), async () => {
      render(await api('/servers/restore-children', 'POST', {host:restore.dataset.host, port:Number(restore.dataset.port), mountPoint:panel.dataset.mountPoint}));
      toast('Linked servers will reappear when the parent next advertises them.');
    });
    return;
  }
  const removeServer = event.target.closest('[data-remove]');
  if (removeServer) confirmServerRemoval(removeServer, panel.dataset.mountPoint);
});
function confirmServerRemoval(button, mountPoint = '') {
  const server = state.servers.find(s => (s.mountPoint || '') === mountPoint &&
    s.host === button.dataset.host && s.port === Number(button.dataset.port));
  if (!server) return;
  const otherConnection = state.servers.some(s => s !== server && s.trustedServerId === server.trustedServerId);
  selectedRemoval = {host:server.host, port:server.port, mountPoint:mountPoint || undefined};
  $('#remove-name').textContent = mountPoint + (server.folderName || server.serverName || server.host + ':' + server.port);
  $('#remove-detail').textContent = (mountPoint ? 'This removes the folder from this drive and closes its open files. ' : '') +
    (otherConnection ? 'Your other connection keeps your published shares, VPN memberships and trusted Data Drop senders.' :
      'Your account will stop sharing items through this server and forget its VPN memberships and trusted Data Drop senders. Your local files and device approval stay intact.');
  $('#remove-error').textContent = '';
  $('#remove-dialog').showModal();
  $('#cancel-remove').focus();
}
$('#cancel-remove').addEventListener('click', () => $('#remove-dialog').close());
$('#remove-dialog').addEventListener('close', () => {selectedRemoval = null;});
$('#confirm-remove').addEventListener('click', async () => {
  if (!selectedRemoval) return;
  await submit($('#confirm-remove'), $('#remove-error'), async () => {
    render(await api('/servers/remove', 'POST', selectedRemoval));
    $('#remove-dialog').close();
    toast('Server disconnected.');
  });
});
$('#refresh').addEventListener('click', async () => {
  await submit($('#refresh'), $('#refresh-error'), async () => {
    render(await api('/refresh', 'POST'));
    toast('Connections refreshed.');
  });
});

async function start() {
  $('#retry-load').hidden = true;
  try {
    const session = await api('/session');
    csrf = session.csrfToken;
    for (const label of document.querySelectorAll('[data-version]'))
      label.textContent = session.version ? ' · v' + session.version : '';
    await reload();
  }
  catch (error) {$('#loading-message').textContent = error.message; $('#retry-load').hidden = false;}
}
$('#retry-load').addEventListener('click', start);
for (const connect of document.querySelectorAll('.network-connect form')) connect.addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.currentTarget;
  await submit(form.querySelector('button'), form.querySelector('.error'), async () => {
    render(await api('/servers', 'POST', {uri:form.elements.uri.value.trim(), mountPoint:null}));
    form.reset();
    form.closest('details').open = false;
    toast(form.id === 'printer-connect-form' ? 'Server saved. Checking for printers…' :
      form.id === 'vpn-connect-form' ? 'Server saved. Checking for VPNs…' : 'Server saved. Checking for network services…');
  });
});
async function pollState() {
  if (polling || busy || !state || document.hidden || document.querySelector('dialog[open]')) return;
  if (activeView === 'settings') void refreshUpdates();
  polling = true;
  const previous = stateSequence;
  try {await reload();} catch (error) {
    if (stateSequence !== previous + 1) return;
    if (state.setupComplete) {
      $('#service-notice').textContent = error.status === 401 || error.status === 403 ? error.message
        : 'Connection status may be out of date. ' + error.message;
      $('#service-notice').hidden = false;
    }
  } finally {polling = false;}
}
document.addEventListener('visibilitychange', pollState);
setInterval(pollState, 3000);
start();
