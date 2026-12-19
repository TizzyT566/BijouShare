'use strict';
const $ = selector => document.querySelector(selector);
const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, character => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[character]));
let state, csrf = '', busy = false, selectedRemoval = null, toastTimer;
let stateSequence = 0, polling = false, activeView = '', stateSignature, letterSignature, pendingSignature;
let transferChart, stopTransfers;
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
  HybridUnavailable: ['Windows update required', 'This connection requires native Windows support for ML-KEM-768 and SHA3-256.', 'blocked'],
  ConfigurationError: ['Configuration error', 'The client or server could not access its saved configuration. Check the service log and data directory.', 'blocked'],
  Disconnected: ['Offline', 'Its drive folder is temporarily hidden. Retrying automatically; other connected servers stay available.', ''],
  Waiting: ['Connecting', 'Waiting for an authenticated connection.', 'waiting']
};

async function apiFetch(path, method, body, options) {
  const response = await fetch('/api' + path, {method, credentials:'same-origin', ...options,
    headers:{'Content-Type':'application/json','X-CSRF-TOKEN':csrf, Authorization:'Bearer ' + (sessionStorage.getItem(accessKey) || '')},
    body:body === undefined ? undefined : JSON.stringify(body)});
  if (response.ok) return response;
  if (response.status === 403 || response.status === 401) throw new Error('Click the BijouShare Client tray icon in your Windows session to manage your drives.');
  const result = await response.json().catch(() => ({}));
  const error = new Error(result.error || `Request failed (${response.status}). Refresh and try again.`);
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
  rename.addEventListener('click', () => toggleRename(form.hidden));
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
  return {tab, label, panel, signature:''};
}

function selectView(id, remember = true) {
  activeView = id;
  for (const tab of $('#sidebar-tabs').querySelectorAll('[role="tab"]')) {
    const panelId = tab.getAttribute('aria-controls');
    const selected = panelId === id;
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
    document.getElementById(panelId).hidden = !selected;
    if (selected) $('#view-name').textContent = tab.getAttribute('aria-label') || tab.textContent.trim();
  }
  $('#refresh').hidden = !id.startsWith('drive-');
  monitorTransfers(id === 'transfers');
  networkServiceView.show(id === 'network-services');
  vpnView.show(id === 'vpns');
  printerView.show(id === 'printers');
  if (id === 'settings') void refreshUpdates();
  if (remember) history.replaceState(null, '', '#' + id);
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

function renderDrive(view, drive, servers) {
  const panel = view.panel;
  const signature = JSON.stringify([drive, servers, state.mountPoint, state.drives.length, state.canOfferElevatedAccess]);
  if (signature === view.signature) return;
  view.signature = signature;
  const name = drive.name ?? 'BijouShare';
  const title = name + ' (' + drive.mountPoint.slice(0, 2) + ')';
  view.label.textContent = name;
  view.tab.title = title;
  view.tab.setAttribute('aria-label', title);
  panel.querySelector('.drive-title').textContent = title;
  panel.querySelector('.drive-status').textContent = drive.error ? 'Mount needs attention' : drive.mounted ? 'Mounted in File Explorer' : 'Mounting…';
  panel.querySelector('.mount-icon').className = 'mount-icon bi bi-' + (drive.error ? 'alert' : drive.mounted ? 'check' : 'clock');
  const notice = panel.querySelector('.drive-notice');
  notice.hidden = !drive.error;
  notice.textContent = drive.error || '';
  const elevated = panel.querySelector('.elevated-access');
  const elevatedStatus = panel.querySelector('.elevated-status');
  const pending = drive.elevatedAccess === 'Pending';
  const enabled = drive.elevatedAccess === 'Enabled';
  const saved = drive.elevatedAccessSaved;
  elevated.hidden = !(saved || (state.canOfferElevatedAccess && drive.mounted));
  elevated.dataset.action = pending || enabled || saved ? 'disable' : 'enable';
  elevated.textContent = pending ? 'Cancel request' : enabled || saved ? 'Turn off elevated access' : 'Allow elevated apps';
  elevatedStatus.hidden = elevated.hidden;
  elevatedStatus.textContent = drive.elevatedError || (pending ? 'Waiting for Windows approval…' :
    enabled ? (drive.explorerElevation ? 'Elevated apps can use this drive. Access is restored when you sign in again.' :
      'Open programs on this drive from an elevated terminal. Explorer elevation requires a local NTFS profile with a supported path length.') :
    saved ? (drive.mounted ? 'Restoring saved elevated access for this Windows account…' : 'Approval saved. Access will resume when the drive mounts.') :
    'Allow elevated apps under your Windows account to use this drive after restart. Windows will ask for approval.');
  const connected = servers.filter(server => server.connected).length;
  panel.querySelector('.count').textContent = connected + (connected === 1 ? ' server connected' : ' servers connected');
  panel.querySelector('.server-total').textContent = String(servers.length);
  const linkTarget = panel.querySelector('.link-target');
  linkTarget.hidden = state.drives.length < 2;
  linkTarget.textContent = state.drives.length < 2 ? '' : 'Links opened outside this page target drive ' + state.mountPoint.slice(0, 2) + ' after you confirm.';
  panel.querySelector('.remove-drive').disabled = servers.length > 0;
  panel.querySelector('.remove-help').textContent = servers.length ? 'Disconnect the servers on this drive before removing it.' : '';
  const list = panel.querySelector('.server-list');
  const openDetails = new Set([...list.querySelectorAll('.server-card details[open]')].map(details => {
    const card = details.closest('.server-card'); return `${card.dataset.host}\n${card.dataset.port}`;
  }));
  const actions = ['[data-remove]', '[data-restore-children]', 'summary'];
  const focusedControl = list.contains(document.activeElement) ? document.activeElement.closest(actions.join(',')) : null;
  const focusedCard = focusedControl?.closest('.server-card');
  const focusedKey = focusedCard ? `${focusedCard.dataset.host}\n${focusedCard.dataset.port}` : null;
  const focusSelector = actions.find(selector => focusedControl?.matches(selector));
  list.innerHTML = servers.length ? servers.map(server => {
    const [label, detail, style] = server.connected
      ? ['Connected', '', 'connected']
      : (descriptions[server.error] || descriptions.Waiting);
    const timing = server.pingMs >= 0 ? `${server.pingMs} ms ping` : `${server.route?.setupMs} ms setup`;
    const route = server.route ? ` · ${server.route.type} · ${timing}` : '';
    const origin = server.parentId ? `Linked through ${server.parentName || server.parentId.slice(0, 16)}` : `${server.host}:${server.port}`;
    const endpointAttributes = `data-host="${escapeHtml(server.host)}" data-port="${server.port}"`;
    const folder = server.folderName ? `<p class="folder"><span class="bi bi-folder" aria-hidden="true"></span><code>${escapeHtml(drive.mountPoint)}${escapeHtml(server.folderName)}\\</code>${server.connected ? '' : '<span class="folder-note">Available when connected</span>'}</p>` : '';
    const trustDetails = server.trustedServerId ? `<details${openDetails.has(`${server.host}\n${server.port}`) ? ' open' : ''}><summary>${server.connected ? 'Verified server fingerprint' : 'Server fingerprint from link'}</summary><p class="server-digest">${escapeHtml(server.trustedServerId)}</p></details>` : '';
    const icon = {connected:'check', waiting:'clock', blocked:'alert'}[style] || 'network';
    return `<article class="server-card" ${endpointAttributes}>
      <span class="server-icon"><span class="bi bi-server" aria-hidden="true"></span></span>
      <div class="server-identity"><h3>${escapeHtml(server.serverName || server.host)}</h3><p class="server-endpoint">${escapeHtml(origin + route)}</p></div>
      <span class="status ${style}"><span class="bi bi-${icon}" aria-hidden="true"></span>${label}</span>
      <div class="server-info">${folder}${detail ? `<p class="server-description">${escapeHtml(detail)}</p>` : ''}
        <div class="server-actions">${trustDetails}${server.hiddenChildren ? `<button type="button" data-restore-children ${endpointAttributes}>Restore linked servers (${server.hiddenChildren})</button>` : ''}
          <button type="button" data-remove ${endpointAttributes} aria-label="Disconnect ${escapeHtml(server.serverName || server.host)}">Disconnect</button></div>
      </div></article>`;
  }).join('') : '<div class="empty"><span class="tile"><span class="bi bi-server" aria-hidden="true"></span></span><div><strong>No servers on this drive</strong><p>Connect a server to see its folders in File Explorer.</p></div></div>';
  if (focusedKey) [...list.querySelectorAll('.server-card')]
    .find(card => `${card.dataset.host}\n${card.dataset.port}` === focusedKey)?.querySelector(focusSelector)?.focus({preventScroll:true});
}

function renderAddDrive() {
  const available = state.availableDriveLetters;
  const select = $('#new-letter');
  const signature = JSON.stringify(available);
  if (signature !== letterSignature) {
    letterSignature = signature;
    const chosen = select.value;
    select.replaceChildren(...available.map(letter => new Option(letter, letter)));
    if (available.includes(chosen)) select.value = chosen;
  }
  select.disabled = !available.length;
  $('#add-drive-button').disabled = !available.length;
  $('#letter-help').hidden = available.length > 0;
  $('#add-title').textContent = state.drives.length ? 'Add a drive' : 'Add your first drive';

  const pending = state.servers.filter(server => !server.mountPoint);
  $('#pending').hidden = !pending.length;
  const endpoints = JSON.stringify(pending.map(({host, port}) => [host, port]));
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
  const signature = JSON.stringify(next);
  const notice = $('#service-notice');
  if (!notice.hidden) notice.hidden = true;
  if (signature === stateSignature) return;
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
    if (!previous || previous.setupComplete) {
      $('#setup-name').value = state.deviceName;
      $('#setup-name').focus();
    }
    stateSignature = signature;
    return;
  }
  $('#sidebar-name').textContent = state.deviceName;
  $('#device-id').textContent = state.deviceId;
  document.title = state.deviceName + ' · BijouShare';
  if (!previous?.setupComplete || $('#device-name').value === previous.deviceName)
    $('#device-name').value = state.deviceName;

  for (const [letter, view] of driveViews) {
    if (state.drives.some(drive => drive.mountPoint === letter)) continue;
    view.tab.remove();
    view.panel.remove();
    driveViews.delete(letter);
  }
  for (const drive of state.drives) {
    if (!driveViews.has(drive.mountPoint)) driveViews.set(drive.mountPoint, newDriveView(drive.mountPoint));
    renderDrive(driveViews.get(drive.mountPoint), drive, state.servers.filter(server => server.mountPoint === drive.mountPoint));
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
  $('#link-expires').textContent = new Date(link.expiresAt).toLocaleTimeString();
  $('#link-error').textContent = '';
  linkDialog.showModal();
}
$('#review-link').addEventListener('click', reviewLink);
$('#link-later').addEventListener('click', () => linkDialog.close());
linkDialog.addEventListener('close', () => { if (!busy) pollState(); });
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
async function submit(button, errorElement, operation) {
  if (busy) return;
  busy = true;
  stateSequence++;
  button.disabled = true;
  errorElement.textContent = '';
  try {await operation();}
  catch (error) {errorElement.textContent = error.message;}
  finally {
    button.disabled = false;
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
$('#copy-device-id').addEventListener('click', async () => {
  const fingerprint = $('#device-id');
  try {
    await navigator.clipboard.writeText(fingerprint.textContent);
    toast('Device fingerprint copied.');
  } catch {
    const range = document.createRange();
    range.selectNodeContents(fingerprint);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    toast('Fingerprint selected. Press Ctrl+C to copy it.');
  }
});
$('#setup-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!validateName($('#setup-name'))) return;
  await submit($('#finish-setup'), $('#setup-error'), async () => {
    render(await api('/device', 'PUT', {deviceName:$('#setup-name').value}));
    document.getElementById('tab-' + activeView).focus();
    toast('Setup complete.');
  });
});
let updateSequence = 0;
function showUpdates(info) {
  const toggle = $('#update-toggle');
  toggle.disabled = !info.available;
  toggle.setAttribute('aria-checked', String(info.enabled));
  toggle.textContent = info.enabled ? 'On' : 'Off';
  $('#update-install').hidden = !info.available || !info.enabled || !info.pending;
  $('#update-status').textContent = !info.available ? 'Requires the installed client and Windows ML-DSA support.' :
    !info.enabled ? 'Automatic downloads and installation are paused.' :
    info.progress || (info.pending ? 'Version ' + info.pending + ' is ready for the next Windows restart. Installing now disconnects active drives, VPNs and services.' :
      'Waiting for a newer signed release from a connected server.');
  if (info.enabled && info.status) $('#update-status').textContent += ' ' + info.status;
  $('#update-error').textContent = info.enabled && info.error || '';
}
async function refreshUpdates() {
  const seq = ++updateSequence;
  try {
    const info = await api('/updates');
    if (seq === updateSequence) showUpdates(info);
  } catch (error) { if (seq === updateSequence) $('#update-error').textContent = error.message; }
}
for (const button of [$('#update-toggle'), $('#update-install')]) {
  button.addEventListener('click', event => {
    if (!event.isTrusted) return;
    const action = button.id === 'update-install' ? 'install' :
      button.getAttribute('aria-checked') === 'true' ? 'disable' : 'enable';
    void submit(button, $('#update-error'), async () => {
      ++updateSequence;
      showUpdates(await api('/updates/' + action, 'POST'));
      toast(action === 'install' ? 'Installation requested. Reopen the console from the tray after the update.' : 'Update settings saved.');
    });
  });
}
$('#device-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!validateName($('#device-name'))) return;
  await submit(event.currentTarget.querySelector('button'), $('#device-error'), async () => {
    render(await api('/device', 'PUT', {deviceName:$('#device-name').value}));
    $('#device-name').value = state.deviceName;
    toast('Device settings saved.');
  });
});
$('#add-drive').addEventListener('submit', async event => {
  event.preventDefault();
  const mountPoint = $('#new-letter').value;
  if (!mountPoint) return;
  await submit($('#add-drive-button'), $('#drives-error'), async () => {
    render(await api('/drives', 'POST', {mountPoint, name:$('#new-drive-name').value}));
    $('#new-drive-name').value = '';
    const view = driveViews.get(mountPoint);
    if (view) {
      selectView(view.panel.id);
      view.tab.focus();
    }
    toast('Drive ' + mountPoint.slice(0, 2) + ' added.');
  });
});
$('#pending-list').addEventListener('click', async event => {
  const button = event.target.closest('button[data-host]');
  if (!button) return;
  await submit(button, $('#pending-error'), async () => {
    render(await api('/servers/remove', 'POST', {host:button.dataset.host, port:Number(button.dataset.port)}));
    toast('Queued server removed.');
  });
});
$('#drive-panels').addEventListener('submit', async event => {
  if (!event.target.matches('.connect-form')) return;
  event.preventDefault();
  const form = event.target;
  const panel = form.closest('.drive-panel');
  const input = form.elements.uri;
  await submit(form.querySelector('button'), form.querySelector('.server-error'), async () => {
    const uri = input.value.trim();
    const next = await api('/servers', 'POST', {uri, mountPoint:panel.dataset.mountPoint});
    toast('Server saved. Checking the connection…');
    render(next);
    form.reset();
  });
});
$('#drive-panels').addEventListener('click', async event => {
  const panel = event.target.closest('.drive-panel');
  if (!panel) return;
  const removeDrive = event.target.closest('.remove-drive');
  if (removeDrive) {
    await submit(removeDrive, panel.querySelector('.remove-drive-error'), async () => {
      render(await api('/drives/remove', 'POST', {mountPoint:panel.dataset.mountPoint}));
      selectView(activeView);
      document.getElementById('tab-' + activeView).focus();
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
  if (!removeServer) return;
  selectedRemoval = {host:removeServer.dataset.host, port:Number(removeServer.dataset.port), mountPoint:panel.dataset.mountPoint};
  $('#remove-name').textContent = removeServer.closest('.server-card').querySelector('h3').textContent;
  $('#remove-error').textContent = '';
  $('#remove-dialog').showModal();
  $('#cancel-remove').focus();
});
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
  try {await reload();} catch {
    if (state.setupComplete) {
      $('#service-notice').textContent = 'Cannot reach the client service. Connection status may be out of date; check that BijouShare is running.';
      $('#service-notice').hidden = false;
    }
  } finally {polling = false;}
}
document.addEventListener('visibilitychange', pollState);
setInterval(pollState, 3000);
start();
