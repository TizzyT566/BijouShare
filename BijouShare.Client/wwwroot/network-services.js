'use strict';

const networkServiceView = (() => {
  const rows = new Map();
  let active = false, busy = false, request, timer;

  function text(node, value) {
    if (node.textContent !== value) node.textContent = value;
  }

  function cancelRefresh() {
    request?.abort();
    request = null;
  }

  function showError(message) {
    document.querySelector('#listener-error-text').textContent = message;
    const dialog = document.querySelector('#listener-error');
    if (!dialog.open) dialog.showModal();
  }

  function makeRow() {
    const form = document.createElement('form');
    form.className = 'network-service-row';
    form.noValidate = true;
    form.innerHTML = `<div class="network-service-info item"><span class="ui-tile"><span class="bi bi-network" aria-hidden="true"></span></span>
      <div><h3></h3><p class="muted"></p></div></div>
      <div class="service-protocol"><strong></strong><p class="muted"></p></div>
      <label><span>Local port</span><input type="text" inputmode="numeric" maxlength="5" autocomplete="off" required></label>
      <div class="network-service-state"><span></span><button type="button" class="listener-address" hidden></button></div>
      <button type="submit"><span class="bi" aria-hidden="true"></span><span></span></button>
      <p class="listener-stats muted" hidden></p><p class="listener-issue" hidden></p>`;
    const row = {form, input:form.querySelector('input'), button:form.querySelector('button[type=submit]'),
      name:form.querySelector('h3'), description:form.querySelector('.muted'), state:form.querySelector('.network-service-state span'),
      protocol:form.querySelector('strong'), access:form.querySelector('.service-protocol p'), tile:form.querySelector('.ui-tile'),
      address:form.querySelector('.listener-address'), stats:form.querySelector('.listener-stats'), issue:form.querySelector('.listener-issue')};
    row.address.addEventListener('click', () => copyText(row.address, 'Local address'));
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (busy) { toast('Another listener is changing. Try again when it finishes.'); return; }
      const service = row.service;
      const value = row.input.value.trim();
      if (!service.enabled && (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 65535)) {
        row.input.focus();
        showError('Enter a whole port number from 1 through 65535.');
        return;
      }
      busy = true;
      text(row.issue, service.error || '');
      row.issue.hidden = !service.error;
      cancelRefresh();
      form.setAttribute('aria-busy', 'true');
      row.button.disabled = true;
      row.input.disabled = true;
      try {
        render(await api('/network-services', 'POST', {serverId:service.serverId, shareId:service.shareId,
          enabled:!service.enabled, localPort:service.enabled ? service.localPort : Number(value)}));
      } catch (error) {
        if (active && !document.hidden && !document.querySelector('dialog[open]')) showError(error.message);
        else {
          text(row.issue, error.message);
          row.issue.hidden = false;
          toast('Listener change failed for ' + service.name + '. Check Network services.');
        }
      } finally {
        busy = false;
        form.removeAttribute('aria-busy');
        row.button.disabled = false;
        row.input.disabled = row.service.enabled;
      }
    });
    return row;
  }

  function render(snapshot) {
    const list = document.querySelector('#network-service-list'), seen = new Set();
    for (const [index, service] of snapshot.services.entries()) {
      const key = service.serverId + '/' + service.shareId;
      seen.add(key);
      let row = rows.get(key);
      if (!row) { row = makeRow(); rows.set(key, row); }
      if (list.children[index] !== row.form) list.insertBefore(row.form, list.children[index] ?? null);
      const signature = JSON.stringify(service);
      if (row.signature === signature) continue;
      // Follow changes to the proposed port without overwriting a local edit.
      if (!row.service || service.enabled || row.service.enabled ||
          (row.service.suggestedPort !== service.suggestedPort && row.input.value === String(row.service.suggestedPort ?? '')))
        row.input.value = service.localPort ?? service.suggestedPort ?? '';
      row.input.placeholder = String(service.suggestedPort ?? '');
      row.service = service;
      text(row.name, service.name);
      const access = [service.send && 'Send', service.receive && 'Receive'].filter(Boolean).join(' + ');
      const suggestion = service.enabled && service.suggestedPort && service.localPort !== service.suggestedPort &&
        'Suggested port ' + service.suggestedPort;
      text(row.description, [service.serverName, suggestion].filter(Boolean).join(' · '));
      text(row.protocol, service.protocol === 'Both' ? 'TCP + UDP' : service.protocol);
      text(row.access, access);
      row.tile.className = 'ui-tile ' + (service.listening ? 'blue' : 'violet');
      text(row.state, service.listening ? '' : service.enabled ? 'Waiting to reconnect' : 'Stopped');
      row.address.hidden = !service.listening;
      if (service.listening) {
        text(row.address, '127.0.0.1:' + service.localPort);
        row.address.title = 'Copy local address';
        row.address.setAttribute('aria-label', 'Copy ' + row.address.textContent + ' for ' + service.name);
      }
      const status = [];
      if (service.peerCount) status.push(service.peerCount + (service.peerCount === 1 ? ' connection' : ' connections'));
      if (service.recovering) status.push(service.recovering + ' reconnecting');
      if (service.resumed) status.push(service.resumed.toLocaleString() + (service.resumed === 1 ? ' successful resume' : ' successful resumes'));
      if (service.queueDrops) status.push('UDP queue drops: ' + service.queueDrops.toLocaleString());
      text(row.stats, status.join(' · '));
      row.stats.hidden = !status.length;
      text(row.issue, service.error || '');
      row.issue.hidden = !service.error;
      row.input.disabled = service.enabled;
      row.button.classList.toggle('primary', !service.enabled);
      row.button.firstElementChild.className = service.enabled ? 'bi bi-stop' : 'bi bi-play';
      text(row.button.lastElementChild, service.enabled ? 'Stop listener' : 'Start listener');
      const target = service.name + ' on ' + service.serverName;
      row.input.setAttribute('aria-label', 'Local port for ' + target);
      row.button.setAttribute('aria-label', row.button.textContent + ' for ' + target);
      row.signature = signature;
    }
    for (const [key, row] of rows) if (!seen.has(key)) { row.form.remove(); rows.delete(key); }
    list.closest('.services-panel').hidden = !seen.size;
    const active = snapshot.services.filter(s => s.listening).length;
    text(document.querySelector('#service-summary'), active + ' of ' + seen.size + ' active');
    const empty = document.querySelector('#network-empty');
    text(empty, 'No network services are available from your connected servers.');
    if (empty.hidden !== (seen.size > 0)) empty.hidden = seen.size > 0;
    const warnings = (snapshot.servers ?? []).filter(s => s.error).map(s => s.serverName + ' · ' + s.error);
    const status = document.querySelector('#network-catalog-status');
    text(status, warnings.join('\n'));
    if (status.hidden !== !warnings.length) status.hidden = !warnings.length;
  }

  async function refresh() {
    if (!active || document.hidden || busy || request) return;
    const current = request = new AbortController();
    try {
      const next = await api('/network-services', 'GET', undefined, current.signal);
      if (request === current) render(next);
    } catch (error) {
      if (request === current) {
        const status = document.querySelector('#network-catalog-status');
        text(status, error.message);
        status.hidden = false;
      }
    } finally { if (request === current) request = null; }
  }
  function visibilityChanged() {
    clearInterval(timer);
    if (!active || document.hidden) { cancelRefresh(); return; }
    void refresh();
    timer = setInterval(refresh, 4000);
  }
  document.addEventListener('visibilitychange', visibilityChanged);
  return {show(visible) {
    if (visible === active) return;
    active = visible;
    visibilityChanged();
  }};
})();
