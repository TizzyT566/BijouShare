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
    form.innerHTML = '<div class="network-service-info"><h2></h2><p class="muted"></p>' +
      '<div class="network-service-state"><span></span><button type="button" class="listener-address" hidden></button></div>' +
      '<p class="listener-stats muted" hidden></p><p class="listener-issue" hidden></p></div>' +
      '<label>Local port<input type="text" inputmode="numeric" maxlength="5" autocomplete="off" required></label>' +
      '<button type="submit"></button>';
    const row = {form, input:form.querySelector('input'), button:form.querySelector('button[type=submit]'),
      name:form.querySelector('h2'), description:form.querySelector('.muted'), state:form.querySelector('.network-service-state span'),
      address:form.querySelector('.listener-address'), stats:form.querySelector('.listener-stats'), issue:form.querySelector('.listener-issue')};
    row.address.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(row.address.textContent); toast('Local address copied.'); }
      catch {
        const range = document.createRange();
        range.selectNodeContents(row.address);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        toast('Local address selected. Press Ctrl+C to copy it.');
      }
    });
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (busy) return;
      const service = row.service;
      const value = row.input.value.trim();
      if (!service.enabled && (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 65535)) {
        row.input.focus();
        showError('Enter a whole port number from 1 through 65535.');
        return;
      }
      busy = true;
      cancelRefresh();
      form.setAttribute('aria-busy', 'true');
      row.button.disabled = true;
      row.input.disabled = true;
      try {
        render(await api('/network-services', 'POST', {serverId:service.serverId, shareId:service.shareId,
          enabled:!service.enabled, localPort:service.enabled ? service.localPort : Number(value)}));
      } catch (error) { showError(error.message); }
      finally {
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
      if (!row.service || service.enabled || row.service.enabled)
        row.input.value = service.localPort ?? service.suggestedPort ?? '';
      row.service = service;
      text(row.name, service.name);
      const access = [service.send && 'Send', service.receive && 'Receive'].filter(Boolean).join(' + ');
      text(row.description, [service.serverName, service.protocol === 'Both' ? 'TCP + UDP' : service.protocol, access].filter(Boolean).join(' · '));
      text(row.state, service.listening ? 'Listening on' : service.enabled ? 'Waiting to reconnect' : 'Stopped');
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
      text(row.button, service.enabled ? 'Stop listener' : 'Start listener');
      const target = service.name + ' on ' + service.serverName;
      row.input.setAttribute('aria-label', 'Local port for ' + target);
      row.button.setAttribute('aria-label', row.button.textContent + ' for ' + target);
      row.signature = signature;
    }
    for (const [key, row] of rows) if (!seen.has(key)) { row.form.remove(); rows.delete(key); }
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
