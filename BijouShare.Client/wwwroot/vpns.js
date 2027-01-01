'use strict';

const vpnView = (() => {
  const rows = new Map();
  let active = false, suspended = false, version = 0, busy = false, polling = false, pollError = false, timer, view;
  const select = id => document.getElementById(id);
  const visible = () => active && !document.hidden && !suspended;
  const scope = ({serverId, shareId, subnet}) => ({serverId, shareId, subnet});
  const eligible = row => visible() && row.onScreen && row.button.isConnected && row.vpn.available && !row.vpn.joined;

  // Neither a view ID nor a button token is persisted or put into the DOM.
  function revoke(path, body) {
    void apiFetch('/vpns/' + path, 'POST', body, {keepalive:true, signal:AbortSignal.timeout(5000)}).catch(() => {
      // A lost revocation must not leave a hidden token alive on a healthy stream.
      if (view?.id === body.viewId) closeView();
    });
  }

  function discard(row) {
    if (row.grant?.token) revoke('revoke-token', row.grant);
    row.grant = null;
  }

  function updateButton(row) {
    if (!eligible(row)) discard(row);
    else if (!busy && view?.id && !row.grant) void issue(row, view);
    row.button.disabled = busy || row.vpn.status === 'Leaving' || (!row.vpn.joined && !row.grant?.token);
  }

  async function issue(row, current) {
    const grant = row.grant = {viewId:current.id};
    try {
      const result = await api('/vpns/token', 'POST', {...grant, ...scope(row.vpn)}, AbortSignal.timeout(5000));
      if (!/^[a-f0-9]{64}$/.test(result.token)) throw new Error('Invalid response from the client service.');
      grant.token = result.token;
      if (row.grant !== grant || view !== current) {
        revoke('revoke-token', grant);
        return;
      }
      updateButton(row);
    } catch (error) {
      if (view !== current) return;
      // After a lost response the worker may have issued a token we cannot revoke.
      if (error.status !== 400) { closeView(); return; }
      if (row.grant !== grant) return;
      row.grant = null;
      pollError = true;
      select('vpn-error').textContent = error.message;
    }
  }

  const observer = new IntersectionObserver(entries => {
    for (const entry of entries) {
      const row = rows.get(entry.target.dataset.key);
      if (row?.button !== entry.target) continue;
      row.onScreen = entry.isIntersecting && entry.intersectionRatio >= 0.01;
      updateButton(row);
    }
  }, {threshold:0.01});

  function closeView() {
    const current = view;
    if (!current) return;
    view = null;
    clearInterval(current.timer);
    current.controller.abort();
    if (current.id) revoke('close-view', {viewId:current.id});
    for (const row of rows.values()) { row.grant = null; updateButton(row); }
  }

  // One streaming request per visible page. A broken stream or missed heartbeat
  // invalidates the whole page, including any tokens with responses in flight.
  async function openView() {
    const current = view = {controller:new AbortController()};
    const timeout = setTimeout(() => current.controller.abort(), 10000);
    try {
      const response = await apiFetch('/vpns/view', 'POST', {}, {signal:current.controller.signal});
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      let line = '';
      while (view === current) {
        const {value, done} = await reader.read();
        if (view !== current || done) return;
        if (current.id) continue;
        line += value;
        if (!line.includes('\n')) continue;
        const {viewId} = JSON.parse(line.split('\n', 1)[0]);
        if (!/^[a-f0-9]{64}$/.test(viewId)) throw new Error('Invalid VPN view.');
        clearTimeout(timeout);
        current.id = viewId;
        current.timer = setInterval(async () => {
          if (!visible() || current.pending) return;
          current.pending = true;
          try { await api('/vpns/heartbeat', 'POST', {viewId}, AbortSignal.timeout(5000)); }
          catch { if (view === current) closeView(); }
          finally { current.pending = false; }
        }, 5000);
        rows.forEach(updateButton);
      }
    } catch (error) {
      if (view === current) { pollError = true; select('vpn-error').textContent = 'Cannot prepare VPN joins. Retrying…'; }
    } finally {
      clearTimeout(timeout);
      if (view === current) closeView();
    }
  }

  function makeRow(key) {
    const card = document.createElement('article');
    card.className = 'network-service-row';
    card.innerHTML = '<div class="network-service-info"><h2></h2><p class="muted"></p><code></code>' +
      '<p class="network-service-state" role="status"></p>' +
      '<a hidden target="_blank" rel="noopener noreferrer"></a></div><button type="button"></button>';
    const row = {card, button:card.querySelector('button'), link:card.querySelector('a')};
    row.button.dataset.key = key;
    observer.observe(row.button);
    row.button.onclick = async event => {
      if (!event.isTrusted || busy || !visible() || row.button.disabled) return;
      const vpn = row.vpn;
      if (!vpn.joined && (!eligible(row) || !row.grant?.token)) return;
      const grant = row.grant;
      row.grant = null;
      busy = true;
      version++;
      pollError = false;
      select('vpn-error').textContent = '';
      rows.forEach(updateButton);
      try {
        const result = await api('/vpns', 'POST', {...scope(vpn), join:!vpn.joined, ...grant});
        if (visible()) render(result);
      } catch (error) {
        if (grant) revoke('revoke-token', grant);
        select('vpn-error').textContent = error.message;
      } finally { busy = false; rows.forEach(updateButton); }
    };
    return row;
  }

  function render(snapshot) {
    const list = select('vpn-list'), seen = new Set();
    for (const [index, vpn] of snapshot.vpns.entries()) {
      const key = vpn.serverId + '/' + vpn.shareId;
      seen.add(key);
      let row = rows.get(key);
      if (!row) { row = makeRow(key); rows.set(key, row); }
      if (row.vpn?.subnet !== vpn.subnet || row.vpn?.name !== vpn.name) discard(row);
      row.vpn = vpn;
      if (list.children[index] !== row.card) list.insertBefore(row.card, list.children[index] ?? null);
      row.card.querySelector('h2').textContent = vpn.name;
      row.card.querySelector('.muted').textContent = vpn.serverName + ' · ' + shortServerId(vpn.serverId);
      row.card.querySelector('code').textContent = vpn.subnet + ' · Mask ' + vpn.mask;
      const status = row.card.querySelector('.network-service-state');
      const text = vpn.error || [vpn.status || 'Not connected', vpn.address && 'Your IP ' + vpn.address,
        vpn.gameTransport === 'UDP' ? 'Encrypted UDP active' : vpn.gameTransport === 'TCP' ? 'Encrypted TCP' : '',
        vpn.remembered && 'Auto-join on'].filter(Boolean).join(' · ');
      if (status.textContent !== text) status.textContent = text;
      // The client computes this address from the approved subnet. Never use a server-provided URL.
      const gateway = vpn.joined && vpn.status === 'Connected' && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(vpn.gateway) ? vpn.gateway : null;
      if (gateway && row.gateway !== gateway) {
        row.link.href = 'http://' + gateway + '/';
        row.link.textContent = 'VPN status · ' + gateway;
        row.link.hidden = false;
      } else if (!gateway && row.gateway) {
        row.link.hidden = true;
        row.link.removeAttribute('href');
        row.link.textContent = '';
      }
      row.gateway = gateway;
      row.button.textContent = vpn.joined ? 'Leave' : 'Join';
      row.button.classList.toggle('primary', !vpn.joined);
      updateButton(row);
      row.button.setAttribute('aria-label', row.button.textContent + ' ' + vpn.name);
    }
    for (const [key, row] of rows) if (!seen.has(key)) {
      observer.unobserve(row.button);
      discard(row);
      row.card.remove();
      rows.delete(key);
    }
    select('vpn-empty').hidden = seen.size > 0;
    select('vpn-empty').textContent = 'No VPNs are available from your connected servers.';
    select('vpn-warning').textContent = snapshot.warnings.join('\n');
    select('vpn-warning').hidden = !snapshot.warnings.length;
  }

  async function refresh() {
    if (!visible()) return;
    if (!view) void openView();
    if (polling || busy) return;
    const request = version;
    polling = true;
    try {
      const next = await api('/vpns');
      if (active && version === request) {
        if (pollError) select('vpn-error').textContent = '';
        pollError = false;
        render(next);
      }
    } catch (error) {
      if (active && version === request) { pollError = true; select('vpn-error').textContent = error.message; }
    } finally { polling = false; }
  }
  function visibilityChanged() {
    version++;
    clearInterval(timer);
    if (!visible()) { closeView(); return; }
    void refresh();
    timer = setInterval(refresh, 2000);
  }
  document.addEventListener('visibilitychange', visibilityChanged);
  window.addEventListener('pagehide', () => { suspended = true; visibilityChanged(); });
  window.addEventListener('pageshow', () => { suspended = false; visibilityChanged(); });
  return {show(visible) {
    if (active === visible) return;
    active = visible;
    visibilityChanged();
  }};
})();
