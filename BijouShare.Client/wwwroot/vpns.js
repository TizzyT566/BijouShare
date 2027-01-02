'use strict';

const vpnView = (() => {
  const rows = new Map();
  let active = false, suspended = false, busy = false, poll, pollError = false, timer, view;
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
    card.className = 'panel vpn-card';
    card.innerHTML = `<div class="vpn-heading">
      <div class="item"><span class="ui-tile violet"><span class="bi bi-shield" aria-hidden="true"></span></span>
        <div><h2></h2><p class="muted"></p></div></div>
      <code class="vpn-subnet"></code><span class="ui-badge"></span><button type="button"></button>
    </div>
    <div class="vpn-map" hidden>
      <div class="vpn-node"><span class="ui-tile blue"><span class="bi bi-monitor" aria-hidden="true"></span></span>
        <div><strong>This PC</strong><code></code></div></div>
      <div class="vpn-route"><span class="bi bi-lock" aria-hidden="true"></span></div>
      <div class="vpn-node"><span class="ui-tile mint"><span class="bi bi-network" aria-hidden="true"></span></span>
        <div><strong>Virtual router</strong><a target="_blank" rel="noopener noreferrer"></a></div></div>
    </div>
    <p class="network-service-state" role="status"></p>`;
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
      cancelPoll();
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
      const signature = JSON.stringify(vpn);
      if (row.signature === signature) { updateButton(row); continue; }
      row.signature = signature;
      row.card.querySelector('h2').textContent = vpn.name;
      row.card.querySelector('.muted').textContent = vpn.serverName + ' · ' + shortServerId(vpn.serverId);
      row.card.querySelector('.vpn-subnet').textContent = vpn.subnet + ' · Mask ' + vpn.mask;
      const available = vpn.joined && vpn.status === 'Connected';
      const badge = row.card.querySelector('.ui-badge');
      badge.textContent = vpn.status || (vpn.available ? 'Available' : 'Unavailable');
      badge.className = 'ui-badge ' + (vpn.error ? 'amber' : available ? 'mint' : 'gray');
      row.card.querySelector('.ui-tile').className = 'ui-tile ' + (available ? 'mint' : 'violet');
      const status = row.card.querySelector('.network-service-state');
      const text = vpn.error || [vpn.address && !vpn.gateway && 'Your IP ' + vpn.address,
        vpn.gameTransport === 'UDP' ? 'Encrypted UDP active' : vpn.gameTransport === 'TCP' ? 'Encrypted TCP' : '',
        vpn.remembered && 'Auto-join on'].filter(Boolean).join(' · ');
      if (status.textContent !== text) status.textContent = text;
      // The client computes this address from the approved subnet. Never use a server-provided URL.
      const gateway = available && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(vpn.gateway) ? vpn.gateway : null;
      const map = row.card.querySelector('.vpn-map');
      map.hidden = !gateway;
      map.querySelector('code').textContent = vpn.address || 'Assigning address…';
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
      status.hidden = !text;
      status.classList.toggle('problem', Boolean(vpn.error));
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

  // Catalog polling is independent of the view stream and its per-button grants.
  function cancelPoll() {
    poll?.abort();
    poll = null;
  }
  async function refresh() {
    if (!visible()) return;
    if (!view) void openView();
    if (poll || busy) return;
    const request = poll = new AbortController();
    try {
      const next = await api('/vpns', 'GET', undefined, request.signal);
      if (poll === request) {
        if (pollError) select('vpn-error').textContent = '';
        pollError = false;
        render(next);
      }
    } catch (error) {
      if (poll === request) { pollError = true; select('vpn-error').textContent = error.message; }
    } finally { if (poll === request) poll = null; }
  }
  function visibilityChanged() {
    cancelPoll();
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
