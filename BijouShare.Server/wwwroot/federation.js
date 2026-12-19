'use strict';

function federationPage() {
  return heading('Federation', 'Link servers so one directory can be used for independent shares on multiple machines.') +
    '<div id="federation"><p class="muted">Loading server links…</p></div>';
}

function bindFederation() {
  const root = $('#federation');
  const cancel = new AbortController();
  const esc = escapeHtml;
  let current, busy = false, timer, lastSync;
  const checked = yes => yes ? ' checked' : '';
  const button = (action, text, id = '') => `<button type="button" data-link-action="${action}" data-link-id="${esc(id)}">${text}</button>`;
  const trust = value => `<label class="check"><input type="checkbox" name="trust"${checked(value)}>Give the parent’s Administrator group full control here</label>
    <p class="hint">Leave this off to assign your own rules. Explicit denies still apply.</p>`;

  function policyFields(policy = { groups: null, addresses: [], relay: true, mbps: 0 }) {
    const all = policy.groups == null;
    const address = (index, title) => `<div class="link-address">
      <label>${title}<input name="host${index}" placeholder="Hostname or IP" maxlength="253" value="${esc(policy.addresses[index]?.host)}" autocomplete="off"></label>
      <label>Port<input name="port${index}" type="number" min="1" max="65535" value="${esc(policy.addresses[index]?.port ?? 7443)}"></label></div>`;
    return `<fieldset class="memberships"><legend>Directory access</legend>
      <label class="check"><input name="all" type="checkbox"${checked(all)}>All groups and devices, including future ones</label>
      <div class="check-grid"${all ? ' hidden' : ''}>${state.groups.filter(g => !g.inherited).map(g =>
        `<label class="check"><input name="group" type="checkbox" value="${esc(g.id)}"${checked(policy.groups?.includes(g.id))}>${esc(g.name)}</label>`).join('')}</div>
      <p class="hint">Only approved, enabled devices are sent. The child sets its own share permissions.</p></fieldset>
      ${address(0, 'Child LAN address')}${address(1, 'Child public address')}
      <p class="hint">Clients try these addresses in order. Leave both blank for relay only.</p>
      <label class="check"><input type="checkbox" name="relay"${checked(policy.relay)}>Allow encrypted relay through this server</label>
      <label>Relay limit in Mbps (0 for unlimited)<input name="mbps" type="number" min="0" max="100000" value="${esc(policy.mbps)}" required></label>`;
  }

  function policyFrom(fields) {
    const groups = fields.has('all') ? null : fields.getAll('group');
    if (groups?.length === 0) throw new Error('Choose at least one group, or select all groups.');
    const addresses = [0, 1].map(i => ({ host: fields.get('host' + i).trim(), port: Number(fields.get('port' + i)) })).filter(a => a.host);
    const relay = fields.has('relay');
    if (!relay && !addresses.length) throw new Error('Specify a child address or allow relay connections.');
    return { groups, addresses, relay, mbps: Number(fields.get('mbps')) };
  }

  function childCard(c) {
    const action = (a, title) => button(a, title, c.linkId);
    return `<section class="panel"><div class="panel-title"><h2>${icon('server')}${esc(c.name)}</h2>
      <span class="pill" data-presence="${esc(c.linkId)}"></span></div>
      <div class="panel-body"><p class="server-id mono">${esc(c.id)}</p>
      <p class="hint" data-stats="${esc(c.linkId)}"></p>
      <div class="link-actions">${c.pending ? action('approve','Approve') : c.suspended ? action('resume','Resume') : action('suspend','Suspend')}
        ${action('revoke', c.pending ? 'Reject' : 'Revoke link')}</div>
      <details><summary>Directory and routing</summary>
      <form data-link-form="policy" data-link-id="${esc(c.linkId)}">${policyFields(c.policy)}<button class="primary">Save policy</button></form>
      </details></div></section>`;
  }

  function show(data) {
    current = data;
    const parent = data.parent;
    const join = `<section class="panel"><div class="panel-title"><h2>${icon('network')}Connect to a parent</h2></div>
      <form data-link-form="parent" class="password-form">
      <label>Server invitation<input name="link" placeholder="wad://parent:7443/fingerprint#server.…" required maxlength="1500" autocomplete="off" spellcheck="false"></label>
      <p class="hint">Adopt the parent’s devices and groups. Assign share access here in Groups. Memberships persist offline and update when the parent reconnects.</p>
      ${trust(false)}<button class="primary">Connect parent</button></form></section>`;
    const invite = `<section class="panel"><div class="panel-title"><h2>${icon('key')}Invite a child server</h2></div>
      <form data-link-form="invite" class="password-form">
      <label>Invitation name<input name="label" placeholder="Child server or location" maxlength="100" required></label>
      <label>This server’s address for pairing<input name="parentHost" placeholder="LAN hostname or public address" value="${esc(isLoopbackAddress(connectionHost) ? '' : connectionHost)}" maxlength="253" required></label>
      <label>Expires in minutes<input name="minutes" type="number" min="1" max="10080" value="30" required></label>
      <label class="check"><input type="checkbox" name="approval" checked>Require approval after pairing</label>
      ${policyFields()}<button class="primary">Create single-use invitation</button></form></section>`;
    const list = data.invitations.map(i => `<div class="panel-title"><span>${esc(i.name)} <small>· ${new Date(i.expiresUtc) < new Date() ? 'Expired' : 'Expires ' + esc(new Date(i.expiresUtc).toLocaleString())}</small></span>${button('cancel', 'Remove', i.id)}</div>`).join('');
    root.innerHTML = `<div id="server-invite-result" class="panel panel-body" hidden>
      <label>Copy this private invitation to the child’s Federation page<input id="server-invite-text" readonly></label>
      <div class="link-actions">${button('copy','Copy invitation')}${button('clear','Dismiss')}</div></div>
      <div id="server-links" class="settings-grid"></div>`;
    const grid = root.querySelector('#server-links');
    if (parent) {
      grid.innerHTML = `<section class="panel"><div class="panel-title"><h2>Parent server</h2>
        <span class="pill" id="parent-status"></span></div><div class="panel-body"><h3 id="parent-name"></h3>
        <p class="mono server-id">${esc(parent.id)}</p><p class="hint" id="parent-stats"></p>
        <form data-link-form="trust" data-link-id="${esc(parent.linkId)}">${trust(parent.trustAdministrators)}
          <div class="link-actions"><button class="primary">Save trust settings</button>${button('disconnect','Disconnect parent',parent.linkId)}</div></form></div></section>
        <section class="panel"><div class="panel-title"><h2>Local access</h2></div><div class="panel-body">
          <p>Set rules on inherited groups in <a href="#groups">Groups</a>. Assign additional local groups or block a device in <a href="#devices">Devices</a>.</p>
          <p class="hint">Direct access does not expire during an outage. A confirmed block or membership removal withdraws inherited rights. Local grants stay in place.</p></div></section>`;
    } else {
      grid.innerHTML = (list || data.children.length ? '' : join) + invite +
        (list ? `<section class="panel"><div class="panel-title"><h2>Unused invitations</h2></div>${list}</section>` : '') +
        '<div id="child-links"></div>';
      root.querySelector('#child-links').innerHTML = data.children.map(childCard).join('');
    }
    stats(data);
  }

  function stats(data) {
    const p = data.parent;
    if (p && $('#parent-status')) {
      $('#parent-status').textContent = p.connection.status;
      $('#parent-name').textContent = (p.connection.name || p.address.host) + ' · ' + p.address.host + ':' + p.address.port;
      $('#parent-stats').textContent = `${data.devices} adopted devices · ${data.groups} groups` +
        (p.connection.latencyMs == null ? '' : ` · ${p.connection.latencyMs} ms`) +
        (p.connection.lastSync ? ' · Last sync ' + new Date(p.connection.lastSync).toLocaleString() : '');
    }
    for (const c of data.children) {
      const tag = root.querySelector(`[data-presence="${c.linkId}"]`);
      if (!tag) continue;
      tag.textContent = c.pending ? 'Awaiting approval' : c.suspended ? 'Suspended' : c.connection.online ? 'Online' : 'Offline';
      root.querySelector(`[data-stats="${c.linkId}"]`).textContent =
        `${c.connection.visible} devices with shares · ${c.connection.relays} relays · ${(c.connection.bytes / 1048576).toFixed(1)} MiB relayed`;
    }
  }

  async function refresh(full) {
    const data = await api('/federation','GET',undefined,cancel.signal);
    if (!root.isConnected || cancel.signal.aborted) return;
    const stamp = data.parent ? [data.parent.linkId, data.parent.connection.lastSync, data.parent.connection.status].join('/') : '';
    if (lastSync !== stamp && (data.parent || lastSync)) {
      const updated = await api('/state', 'GET', undefined, cancel.signal);
      if (!root.isConnected || cancel.signal.aborted) return;
      state = updated;
    }
    lastSync = stamp;
    if (full || !current || current.parent?.linkId !== data.parent?.linkId) show(data);
    else {
      const container = root.querySelector('#child-links');
      if (container) {
        for (const c of data.children) {
          if (!root.querySelector(`[data-presence="${c.linkId}"]`))
            container.insertAdjacentHTML('afterbegin', childCard(c));
        }
        if (data.children.length) root.querySelector('[data-link-form="parent"]')?.closest('.panel').remove();
      }
      stats(data);
    }
  }

  async function change(path, method, body, host) {
    if (busy) return;
    busy = true;
    root.inert = true;
    try {
      const result = await api('/federation' + path, method, body);
      if (!root.isConnected) return;
      await refresh(true);
      if (host && root.isConnected) {
        $('#server-invite-result').hidden = false;
        $('#server-invite-text').value = connectionUri(host, result.code);
        $('#server-invite-result').scrollIntoView({block: 'nearest'});
      } else toast('Federation updated.');
    } catch (e) { if (root.isConnected) toast(e.message); }
    finally { busy = false; root.inert = false; }
  }

  root.addEventListener('change', e => {
    if (e.target.name === 'all') e.target.form.querySelector('.check-grid').hidden = e.target.checked;
  });
  root.addEventListener('submit', e => {
    e.preventDefault();
    const form = e.target, f = new FormData(form), id = form.dataset.linkId;
    const trustAdministrators = f.has('trust');
    try {
      switch (form.dataset.linkForm) {
        case 'invite':
          const host = f.get('parentHost').trim();
          connectionUri(host);
          return change('/invitations','POST',{name: f.get('label').trim(), minutes: Number(f.get('minutes')), approval: f.has('approval'), policy: policyFrom(f)},host);
        case 'parent': return change('/parent','POST',{link: f.get('link').trim(), trustAdministrators});
        case 'trust': return change('/parent/' + id,'PUT',{trustAdministrators});
        case 'policy': return change('/children/' + id,'PUT',{action:'policy', policy: policyFrom(f)});
      }
    } catch (error) { toast(error.message); }
  });
  root.addEventListener('click', e => {
    const target = e.target.closest('[data-link-action]');
    if (!target) return;
    const {linkAction: action, linkId: id} = target.dataset;
    if (action === 'copy') return copyField('#server-invite-text','Invitation');
    if (action === 'clear') { $('#server-invite-text').value = ''; $('#server-invite-result').hidden = true; return; }
    if (action === 'cancel') return change('/invitations/' + id,'DELETE');
    if (action === 'disconnect') {
      if (confirm('Disconnect this parent and withdraw inherited access? Independent local grants will remain.')) return change('/parent/' + id,'DELETE');
      return;
    }
    if (action === 'revoke' && !confirm('Revoke this link? Pairing again will require a new invitation.')) return;
    return change('/children/' + id,'PUT',{action});
  });

  async function poll() {
    try { if (!busy && !document.hidden) await refresh(!current); }
    catch (error) { if (!current && root.isConnected) root.textContent = error.message; }
    finally { if (!cancel.signal.aborted) timer = setTimeout(poll, 3000); }
  }
  poll();
  return () => { cancel.abort(); clearTimeout(timer); };
}
