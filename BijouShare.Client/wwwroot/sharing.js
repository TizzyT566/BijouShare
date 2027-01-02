'use strict';

const sharingView = (() => {
  const q = id => document.getElementById(id);
  const kind = q('publish-kind'), servers = q('publish-server'), queue = q('publish-queue');
  const target = q('drop-target'), files = q('drop-files'), folder = q('drop-folder');
  const enabled = q('drop-enable'), policy = q('drop-policy');
  const send = q('drop-upload').querySelector('[type=submit]');
  const uploadError = q('drop-upload').querySelector('.error');
  const selection = q('drop-selection'), meter = q('drop-progress');
  let active, timer, data, pending, sending, printerRequest, dirty = false, operation = false;
  const signatures = new WeakMap();

  function issue(id, message) {
    const element = q(id);
    if (element.textContent !== message) element.textContent = message;
    element.hidden = !message;
  }

  function collection(id, items, empty, add) {
    const box = q(id);
    const sig = JSON.stringify(items);
    if (signatures.get(box) === sig) return;
    box.replaceChildren();
    if (!items.length && empty) text(box, 'p', empty, 'peer-empty');
    items.forEach(item => add(box, item));
    signatures.set(box, sig);
  }

  function text(parent, tag, value, style) {
    const node = document.createElement(tag);
    node.textContent = value;
    if (style) node.className = style;
    parent.append(node);
    return node;
  }

  function row(box, name, source, fingerprint, icon = 'file', color = 'blue') {
    const line = text(box, 'div', '', 'peer-row');
    const tile = text(line, 'span', '', 'ui-tile ' + color);
    tile.setAttribute('aria-hidden', 'true');
    text(tile, 'span', '', 'bi bi-' + icon);
    const detail = text(line, 'div', '', 'peer-info');
    text(detail, 'strong', name);
    text(detail, 'div', source, 'muted');
    if (fingerprint) text(detail, 'code', fingerprint, 'peer-id');
    return text(line, 'div', '', 'peer-actions');
  }

  function action(box, name, click, primary) {
    const button = text(box, 'button', name, primary ? 'primary' : 'quiet');
    button.type = 'button';
    button.addEventListener('click', () => click(button));
  }

  function options(select, entries, hint) {
    const prev = select.value;
    const sig = JSON.stringify([entries, hint]);
    if (signatures.get(select) === sig) return;
    signatures.set(select, sig);
    select.replaceChildren(new Option(hint, ''), ...entries.map(([id, label]) => new Option(label, id)));
    select.disabled = !entries.length;
    if (entries.some(([id]) => id === prev)) select.value = prev;
    else if (select === servers && entries.length === 1) select.value = entries[0][0];
  }

  function format(bytes) {
    let i = 0;
    while (bytes >= 1024 && i < 4) { i++; bytes /= 1024; }
    return bytes.toLocaleString(undefined, { maximumFractionDigits:2 }) + ' ' + ['B','KiB','MiB','GiB','TiB'][i];
  }

  function syncRecipient() {
    const recipient = data?.peers.find(p => p.id === target.value);
    const peer = recipient?.peer;
    const context = peer ? [peer.name, recipient.serverName, peer.dropName].filter(Boolean).join(' · ') : '';
    q('drop-recipient').hidden = !peer;
    if (q('drop-target-info').textContent !== context) q('drop-target-info').textContent = context;
    const fingerprint = peer?.fingerprint || '';
    if (q('drop-fingerprint').textContent !== fingerprint) q('drop-fingerprint').textContent = fingerprint;
    send.disabled = Boolean(sending) || !peer || !files.files.length;
  }

  function syncSelection() {
    const list = [...files.files];
    selection.parentElement.hidden = !list.length;
    const details = q('drop-file-details');
    details.hidden = list.length < 2;
    q('drop-file-list').replaceChildren();
    if (details.open && !details.hidden) describeSelection();
    selection.textContent = list.length === 1 ? list[0].name + ' · ' + format(list[0].size) :
      list.length + ' files · ' + format(list.reduce((sum, file) => sum + file.size, 0));
    syncRecipient();
  }

  function describeSelection() {
    const list = q('drop-file-list');
    if (list.childElementCount) return;
    const fragment = document.createDocumentFragment();
    for (const file of files.files) {
      const entry = text(fragment, 'li', '');
      text(entry, 'bdi', file.name);
      text(entry, 'span', format(file.size), 'muted');
    }
    list.append(fragment);
  }
  q('drop-file-details').addEventListener('toggle', event => {
    if (event.currentTarget.open) describeSelection();
  });

  function showCount(count) {
    q('drop-review').hidden = !count || active === 'data-drop';
    if (q('drop-count').textContent === String(count)) return;
    q('drop-count').textContent = count;
    q('drop-count').hidden = !count;
    q('drop-review').querySelector('strong').textContent = count === 1 ? 'One Data Drop file is waiting' : count + ' Data Drop files are waiting';
  }

  function publicationStatus(reports) {
    for (const label of q('publish-list').querySelectorAll('[data-publication]')) {
      const problem = reports ? reports[label.dataset.publication] : 'Status unavailable';
      const message = problem === null ? 'Published' : problem || 'Waiting for the server…';
      if (label.textContent === message) continue;
      label.className = 'status ui-badge ' + (problem === null ? 'connected mint' : 'waiting amber');
      label.textContent = message;
    }
  }

  function draw(value) {
    data = value;
    const { options:settings, incoming, peers } = value;
    const count = incoming.length;
    showCount(count);
    if (active !== 'publishing' && active !== 'data-drop') return;
    const serverName = id => {
      const name = value.servers.find(s => s.id === id)?.name;
      if (!name) return id.slice(0, 12);
      return value.servers.some(s => s.id !== id && s.name === name) ? name + ' · ' + id.slice(0, 8) : name;
    };
    if (active === 'publishing') {
      options(servers, value.servers.map(s => [s.id, s.name + ' · ' + s.id.slice(0,12)]),
        value.servers.length ? 'Select a server' : 'Connect a server first');
      q('publish-form').querySelector('[type=submit]').disabled = !value.servers.length;
      issue('publish-status', '');
      const total = settings.publications.length;
      q('publication-count').textContent = total + (total === 1 ? ' item' : ' items');
      issue('publish-background', !settings.publications.length ? '' : value.backgroundPublishing
        ? 'Background publishing is active. Keep this PC awake and online to share while signed out.'
        : value.backgroundStarting ? 'Starting background publishing…'
        : 'Sharing only while signed in. Check the installed client service and Windows batch logon permissions.');
      collection('publish-list', settings.publications.map(p => ({...p,server:serverName(p.serverId)})), 'Nothing is shared from this PC.', (box, p) => {
        const protocol = { 1:'TCP', 2:'UDP', 3:'TCP + UDP', Tcp:'TCP', Udp:'UDP', Both:'TCP + UDP' };
        const details = p.kind === 'Network' ? protocol[p.protocol] + ' · ' + p.source + ' · port ' + p.port :
          (p.kind === 'Printer' ? 'Printer' : 'Read-only') + ' · ' + p.source;
        const actions = row(box, p.name, p.server + ' · ' + details, null,
          p.kind === 'Network' ? 'network' : p.kind === 'Printer' ? 'printer' : 'folder',
          p.kind === 'Network' ? 'violet' : p.kind === 'Printer' ? 'amber' : 'blue');
        const state = text(actions, 'span', '');
        state.dataset.publication = p.id;
        state.setAttribute('role', 'status');
        action(actions, 'Stop sharing', button => {
          if (confirm('Stop sharing “' + p.name + '” with ' + p.server + '? Active connections to this item will close.'))
            void change(button, 'remove', {id:p.id}, 'Stopped sharing.');
        });
      });
      publicationStatus(value.publicationStatus);
      return;
    }

    if (!dirty) {
      enabled.checked = settings.receiving;
      folder.value = settings.destination || value.downloads;
      policy.value = settings.acceptAll ? 'all' : 'ask';
      q('drop-all-warning').hidden = !settings.acceptAll;
      q('drop-settings').querySelector('button').disabled = false;
    }
    const notices = value.servers.filter(s => s.error).map(s => s.name + ' · ' + s.error);
    if (value.receiving) notices.unshift('Receiving ' + value.receiving + (value.receiving === 1 ? ' file…' : ' files…'));
    issue('drop-status', notices.join(' '));
    q('recipient-count').textContent = peers.length + ' available';
    q('recipient-count').hidden = !peers.length;
    if (!sending) {
      options(target, peers.map(p => [p.id, p.peer.name + ' · ' + p.peer.fingerprint.slice(0,10) + ' · ' + p.serverName + ' / ' + p.peer.dropName]),
        peers.length ? 'Select a receiving device' : 'No devices available to receive files');
      syncRecipient();
    }
    q('drop-incoming').hidden = !count;
    const grouped = new Map();
    for (const {serverId, serverName, offer} of incoming) {
      const key = [serverId, offer.sender.dropId, offer.sender.fingerprint].join('/');
      if (!grouped.has(key)) grouped.set(key, {serverId, serverName, offers:[]});
      grouped.get(key).offers.push(offer);
    }
    collection('drop-offers', [...grouped.values()], '', (box, {serverId, serverName, offers}) => {
      const sender = offers[0].sender;
      const source = sender.name + ' · ' + serverName + ' / ' + sender.dropName;
      function buttons(parent, selected) {
        // Approve only the displayed offers from this sender. New arrivals
        // and other fingerprints always require their own decision.
        const respond = (btn, accept) => change(btn, 'respond', selected.map(offer => ({serverId, offer, accept})),
          accept ? (selected.length === 1 ? 'Receiving file…' : 'Receiving files…') : 'Declined.');
        const suffix = selected.length === 1 ? '' : ' ' + selected.length;
        action(parent, 'Decline' + suffix, btn => respond(btn, false));
        action(parent, 'Accept' + suffix, btn => respond(btn, true), true);
      }
      if (offers.length > 1)
        buttons(row(box, offers.length + ' files · ' + format(offers.reduce((n,o) => n + o.size, 0)), source, sender.fingerprint, 'drop', 'amber'), offers);
      for (const offer of offers) {
        const single = offers.length === 1;
        const details = single ? format(offer.size) + ' · ' + source : format(offer.size);
        buttons(row(box, offer.fileName, details, single ? sender.fingerprint : null), [offer]);
      }
    });
    q('drop-trust-hint').textContent = settings.acceptAll
      ? 'All devices are allowed. This list takes effect when you switch back to asking before accepting.'
      : 'Trust a fingerprint to accept files automatically from that device on its server.';
    const known = new Map();
    for (const {serverId, peer} of [...peers, ...incoming.map(i => ({serverId:i.serverId,peer:i.offer.sender}))]) {
      known.set(serverId + peer.fingerprint, {serverId, fingerprint:peer.fingerprint, name:peer.name});
    }
    for (const p of settings.trusted) known.set(p.serverId + p.fingerprint, {...p, trusted:true});
    collection('drop-trust', [...known.values()].map(p => ({...p,server:serverName(p.serverId)})),
      'A device appears here when it can receive files or sends you a request.', (box,p) => {
        action(row(box, p.name, p.server, p.fingerprint, 'devices', p.trusted ? 'mint' : 'violet'), p.trusted ? 'Remove trust' : 'Trust device', btn => {
          if (p.trusted || confirm('Automatically accept pending and future files from ' + p.name + ' on ' + p.server + '?\n\n' + p.fingerprint))
            void change(btn, 'trust', {serverId:p.serverId,fingerprint:p.fingerprint,trusted:!p.trusted},
              p.trusted ? 'Device removed from the trusted list.' : 'Trusted device saved.');
        });
      });
    q('drop-history').hidden = !value.recent.length;
    collection('drop-recent', value.recent, '', (box, message) => text(box, 'p', message));
  }

  async function change(button, path, body, message) {
    if (operation) { toast('Wait for the current sharing change to finish.'); return; }
    const error = button.closest('.peer-panel').querySelector('.error');
    const form = button.form;
    setSaving(form, true);
    operation = true;
    pending?.abort();
    button.disabled = true;
    q('drop-offers').inert = true;
    error.textContent = '';
    try {
      let value;
      if (path === 'respond') {
        let failed = 0;
        for (const decision of body) {
          try { value = await api('/sharing/respond', 'POST', decision); }
          catch { failed++; }
        }
        if (failed) {
          error.textContent = 'Could not update ' + failed + (failed === 1 ? ' request.' : ' requests.') +
            ' Refresh to see which files are still available.';
          if (!value) return;
          message = 'Updated ' + (body.length - failed) + ' of ' + body.length + ' requests.';
        }
      } else value = await api('/sharing/' + path, 'POST', body);
      if (path === 'settings') dirty = false;
      if (path === 'publish') {
        q('publish-name').value = q('publish-path').value = q('publish-host').value = q('publish-port').value = '';
      }
      draw(value);
      toast(message);
    } catch (e) {
      error.textContent = e.message;
      if (error.closest('[hidden]')) toast(e.message);
    } finally {
      operation = false;
      setSaving(form, false);
      button.disabled = path === 'publish' && !data?.servers.length;
      q('drop-offers').inert = false;
    }
  }

  async function refresh() {
    if (pending || document.hidden || operation || !active) return;
    const check = pending = new AbortController();
    const summary = active !== 'publishing' && active !== 'data-drop';
    try {
      const result = await api(summary ? '/sharing/pending' : '/sharing', 'GET', undefined, check.signal);
      if (check.signal.aborted) return;
      if (summary) showCount(result.count);
      else draw(result);
    } catch (e) {
      if (!check.signal.aborted) {
        if (active === 'publishing') {
          issue('publish-status', e.message);
          issue('publish-background', '');
          publicationStatus(null);
        }
        if (active === 'data-drop') issue('drop-status', e.message);
      }
    } finally { if (pending === check) pending = null; }
  }

  function show(id) {
    if (active === id) return;
    active = id;
    clearInterval(timer);
    pending?.abort();
    pending = null;
    if (!id) { data = null; showCount(0); return; }
    if (id === 'data-drop') q('drop-review').hidden = true;
    if (data && (id === 'publishing' || id === 'data-drop')) draw(data);
    void refresh();
    timer = setInterval(refresh, 4000);
  }

  kind.addEventListener('change', async () => {
    q('publish-file').hidden = q('publish-path').disabled = kind.value !== 'File';
    q('publish-network').hidden = q('publish-host').disabled = q('publish-port').disabled = kind.value !== 'Network';
    q('publish-printer').hidden = queue.disabled = kind.value !== 'Printer';
    printerRequest?.abort();
    printerRequest = null;
    const error = q('publish-form').querySelector('.error');
    error.textContent = '';
    if (kind.value === 'Printer') {
      const request = printerRequest = new AbortController();
      queue.replaceChildren(new Option('Looking for printers…',''));
      try {
        const list = await api('/sharing/printers', 'GET', undefined, request.signal);
        if (request !== printerRequest) return;
        queue.replaceChildren(new Option(list.length ? 'Select a printer' : 'No supported printers found',''),
          ...list.map(value => new Option(value, value)));
      } catch (e) {
        if (request !== printerRequest) return;
        queue.replaceChildren(new Option('No printers available',''));
        error.textContent = e.message;
      } finally { if (request === printerRequest) printerRequest = null; }
    }
  });
  q('publish-form').addEventListener('submit', event => {
    event.preventDefault();
    const source = kind.value === 'File' ? q('publish-path').value : kind.value === 'Network' ? q('publish-host').value : queue.value;
    const payload = {serverId:servers.value, name:q('publish-name').value, kind:kind.value, source};
    if (kind.value === 'Network') Object.assign(payload, {protocol:q('publish-protocol').value, port:Number(q('publish-port').value)});
    void change(event.submitter, 'publish', payload, 'Saved for publishing.');
  });
  q('drop-review-button').addEventListener('click', () => selectView('data-drop'));
  q('drop-settings').addEventListener('input', () => {
    dirty = true;
    q('drop-all-warning').hidden = policy.value !== 'all';
  });
  q('drop-settings').addEventListener('submit', event => {
    event.preventDefault();
    void change(event.submitter, 'settings', {destination:folder.value, receiving:enabled.checked, acceptAll:policy.value === 'all'},
      enabled.checked ? 'Receiving enabled.' : 'Receiving disabled.');
  });
  target.addEventListener('change', syncRecipient);
  files.addEventListener('change', () => {
    q('drop-sending').textContent = '';
    uploadError.textContent = '';
    syncSelection();
  });
  q('drop-clear').addEventListener('click', () => {
    files.value = '';
    uploadError.textContent = '';
    syncSelection();
    files.focus();
  });
  q('drop-cancel').addEventListener('click', () => sending?.abort());
  q('drop-upload').addEventListener('submit', async event => {
    event.preventDefault();
    if (sending || !target.value || !files.files.length) return;
    const batch = sending = new AbortController();
    const list = [...files.files], confirmed = new Set();
    const selected = target.value, failures = [], progress = q('drop-sending');
    let next = 0;
    q('drop-cancel').hidden = false;
    q('drop-clear').hidden = true;
    meter.max = list.length;
    meter.hidden = false;
    target.disabled = files.disabled = send.disabled = true;
    uploadError.textContent = '';
    function report() {
      meter.value = confirmed.size + failures.length;
      progress.textContent = confirmed.size + ' of ' + list.length + ' delivered' +
        (next > meter.value ? ' · ' + (next - meter.value) + ' pending' : '') +
        (next < list.length ? ' · ' + (list.length - next) + ' queued' : '') +
        (failures.length ? ' · ' + failures.length + ' unsuccessful' : '');
    }
    // Keep room for console requests while the recipient reviews a batch.
    async function worker() {
      while (!batch.signal.aborted && next < list.length) {
        const index = next++, file = list[index];
        report();
        try {
          const query = new URLSearchParams({target:selected, name:file.name});
          const response = await fetch('/api/sharing/send?' + query, {method:'POST', body:file,
            credentials:'same-origin', signal:batch.signal, headers:{'Content-Type':'application/octet-stream',
              'X-CSRF-TOKEN':csrf, Authorization:'Bearer ' + (sessionStorage.getItem(accessKey) || '')}});
          if (response.ok) confirmed.add(index);
          else failures.push(file.name + ' — ' + ((await response.json().catch(() => ({}))).error || 'Delivery failed.'));
        } catch {
          if (!batch.signal.aborted) failures.push(file.name + ' — could not read the file or confirm delivery.');
        }
        report();
      }
    }
    try {
      await Promise.all(Array.from({length:Math.min(3, list.length)}, worker));
      if (confirmed.size === list.length) {
        files.value = '';
      } else {
        // Never offer already confirmed files for a second send. An interrupted
        // confirmation may still mean the recipient has a copy.
        let retained = true;
        if (confirmed.size) {
          try {
            const retry = new DataTransfer();
            list.forEach((file, i) => { if (!confirmed.has(i)) retry.items.add(file); });
            files.files = retry.files;
            retained = files.files.length === list.length - confirmed.size;
          } catch { retained = false; }
          if (!retained) files.value = '';
        }
        const summary = (batch.signal.aborted ? 'Transfer canceled. ' : '') +
          (list.length === 1 ? 'File delivery not confirmed.' : confirmed.size + ' of ' + list.length + ' files delivered.');
        const retry = retained ? 'Unconfirmed files remain selected. Check with the recipient before resending.'
          : 'Check with the recipient and select only missing files before resending.';
        uploadError.textContent = [summary, retry, ...failures].join('\n');
      }
    } finally {
      progress.textContent = confirmed.size === list.length ?
        (list.length === 1 ? 'File delivered.' : list.length + ' files delivered.') : '';
      if (active !== 'data-drop') toast(progress.textContent || 'Review unconfirmed files in Data Drop.');
      meter.hidden = true;
      files.disabled = false;
      target.disabled = !data?.peers.length;
      q('drop-clear').hidden = false;
      q('drop-cancel').hidden = true;
      sending = null;
      if (data) draw(data);
      syncSelection();
      void refresh();
    }
  });
  document.addEventListener('visibilitychange', refresh);
  return {show};
})();
