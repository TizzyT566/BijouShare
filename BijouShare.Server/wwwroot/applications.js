'use strict';

function applicationsPage() {
  return heading('Applications', 'Monitor local server applications and choose what happens when they exit.',
    `<button id="add-application" type="button" class="primary" disabled>${icon('plus')}Add application</button>`) +
    `<div id="applications"><p class="callout">Applications run as <b>${escapeHtml(state.storageAccount || 'the server account')}</b>.
       Windows services run outside your desktop session. Choose applications that can run without a visible window.</p>
     <div id="application-list" aria-busy="true">Loading applications…</div>
     <div id="application-error" class="error" role="alert"></div></div>`;
}

function bindApplications() {
  const list = $('#application-list'), add = $('#add-application'), error = $('#application-error');
  const cancel = new AbortController(), esc = escapeHtml;
  const policies = { startup: 'Wait for server restart', stop: 'Stay stopped', failure: 'Relaunch on failure', always: 'Always relaunch' };
  const emptyId = '00000000-0000-0000-0000-000000000000';
  let rows = [], editing = false, busy = false, sequence = 0, timer;
  const time = value => esc(new Date(value).toLocaleString());
  const options = (choices, current) => Object.entries(choices).map(([id, label]) =>
    `<option value="${esc(id)}"${current === id ? ' selected' : ''}>${esc(label)}</option>`).join('');
  const button = (action, label, style = '') =>
    `<button type="button" data-application="${action}" class="${style}">${esc(label)}</button>`;

  function card(row) {
    const {plan, processId, started, exitCode, exited, retryAt, restarts, duplicates, duplicatesStopped} = row;
    const app = plan.settings;
    const status = processId ? 'Running' : retryAt ? 'Retry scheduled' : row.error ? 'Blocked' :
      ({run: 'Starting', startup: 'Next server start', timed: 'Paused', dependency: 'Waiting', stopped: 'Stopped'})[plan.mode];
    const other = rows.find(item => item.plan.id === plan.waitFor);
    const timing = retryAt ? 'Retry after ' + time(retryAt) : plan.until ? 'Resume after ' + time(plan.until) :
      other ? 'Resume when ' + esc(other.plan.settings.name) + ' starts' :
      processId ? 'PID ' + processId + ' · Started ' + time(started) : '';
    return `<section class="panel" data-application-id="${plan.id}">
      <div class="panel-title"><h2>${tile('terminal', processId ? 'blue' : 'gray')}${esc(app.name)}</h2>${badge(status, processId ? 'mint' : row.error ? 'red' : 'amber')}</div>
      <div class="panel-body">
        <div class="mono">${esc(app.executable)}</div>
        <p class="hint">${esc(policies[app.exitPolicy])} · ${app.enforceSingle ? 'Stop duplicate instances' : 'Report duplicates'}
          · ${restarts} automatic restart${restarts === 1 ? '' : 's'}</p>
        ${timing ? `<p>${timing}</p>` : ''}
        ${exited ? `<p class="hint">Last exit ${time(exited)} · Code ${exitCode ?? 'unknown'}</p>` : ''}
        ${duplicates ? `<p class="hint">${duplicates} additional instance(s) detected.</p>` : ''}
        ${duplicatesStopped ? `<p class="hint">${duplicatesStopped} additional instance(s) stopped.</p>` : ''}
        ${row.error ? `<p class="error">${esc(row.error)}</p>` : ''}
        <div class="application-actions">
          ${processId ? button('restart', 'Restart') : button('start', 'Start now')}
          ${button('pause', processId || plan.mode === 'run' ? 'Stop…' : 'Stop options')}
          ${button('edit', 'Edit', 'quiet')}${button('remove', 'Remove', 'quiet danger')}
        </div></div></section>`;
  }

  function show() {
    const active = document.activeElement?.closest('[data-application]');
    const id = active?.closest('[data-application-id]')?.dataset.applicationId;
    editing = false;
    add.disabled = false;
    list.innerHTML = rows.length ? metrics([
      [null,'play','mint','Running', rows.filter(row => row.processId).length],
      [null,'clock','amber','Waiting or paused',rows.filter(row => !row.processId && !row.error).length],
      [null,'shield','blue','Hashes recorded',rows.filter(row => row.plan.settings.hash).length],
      [null,'refresh','violet','Automatic restarts',rows.reduce((total,row) => total + row.restarts, 0)]
    ]) + rows.map(card).join('') :
      `<section class="panel">${empty('No applications configured', 'Add a trusted local executable to start it with BijouShare.')}</section>`;
    if (id) {
      const card = list.querySelector(`[data-application-id="${CSS.escape(id)}"]`);
      card?.querySelector(`[data-application="${active.dataset.application}"]`)?.focus({preventScroll:true});
    }
  }

  function form(title, fields, submit) {
    ++sequence;
    editing = true;
    add.disabled = true;
    error.textContent = '';
    list.innerHTML = `<section class="panel"><div class="panel-title"><h2>${esc(title)}</h2></div>
      <form class="panel-body" autocomplete="off">${fields}
        <div class="application-actions">${button('cancel', 'Cancel', 'quiet')}<button type="submit" class="primary">${esc(submit)}</button></div>
      </form></section>`;
    const target = list.querySelector('form');
    target.querySelector('input,select').focus();
    return target;
  }

  function pause(row) {
    const choices = Object.fromEntries(rows.filter(other => other.plan.id !== row.plan.id && !other.processId)
      .map(other => [other.plan.id, other.plan.settings.name]));
    const modes = {stop: 'Until I start it', startup: 'Until the server restarts', timed: 'For a set time'};
    if (Object.keys(choices).length) modes.dependency = 'Until another application starts';
    const view = form('Stop ' + row.plan.settings.name, `
      <label>Stop duration<select name="action">${options(modes, 'stop')}</select></label>
      <label hidden>Minutes<input type="number" name="minutes" min="1" max="525600" required value="30"></label>
      <label hidden>Resume when this application runs<select name="waitFor">${options(choices)}</select></label>
      <p class="hint">A manual stop overrides the automatic relaunch policy. Timers and conditions survive server restarts.</p>`, 'Stop application');
    const controls = view.elements;
    const toggle = () => {
      for (const [name, mode] of [['minutes','timed'], ['waitFor','dependency']]) {
        controls[name].disabled = controls.action.value !== mode;
        controls[name].parentElement.hidden = controls[name].disabled;
      }
    };
    controls.action.onchange = toggle;
    toggle();
    view.onsubmit = event => {
      event.preventDefault();
      const fields = new FormData(view);
      command(row, fields.get('action'), {minutes: fields.has('minutes') ? Number(fields.get('minutes')) : null, waitFor: fields.get('waitFor')});
    };
  }

  function edit(row) {
    const plan = row?.plan, app = plan?.settings;
    let pinned = app?.hash ?? '';
    const view = form(app ? 'Edit ' + app.name : 'Add application', `
      <div class="application-edit"><div><h3>Launch settings</h3><label>Application name<input name="name" maxlength="100" required value="${esc(app?.name)}"></label>
      <label>Local executable<input name="executable" required maxlength="2048" spellcheck="false"
        placeholder="D:\\Apps\\Example\\Server.exe" value="${esc(app?.executable)}"></label>
      <p class="hint">Use a trusted directory that other users and shared devices cannot change. Verification covers the executable only.</p>
      <div class="application-actions">${button('inspect','Check SHA3-256')}<output class="mono" id="application-hash">${esc(pinned)}</output></div>
      <p class="hint" id="application-review"></p>
      <label>Launch arguments<input name="arguments" maxlength="4096" spellcheck="false" value="${esc(app?.arguments)}"></label>
      <p class="hint">Enter arguments only. Avoid passwords and tokens in command lines.</p>
      </div><div><h3>Process control</h3><div class="application-pair">
        <label>After saving<select name="mode">${options({run: row?.processId ? 'Restart now' : 'Start now', startup: 'Start on next server launch', stopped: 'Keep stopped'},
          plan?.mode === 'startup' ? 'startup' : plan && plan.mode !== 'run' ? 'stopped' : 'run')}</select></label>
        <label>When it exits<select name="exitPolicy">${options(policies, app?.exitPolicy ?? 'startup')}</select></label>
      </div>
      <div id="application-recovery">
        <label class="check"><input name="custom" type="checkbox"${app?.relaunchArguments != null ? ' checked' : ''}>Use different arguments for automatic relaunches</label>
        <label>Relaunch arguments<input name="relaunch" maxlength="4096" spellcheck="false" value="${esc(app?.relaunchArguments)}"></label>
        <p class="hint">Repeated failures increase the delay between retries up to two minutes.</p>
      </div>
      <label class="check"><input name="enforce" type="checkbox"${app?.enforceSingle ? ' checked' : ''}>Stop other instances of this executable</label>
      <p class="hint">Only matching desktop instances under the server account are eligible. This can interrupt work in other windows of the same application.</p>
      <label id="application-confirm" class="check"><input name="trust" type="checkbox" required>I trust this executable and its SHA3-256 hash.</label></div></div>`,
      app ? 'Save changes' : 'Add application');
    const c = view.elements;
    const submit = view.querySelector('[type="submit"]');
    const update = () => {
      $('#application-recovery').hidden = !['always','failure'].includes(c.exitPolicy.value);
      c.relaunch.parentElement.hidden = !c.custom.checked;
      $('#application-confirm').hidden = !pinned;
      submit.disabled = !pinned || !c.trust.checked;
    };
    c.custom.onchange = c.exitPolicy.onchange = c.trust.onchange = update;
    c.trust.checked = !!app;
    c.executable.oninput = () => {
      pinned = '';
      $('#application-hash').textContent = $('#application-review').textContent = '';
      c.trust.checked = false;
      update();
    };
    view.querySelector('[data-application="inspect"]').onclick = async event => {
      const target = event.currentTarget;
      target.disabled = c.executable.readOnly = true;
      error.textContent = '';
      c.executable.oninput();
      try {
        const result = await api('/applications/inspect','POST',{ executable: c.executable.value.trim() }, cancel.signal);
        if (!view.isConnected) return;
        c.executable.value = result.executable;
        pinned = result.hash;
        $('#application-hash').textContent = pinned;
        $('#application-review').textContent = app && app.hash !== pinned ?
          'The executable has changed. Check its source before trusting the new hash. Previous hash ' + app.hash :
          'BijouShare verifies this hash before each launch.';
        update();
      } catch (ex) { if (view.isConnected) error.textContent = ex.message; }
      finally { target.disabled = c.executable.readOnly = false; }
    };
    update();
    view.onsubmit = event => {
      event.preventDefault();
      if (submit.disabled || !pinned || !c.trust.checked) return;
      const settings = { name: c.namedItem('name').value.trim(), executable: c.executable.value, hash: pinned,
        arguments: c.arguments.value, exitPolicy: c.exitPolicy.value, enforceSingle: c.enforce.checked,
        relaunchArguments: !$('#application-recovery').hidden && c.custom.checked ? c.relaunch.value : null };
      if (settings.enforceSingle && !app?.enforceSingle && !confirm('Stop other matching desktop instances running as the server account? Unsaved work may be lost.')) return;
      change('', {id: plan?.id ?? emptyId, revision: plan?.revision ?? emptyId, settings, mode: c.mode.value});
    };
  }

  async function refresh(force) {
    const request = ++sequence;
    try {
      const result = await api('/applications','GET', undefined, cancel.signal);
      if (!list.isConnected || request !== sequence) return;
      if (force || JSON.stringify(rows) !== JSON.stringify(result) || add.disabled) {
        rows = result;
        show();
      }
      if (error.dataset.poll) { error.textContent = ''; delete error.dataset.poll; }
    } catch (ex) {
      if (list.isConnected && request === sequence) {
        if (force) show();
        else if (add.disabled) list.replaceChildren();
        error.dataset.poll = '1';
        error.textContent = (force ? 'Saved. Refresh failed. ' : '') + ex.message;
      }
    } finally { list.setAttribute('aria-busy','false'); }
  }

  async function change(path, data) {
    if (busy) return;
    ++sequence;
    busy = true;
    list.inert = add.disabled = true;
    error.textContent = '';
    delete error.dataset.poll;
    try {
      await api('/applications' + path, 'POST', data, cancel.signal);
      if (!list.isConnected) return;
      editing = false;
      await refresh(true);
    } catch (ex) { if (list.isConnected) error.textContent = ex.message; }
    finally { list.inert = busy = false; add.disabled = editing; }
  }
  function command(row, action, data = {}) {
    return change('/' + row.plan.id, { revision: row.plan.revision, action, ...data });
  }
  add.onclick = () => edit();
  list.onclick = event => {
    const target = event.target.closest('[data-application]');
    if (!target || busy) return;
    const action = target.dataset.application;
    if (action === 'cancel') { error.textContent = ''; show(); return; }
    const id = target.closest('[data-application-id]')?.dataset.applicationId;
    const row = rows.find(item => item.plan.id === id);
    if (!row) return;
    if (action === 'edit') return edit(row);
    if (action === 'pause') return pause(row);
    if (action === 'remove' && !confirm('Stop and remove ' + row.plan.settings.name + '? The executable will remain on disk.')) return;
    command(row, action);
  };
  async function poll() {
    if (!editing && !busy && !document.hidden) await refresh(false);
    if (!cancel.signal.aborted) timer = setTimeout(poll, 2500);
  }
  poll();
  return () => { cancel.abort(); clearTimeout(timer); };
}
