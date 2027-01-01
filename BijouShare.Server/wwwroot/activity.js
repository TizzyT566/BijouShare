'use strict';

function renderActivity() {
  return heading('Activity', 'Review device access, transfers and administrator changes. Choose a UTC date for older records.') +
    `<section id="activity-log" class="panel">
      <div class="panel-title">
        <div class="history-tools">
          <label for="activity-day">UTC date</label>
          <input type="date" id="activity-day" min="${escapeHtml(state.activityFrom)}" max="${escapeHtml(state.activityThrough)}">
          <button type="button" id="activity-latest" class="small-button">Latest</button>
        </div>
        <label class="check"><input type="checkbox" id="activity-group" checked>Group by fingerprint</label>
      </div>
      <p id="activity-error" role="alert" class="error"></p>
      <div id="activity-rows"></div>
      <div class="history-tools history-footer">
        <span id="activity-count" role="status"></span>
        <button type="button" id="activity-newer" class="small-button" hidden>Newer</button>
        <button type="button" id="activity-older" class="small-button" hidden>Older</button>
      </div>
    </section>`;
}

function showActivity() {
  const log = $('#activity-log');
  const day = $('#activity-day'), group = $('#activity-group'), rows = $('#activity-rows');
  const newer = $('#activity-newer'), older = $('#activity-older'), latest = $('#activity-latest');
  const error = $('#activity-error'), count = $('#activity-count');
  const dateFormat = new Intl.DateTimeFormat(undefined, {timeZone:'UTC'});
  const timeFormat = new Intl.DateTimeFormat(undefined, {timeZone:'UTC', timeStyle:'medium'});
  let events = [], before = null, cursors = [null], request;
  function draw() {
    const groups = new Map();
    for (const entry of events) {
      // Legacy and unauthenticated names cannot establish a device identity.
      const key = !group.checked ? 'timeline' : entry.fingerprint || 'other-' + (entry.actorType || 'Legacy');
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(entry);
    }
    const bodies = Array.from(groups.values(), items => {
      const first = items[0];
      const label = first.fingerprint ? 'Device · ' + shortFingerprint(first.fingerprint) : first.actorType || 'Legacy';
      const header = group.checked ? `<tr class="activity-group"><th scope="rowgroup" colspan="6">${escapeHtml(label)} <span>${items.length} ${items.length === 1 ? 'event' : 'events'}</span></th></tr>` : '';
      return `<tbody>${header}${items.map(entry => `<tr>
        <td><time datetime="${escapeHtml(entry.time)}">${dateFormat.format(Date.parse(entry.time))}<small>${timeFormat.format(Date.parse(entry.time))}</small></time></td>
        <td><bdi>${escapeHtml(entry.actor)}</bdi>${!group.checked ? '<small>' + escapeHtml(entry.actorType || 'Legacy') + '</small>' : ''}</td>
        <td>${entry.fingerprint ? '<code class="audit-fingerprint">' + escapeHtml(entry.fingerprint) + '</code>' : '—'}</td>
        <td>${escapeHtml(entry.action.replace(/([a-z])([A-Z])/g, '$1 $2'))}</td>
        <td class="mono"><bdi>${escapeHtml(entry.target)}</bdi></td>
        <td><span class="pill ${entry.result === 'OK' ? '' : 'denied'}">${escapeHtml(entry.result)}</span>${entry.detail ? '<small>' + escapeHtml(entry.detail) + '</small>' : ''}</td>
      </tr>`).join('')}</tbody>`;
    }).join('');
    rows.innerHTML = events.length
      ? `<div class="table-wrap" tabindex="0" role="region" aria-label="Activity records"><table>
          <thead><tr>${['Time (UTC)', 'Actor', 'Fingerprint', 'Action', 'Target', 'Result'].map(title => '<th scope="col">' + title + '</th>').join('')}</tr></thead>
          ${bodies}</table></div>`
      : empty('No events', 'No activity records were found for this period.');
    newer.hidden = cursors.length <= 1;
    older.hidden = before == null;
    count.textContent = day.value ? `Page ${cursors.length} · ${events.length} records` : `Latest ${events.length} records`;
  }
  async function load(next) {
    request?.abort();
    const current = request = new AbortController();
    error.textContent = '';
    rows.setAttribute('aria-busy', 'true');
    count.textContent = 'Loading activity…';
    newer.disabled = older.disabled = group.disabled = true;
    const cursor = next.at(-1);
    const url = day.value ? '/activity?day=' + encodeURIComponent(day.value) + (cursor == null ? '' : '&before=' + cursor)
      : '/activity/recent';
    try {
      const page = await api(url, 'GET', undefined, current.signal);
      if (!log.isConnected || current !== request) return;
      if (!day.value) {
        day.min = state.activityFrom = page.activityFrom;
        day.max = state.activityThrough = page.activityThrough;
        state.activity = page.events;
      }
      events = page.events;
      before = page.before;
      cursors = next;
      draw();
    } catch (exception) {
      if (!log.isConnected || current !== request) return;
      error.textContent = exception.message;
      count.textContent = 'Activity unavailable';
      rows.replaceChildren();
      newer.hidden = older.hidden = true;
    } finally {
      if (current === request) {
        request = null;
        rows.removeAttribute('aria-busy');
        newer.disabled = older.disabled = false;
        group.disabled = !!error.textContent;
      }
    }
  }
  group.addEventListener('change', draw);
  newer.addEventListener('click', () => load(cursors.slice(0, -1)));
  older.addEventListener('click', () => load([...cursors, before]));
  day.addEventListener('change', () => load([null]));
  latest.addEventListener('click', () => { day.value = ''; load([null]); });
  void load([null]);
  return () => request?.abort();
}

function renderRetention() {
  const policy = state.auditRetention ?? {count:1, unit:'months'};
  return `<section class="panel"><div class="panel-title"><h2>${icon('activity')}Activity retention</h2></div>
    <form id="retention" class="password-form">
      <label for="retention-count">Keep activity for</label>
      <div class="retention-period">
        <input id="retention-count" type="number" name="count" min="1" max="${policy.unit === 'months' ? 1200 : 36500}" value="${escapeHtml(policy.count)}" required>
        <select name="unit" aria-label="Retention unit">
          <option value="months" ${policy.unit === 'months' ? 'selected' : ''}>Months</option>
          <option value="days" ${policy.unit === 'days' ? 'selected' : ''}>Days</option>
        </select>
      </div>
      <p class="hint">Logs rotate by UTC date. Shortening this period permanently deletes older daily logs when you save. Transfer totals stay unchanged.</p>
      <p id="retention-error" class="error" role="alert"></p>
      <button class="primary" type="submit">Save retention</button>
    </form></section>`;
}

function bindRetention() {
  const form = $('#retention'), fields = form.elements;
  fields.unit.addEventListener('change', () => { fields.count.max = fields.unit.value === 'months' ? 1200 : 36500; });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const error = $('#retention-error'), epoch = viewEpoch;
    if (fields.count.disabled) return;
    const settings = {count:fields.count.valueAsNumber, unit:fields.unit.value};
    error.textContent = '';
    fields.count.disabled = fields.unit.disabled = true;
    setBusy(form, true);
    try {
      await api('/server/audit-retention', 'POST', settings);
      if (!state || viewEpoch !== epoch) return;
      state.auditRetention = settings;
      try {
        if (await reload(true)) toast('Activity retention saved.');
      } catch {
        if (state && viewEpoch === epoch) toast('Retention saved. Refresh to update activity history.');
      }
    } catch (exception) { error.textContent = exception.message; }
    finally {
      fields.count.disabled = fields.unit.disabled = false;
      setBusy(form, false);
    }
  });
}
