const printerView = (() => {
  let visible = false, timer, busy = false, request, signature, pollError = false;
  const drafts = new Map();
  const openSelect = CSS.supports('selector(select:open)') ? 'select:open' : 'select:focus';
  const get = id => document.getElementById(id);
  const key = dpi => dpi ? dpi.x + 'x' + dpi.y : '';
  const format = dpi => (dpi.x === dpi.y ? dpi.x : dpi.x + ' × ' + dpi.y) + ' DPI';
  function render(snapshot) {
    const content = JSON.stringify(snapshot);
    if (content === signature) return;
    signature = content;
    const warning = get('printer-warning');
    warning.textContent = snapshot.warnings.join(' · ');
    warning.hidden = !warning.textContent;
    get('printer-empty').hidden = snapshot.printers.length !== 0;
    get('printer-empty').textContent = snapshot.checking ? 'Checking for shared printers…' :
      'No shared printers are available. Connect a server and ask its administrator for Print access.';
    const focused = get('printer-list').contains(document.activeElement) ? document.activeElement : null;
    const focusedPrinter = focused?.closest('.printer-row')?.dataset.key;
    let restore;
    const pending = new Set();
    const rows = snapshot.printers.map(printer => {
      const row = document.createElement('article');
      row.className = 'printer-row';
      row.innerHTML = `<div class="printer-info item"><span class="ui-tile"><span class="bi bi-printer" aria-hidden="true"></span></span>
        <div><h2></h2><p class="muted"></p><p class="printer-status"></p></div></div>
        <label><span></span><select></select></label><div class="printer-actions"></div>`;
      row.querySelector('.ui-tile').classList.add(printer.added ? 'mint' : 'blue');
      row.querySelector('h2').textContent = printer.name;
      row.querySelector('.muted').textContent = [printer.serverName, printer.windowsName].filter(Boolean).join(' · ');
      const status = [printer.error || (printer.added ? printer.listening ? 'Added to Windows' : 'Setup incomplete' : 'Available')];
      if (printer.added && !printer.available) status.push('Unavailable on the server');
      if (printer.queued) status.push(printer.queued + ' queued');
      if (printer.attention) status.push(printer.attention + ' failed or unconfirmed. Check the printer before printing again.');
      const id = printer.serverId + '/' + printer.shareId;
      row.dataset.key = id;
      if (!printer.added) pending.add(id);
      const choices = printer.resolutions || [];
      const reported = printer.available && printer.defaultResolution && choices.length > 0;
      const saved = printer.added ? printer.selectedResolution : drafts.get(id);
      const stale = reported && saved && !choices.some(dpi => key(dpi) === key(saved));
      const select = row.querySelector('select');
      row.querySelector('label span').textContent = reported ? 'Resolution · Default ' + format(printer.defaultResolution) : 'Resolution';
      select.setAttribute('aria-label', 'Resolution for ' + printer.name + ' on ' + printer.serverName);
      if (!reported) {
        if (printer.available) status.push('The server has not reported supported resolutions. Check its printer driver.');
        select.add(new Option(saved ? format(saved) + ' saved' : 'Unavailable', ''));
        select.disabled = true;
      } else {
        if (stale) {
          status.push(format(saved) + ' is no longer supported. Choose a resolution before printing.');
          const prompt = new Option('Choose resolution…', 'unavailable');
          prompt.disabled = true;
          select.add(prompt);
        }
        select.add(new Option('Automatic', ''));
        for (const dpi of choices) select.add(new Option(format(dpi), key(dpi)));
        select.value = stale ? 'unavailable' : key(saved);
      }
      const choice = () => choices.find(dpi => key(dpi) === select.value) || null;
      select.onchange = () => {
        if (printer.added) void change('resolution');
        else {
          drafts.set(id, choice());
          if (stale) { signature = undefined; render(snapshot); }
        }
      };
      const statusText = row.querySelector('.printer-status');
      statusText.textContent = status.join(' · ');
      statusText.classList.toggle('problem', Boolean(printer.error || printer.attention || stale || !reported || (printer.added && !printer.listening)));
      async function change(action) {
        if (busy) return;
        if (action === 'remove' && !window.confirm('Remove this Windows printer and discard its locally queued jobs?')) return;
        busy = true;
        cancelPoll();
        get('printer-list').inert = true;
        pollError = false;
        get('printer-error').textContent = '';
        const update = {serverId:printer.serverId, shareId:printer.shareId, action};
        if (action === 'resolution' || (action === 'add' && !printer.added)) update.resolution = choice();
        try { render(await api('/printers', 'POST', update)); }
        catch (error) {
          get('printer-error').textContent = error.message;
          if (action === 'resolution') select.value = stale ? 'unavailable' : key(saved);
        } finally { get('printer-list').inert = false; busy = false; void refresh(); }
      }
      function button(label, action, primary) {
        const element = document.createElement('button');
        element.type = 'button';
        element.dataset.action = action;
        element.textContent = label;
        if (primary) element.className = 'primary';
        if (action === 'add') element.disabled = !reported || !!stale;
        element.onclick = () => change(action);
        row.querySelector('.printer-actions').append(element);
      }
      if (printer.available && (!printer.added || !printer.listening)) button(printer.added ? 'Repair printer' : 'Add printer', 'add', true);
      if (printer.attention) button('Clear finished jobs', 'clear', false);
      if (printer.added) button('Remove printer', 'remove', false);
      if (id === focusedPrinter)
        restore = focused.tagName === 'SELECT' ? select : [...row.querySelectorAll('button')].find(el => el.dataset.action === focused.dataset.action);
      return row;
    });
    for (const id of drafts.keys()) if (!pending.has(id)) drafts.delete(id);
    const sections = [];
    for (const added of [true, false]) {
      const group = rows.filter((_, index) => Boolean(snapshot.printers[index].added) === added);
      if (!group.length) continue;
      const section = document.createElement('section');
      section.className = 'panel';
      section.innerHTML = '<div class="section-title"><h2></h2><span class="muted"></span></div>';
      section.querySelector('h2').textContent = added ? 'Installed printers' : 'Available printers';
      section.querySelector('.muted').textContent = group.length + (group.length === 1 ? ' printer' : ' printers');
      section.append(...group);
      sections.push(section);
    }
    get('printer-list').replaceChildren(...sections);
    restore?.focus({preventScroll:true});
  }
  function cancelPoll() {
    request?.abort();
    request = null;
  }
  async function refresh() {
    if (!visible || document.hidden) { cancelPoll(); return; }
    if (busy || request) return;
    const current = request = new AbortController();
    try {
      const snapshot = await api('/printers', 'GET', undefined, current.signal);
      if (request !== current) return;
      if (pollError) get('printer-error').textContent = '';
      pollError = false;
      if (!get('printer-list').querySelector(openSelect)) render(snapshot);
    } catch (error) {
      if (request === current && (pollError || !get('printer-error').textContent)) {
        pollError = true;
        get('printer-error').textContent = error.message;
      }
    } finally { if (request === current) request = null; }
  }
  document.addEventListener('visibilitychange', refresh);
  return {show(active) {
    if (visible === active) return;
    visible = active;
    cancelPoll();
    clearInterval(timer);
    if (active) { void refresh(); timer = setInterval(refresh, 3500); }
  }};
})();
