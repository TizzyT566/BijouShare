const printerView = (() => {
  let visible = false, timer, generation = 0, busy = false, polling = false, signature;
  const get = id => document.getElementById(id);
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
    const rows = snapshot.printers.map(printer => {
      const row = document.createElement('article');
      row.className = 'network-service-row printer-row';
      row.innerHTML = '<div><h2></h2><p class="muted"></p><p class="printer-status"></p></div><div class="printer-actions"></div>';
      row.querySelector('h2').textContent = printer.name;
      row.querySelector('.muted').textContent = [printer.serverName, printer.windowsName].filter(Boolean).join(' · ');
      const status = [printer.error || (printer.added ? printer.listening ? 'Added to Windows' : 'Setup incomplete' : 'Available')];
      if (printer.added && !printer.available) status.push('Unavailable on the server');
      if (printer.queued) status.push(printer.queued + ' queued');
      if (printer.attention) status.push(printer.attention + ' failed or unconfirmed. Check the printer before printing again.');
      row.querySelector('.printer-status').textContent = status.join(' · ');
      function button(label, action, primary) {
        const element = document.createElement('button');
        element.type = 'button';
        element.textContent = label;
        if (primary) element.className = 'primary';
        element.onclick = async () => {
          if (busy) return;
          if (action === 'remove' && !window.confirm('Remove this Windows printer and discard its locally queued jobs?')) return;
          busy = true;
          generation++;
          element.disabled = true;
          get('printer-error').textContent = '';
          try { render(await api('/printers', 'POST', {serverId:printer.serverId, shareId:printer.shareId, action})); }
          catch (error) { get('printer-error').textContent = error.message; }
          finally { element.disabled = false; busy = false; void refresh(); }
        };
        row.querySelector('.printer-actions').append(element);
      }
      if (printer.available && (!printer.added || !printer.listening)) button(printer.added ? 'Repair printer' : 'Add printer', 'add', true);
      if (printer.attention) button('Clear finished jobs', 'clear', false);
      if (printer.added) button('Remove printer', 'remove', false);
      return row;
    });
    get('printer-list').replaceChildren(...rows);
  }
  async function refresh() {
    if (!visible || busy || polling || document.hidden) return;
    polling = true;
    const sequence = generation;
    try {
      const snapshot = await api('/printers');
      if (visible && sequence === generation) render(snapshot);
    } catch (error) {
      if (visible && sequence === generation) get('printer-error').textContent = error.message;
    } finally { polling = false; }
  }
  document.addEventListener('visibilitychange', refresh);
  return {show(active) {
    if (visible === active) return;
    visible = active;
    generation++;
    clearInterval(timer);
    if (active) { void refresh(); timer = setInterval(refresh, 3500); }
  }};
})();
