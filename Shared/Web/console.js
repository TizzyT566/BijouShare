'use strict';

// Use the real navigation controls so page changes keep their normal routing and lifecycle.
(() => {
  const shell = document.querySelector('.shell');
  const header = shell?.querySelector('main > header');
  if (!header) return;

  const trigger = document.createElement('button');
  trigger.type = 'button';
  trigger.className = 'console-search';
  trigger.setAttribute('aria-label', 'Search pages');
  trigger.setAttribute('aria-keyshortcuts', 'Control+K');
  trigger.setAttribute('aria-haspopup', 'dialog');
  trigger.setAttribute('aria-controls', 'console-jump');
  trigger.innerHTML = '<span class="bi bi-search" aria-hidden="true"></span><span class="search-label">Search pages</span><kbd>Ctrl K</kbd>';
  header.children[0].after(trigger);

  const dialog = document.createElement('dialog');
  dialog.id = 'console-jump';
  dialog.className = 'console-jump';
  dialog.setAttribute('aria-label', 'Search pages');
  dialog.innerHTML = `<div class="search-top">
    <span class="bi bi-search" aria-hidden="true"></span>
    <input type="text" inputmode="search" placeholder="Search pages" aria-label="Search pages" autocomplete="off" spellcheck="false" autofocus>
    <button type="button" class="quiet" aria-label="Close search">Esc</button>
  </div><div class="search-results"></div>`;
  shell.append(dialog);
  const input = dialog.querySelector('input');
  const list = dialog.querySelector('.search-results');
  dialog.querySelector('button').addEventListener('click', () => dialog.close());

  function available(target) {
    return shell.contains(target) && !target.disabled && !target.closest('[hidden], [inert], [aria-disabled="true"]');
  }

  function render() {
    const search = input.value.trim().toLocaleLowerCase();
    list.replaceChildren();
    for (const target of shell.querySelectorAll('nav a[data-tab], #sidebar-tabs [role="tab"]')) {
      if (!available(target)) continue;
      const label = target.getAttribute('aria-label') ||
        Array.from(target.childNodes, node => node.classList?.contains('nav-badge') ? '' : node.textContent)
          .join(' ').trim().replace(/\s+/g, ' ');
      if (!label.toLocaleLowerCase().includes(search)) continue;
      const result = document.createElement('button');
      result.type = 'button';
      result.className = 'quiet';
      const icon = target.querySelector('.bi');
      if (icon) result.append(icon.cloneNode(false));
      result.append(label);
      result.addEventListener('click', () => {
        // A drive can be removed or disabled while the picker is open.
        if (!available(target)) {
          render();
          input.focus();
          return;
        }
        dialog.close();
        target.click();
        target.focus({preventScroll: true});
      });
      list.append(result);
    }
    if (!list.childElementCount) {
      const empty = document.createElement('p');
      empty.setAttribute('role', 'status');
      empty.textContent = 'No matching pages.';
      list.append(empty);
    }
    list.scrollTop = 0;
  }

  // Session expiry may hide the console while the picker is in the top layer.
  const observer = new MutationObserver(() => {
    if (shell.hidden) dialog.close();
  });
  dialog.addEventListener('close', () => {
    // The browser queues "close". A quick reopen already owns the list.
    if (dialog.open) return;
    observer.disconnect();
    list.replaceChildren();
    input.value = '';
  });

  function open() {
    if (dialog.open) {
      input.focus();
      input.select();
      return;
    }
    observer.observe(shell, {attributes: true, attributeFilter: ['hidden']});
    input.value = '';
    render();
    dialog.showModal();
    input.focus();
  }
  trigger.addEventListener('click', open);
  input.addEventListener('input', render);
  dialog.addEventListener('keydown', event => {
    if (event.isComposing) return;
    if (event.key === 'Enter' && event.target === input) {
      event.preventDefault();
      list.querySelector('button')?.click();
    } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      const down = event.key === 'ArrowDown';
      const next = list.contains(event.target)
        ? down ? event.target.nextElementSibling : event.target.previousElementSibling
        : down ? list.firstElementChild : list.lastElementChild;
      (next instanceof HTMLButtonElement ? next : input).focus();
    }
  });
  document.addEventListener('keydown', event => {
    if (event.defaultPrevented || event.isComposing || event.altKey || event.shiftKey || !event.ctrlKey ||
        event.key.toLowerCase() !== 'k' || !trigger.getClientRects().length ||
        document.querySelector('dialog[open]:not(.console-jump)')) return;
    event.preventDefault();
    open();
  });
})();
