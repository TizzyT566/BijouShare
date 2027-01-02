'use strict';

const transferNumber = new Intl.NumberFormat(undefined, {maximumFractionDigits: 2});
const transferBytes = new Intl.NumberFormat(undefined, {maximumFractionDigits: 0});

function formatTransferSize(bytes) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
  let unit = 0;
  while (bytes >= 1024 && unit < units.length - 1) { bytes /= 1024; unit++; }
  return transferNumber.format(bytes) + ' ' + units[unit];
}

function showCacheUsage(host, usage, limitMiB) {
  host.hidden = !usage || !Number.isFinite(usage.usedBytes) || !Number.isFinite(usage.hits);
  if (host.hidden) return;
  if (!host.children.length)
    host.innerHTML = '<span></span><span></span><progress aria-label="Cache space used"></progress>';
  const [space, hits, bar] = host.children;
  bar.max = limitMiB * 1048576;
  bar.value = usage.usedBytes;
  space.textContent = formatTransferSize(bar.value) + ' of ' + formatTransferSize(bar.max) + ' used';
  hits.textContent = transferBytes.format(usage.hits) + (usage.hits === 1 ? ' cache hit' : ' cache hits');
}

class TransferChart {
  static nextId = 0;

  constructor(host, title, {headingLevel = 2} = {}) {
    host.classList.add('transfer-chart');
    host.classList.toggle('transfer-summary', headingLevel !== 3);
    const gradient = 'transfer-fill-' + TransferChart.nextId++;
    this.heading = document.createElement(headingLevel === 3 ? 'h3' : 'h2');
    const body = document.createElement('div');
    body.className = 'transfer-body';
    body.innerHTML = `<div class="transfer-history">
      <div class="transfer-axis"><span data-ceiling>—</span><span>Last 60 seconds</span></div>
      <svg viewBox="0 0 590 100" preserveAspectRatio="none" role="img" aria-label="Transfer speeds over the past 60 seconds">
        <defs>
          <linearGradient id="${gradient}" x1="0" y1="0" x2="0" y2="1">
            <stop stop-color="currentColor" stop-opacity=".34"/>
            <stop offset="1" stop-color="currentColor" stop-opacity=".03"/>
          </linearGradient>
        </defs>
        <polygon class="transfer-area" fill="url(#${gradient})"></polygon>
        <polyline class="transfer-line transfer-total"></polyline>
        <polyline class="transfer-line transfer-read"></polyline>
        <polyline class="transfer-line transfer-write"></polyline>
      </svg><div class="transfer-axis"><span>60s ago</span><span>45s</span><span>30s</span><span>15s</span><span>Now</span></div>
    </div>
    <table class="transfer-values" aria-label="Current speeds and cumulative file bytes">
      <thead><tr><th scope="col">Transfer</th><th scope="col">Current speed</th><th scope="col">Bytes transferred</th></tr></thead>
      <tbody>${['Read', 'Write', 'Total'].map(label => `<tr><th scope="row"><span class="transfer-swatch transfer-${label.toLowerCase()}" aria-hidden="true"></span>${label}</th><td>—</td><td>—</td></tr>`).join('')}</tbody>
    </table>`;
    host.replaceChildren(this.heading, body);
    this.setTitle(title);
    this.ceiling = body.querySelector('[data-ceiling]');
    this.area = body.querySelector('polygon');
    this.rows = Array.from(body.querySelectorAll('tbody tr'));
    this.lines = ['read', 'write', 'total'].map(key => body.querySelector('polyline.transfer-' + key));
  }

  setTitle(title) {
    if (this.heading.textContent !== title) this.heading.textContent = title;
  }

  update({readBytes, writeBytes, samples}) {
    const last = samples.at(-1);
    const readRate = last?.readBytes ?? 0, writeRate = last?.writeBytes ?? 0;
    if (this.readRate !== readRate || this.writeRate !== writeRate) {
      this.readRate = readRate;
      this.writeRate = writeRate;
      const current = [readRate, writeRate, readRate + writeRate];
      this.rows.forEach((row, index) => {
        const value = formatTransferSize(current[index]) + '/s';
        if (row.cells[1].textContent !== value) row.cells[1].textContent = value;
      });
    }
    if (this.readBytes !== readBytes || this.writeBytes !== writeBytes) {
      this.readBytes = readBytes;
      this.writeBytes = writeBytes;
      const readTotal = BigInt(readBytes), writeTotal = BigInt(writeBytes);
      const totals = [readTotal, writeTotal, readTotal + writeTotal];
      this.rows.forEach((row, index) => {
        const cell = row.cells[2], value = transferBytes.format(totals[index]);
        if (cell.textContent === value) return;
        cell.textContent = value;
        cell.title = formatTransferSize(Number(totals[index]));
      });
    }

    // Keep the accessible table current even when its graph is far offscreen.
    if (this.historyHidden) this.pendingHistory = samples;
    else this.drawHistory(samples);
  }

  setHistoryVisible(visible) {
    this.historyHidden = !visible;
    if (visible && this.pendingHistory) {
      this.drawHistory(this.pendingHistory);
      this.pendingHistory = null;
    }
  }

  drawHistory(samples) {
    const peak = samples.reduce((max, sample) => Math.max(max, sample.readBytes + sample.writeBytes), 0);
    if (!peak && this.idle) return;
    this.idle = !peak;
    const scale = peak > 0 ? 2 ** Math.ceil(Math.log2(peak)) : 1024;
    if (this.scale !== scale) {
      this.scale = scale;
      this.ceiling.textContent = formatTransferSize(scale) + '/s';
    }
    if (!peak) {
      for (const line of this.lines) line.setAttribute('points', '0,99 590,99');
      this.area.setAttribute('points', '');
      return;
    }
    const paths = [[], [], []];
    for (const [i, sample] of samples.entries()) {
      const x = 10 * (60 - samples.length + i);
      const point = value => x + ',' + (99 - 98 * value / scale).toFixed(2);
      paths[0].push(point(sample.readBytes));
      paths[1].push(point(sample.writeBytes));
      paths[2].push(point(sample.readBytes + sample.writeBytes));
    }
    const points = paths.map(path => path.join(' '));
    this.lines.forEach((line, i) => line.setAttribute('points', points[i]));
    this.area.setAttribute('points', points[0] + ' 590,100 ' + (60 - samples.length) * 10 + ',100');
  }
}

// Each visible view owns one poller and disposes it when it leaves the screen.
function watchTransfers(load, apply, onError, interval = 1000) {
  let stopped = false, timer = 0, request = null;
  async function poll() {
    if (stopped || document.hidden || request) return;
    const current = request = new AbortController();
    const started = performance.now();
    let failed = false;
    try {
      const snapshot = await load(current.signal);
      if (current === request) apply(snapshot);
    } catch (error) {
      if (current === request) {
        failed = true;
        onError(error);
      }
    } finally {
      if (current === request) {
        request = null;
        // Preserve the sampling cadence, but wait after a failure even if the
        // request already took several seconds to time out.
        const delay = failed ? Math.max(3000, interval) : Math.max(100, interval - (performance.now() - started));
        if (!stopped && !document.hidden) timer = setTimeout(poll, delay);
      }
    }
  }
  function pause() {
    clearTimeout(timer);
    // A cancelled fetch can settle after the tab has already become visible.
    // Detach it now so it cannot delay or replace the next snapshot.
    const previous = request;
    request = null;
    previous?.abort();
  }
  function visibilityChanged() {
    if (document.hidden) pause();
    else {
      clearTimeout(timer);
      void poll();
    }
  }
  document.addEventListener('visibilitychange', visibilityChanged);
  void poll();
  return () => {
    stopped = true;
    document.removeEventListener('visibilitychange', visibilityChanged);
    pause();
  };
}
