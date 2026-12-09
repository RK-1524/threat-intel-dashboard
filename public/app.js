const state = { indicatorType: 'ip', registerMode: false };

// ---------- Auth ----------
function showApp(username) {
  document.getElementById('login-screen').classList.add('hidden');
  document.getElementById('app-root').classList.remove('hidden');
  document.getElementById('current-username').textContent = username;
  loadDashboard();
}
function showLogin() {
  document.getElementById('app-root').classList.add('hidden');
  document.getElementById('login-screen').classList.remove('hidden');
}

async function checkSession() {
  const res = await fetch('/api/auth/me');
  if (res.ok) {
    const data = await res.json();
    showApp(data.username);
  } else {
    showLogin();
  }
}

document.getElementById('register-toggle').addEventListener('click', () => {
  state.registerMode = !state.registerMode;
  document.getElementById('login-submit').textContent = state.registerMode ? 'Create account' : 'Log in';
  document.getElementById('register-toggle').textContent = state.registerMode ? 'Back to log in' : 'Create an account instead';
  document.getElementById('login-error').textContent = '';
});

document.getElementById('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = document.getElementById('login-username').value.trim();
  const password = document.getElementById('login-password').value;
  const errorBox = document.getElementById('login-error');
  errorBox.textContent = '';
  const endpoint = state.registerMode ? '/api/auth/register' : '/api/auth/login';
  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json();
    if (!res.ok) {
      errorBox.textContent = data.error || 'Authentication failed.';
      return;
    }
    showApp(data.username);
  } catch (err) {
    errorBox.textContent = 'Request failed: ' + err.message;
  }
});

document.getElementById('logout-btn').addEventListener('click', async () => {
  await fetch('/api/auth/logout', { method: 'POST' });
  showLogin();
});

const HINTS = {
  ip: 'Enter an IPv4 address, e.g. 185.220.101.45',
  url: 'Enter a URL, e.g. http://update-windows-security.net/patch',
  hash: 'Enter an MD5, SHA-1, or SHA-256 file hash, e.g. 44d88612fea8a8f36de82e1278abb02f',
};
const PLACEHOLDERS = {
  ip: 'e.g. 185.220.101.45',
  url: 'e.g. http://example.com/login',
  hash: 'e.g. 44d88612fea8a8f36de82e1278abb02f',
};

const STATUS_COLOR = { safe: '#0ca30c', suspicious: '#fab219', malicious: '#d03b3b' };
const SEQ_BLUE = { 100: '#cde2fb', 300: '#6da7ec', 500: '#256abf' };

const RECOMMENDATIONS = {
  malicious: {
    icon: '🚫',
    title: 'Do not proceed',
    text: 'This indicator is confirmed malicious. Do not click the link, open the file, or allow traffic to/from this address. Disconnect affected systems and report it to your security team.',
  },
  suspicious: {
    icon: '⚠️',
    title: 'Proceed with caution',
    text: 'This indicator shows suspicious characteristics. Verify its legitimacy through a second source before interacting with it, and avoid entering credentials or downloading files from it.',
  },
  safe: {
    icon: '✅',
    title: 'No known threats found',
    text: 'No match in threat feeds and no suspicious patterns detected. Still use standard caution — absence of a match is not a guarantee of safety.',
  },
};

// ---------- Alerts (toast + native notification) ----------
if (window.Notification && Notification.permission === 'default') {
  // Ask once, quietly — ignored if the user dismisses it.
  Notification.requestPermission().catch(() => {});
}

function showToast(severity, typeLabel, value) {
  if (severity === 'safe') return;
  const rec = RECOMMENDATIONS[severity];
  const container = document.getElementById('toast-container');
  const toast = document.createElement('div');
  toast.className = `toast ${severity}`;
  toast.innerHTML = `
    <span class="toast-icon">${rec.icon}</span>
    <div class="toast-body">
      <div class="toast-title">${rec.title}: ${severity} ${typeLabel} detected</div>
      <div class="toast-message">${escapeHtml(value)}</div>
    </div>
    <button class="toast-close" aria-label="Dismiss">&times;</button>
  `;
  toast.querySelector('.toast-close').addEventListener('click', () => toast.remove());
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 8000);

  if (window.Notification && Notification.permission === 'granted') {
    new Notification(`${rec.title}: ${severity} indicator detected`, {
      body: value,
      icon: undefined,
    });
  }
}

// ---------- Navigation ----------
document.getElementById('tabs').addEventListener('click', (e) => {
  const btn = e.target.closest('.tab');
  if (!btn) return;
  document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
  btn.classList.add('active');
  const view = btn.dataset.view;
  document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
  document.getElementById(`view-${view}`).classList.add('active');
  if (view === 'dashboard') loadDashboard();
  if (view === 'history') loadHistory();
});

// ---------- Analyze ----------
document.getElementById('indicator-type').addEventListener('click', (e) => {
  const btn = e.target.closest('.type-btn');
  if (!btn) return;
  document.querySelectorAll('.type-btn').forEach((b) => b.classList.remove('active'));
  btn.classList.add('active');
  state.indicatorType = btn.dataset.type;
  document.getElementById('indicator-hint').textContent = HINTS[state.indicatorType];
  document.getElementById('indicator-input').placeholder = PLACEHOLDERS[state.indicatorType];
  document.getElementById('result-card').classList.add('hidden');
});

document.getElementById('analyze-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const input = document.getElementById('indicator-input');
  const value = input.value.trim();
  if (!value) return;
  const submitBtn = document.getElementById('analyze-submit');
  submitBtn.disabled = true;
  submitBtn.textContent = 'Analyzing...';
  try {
    const res = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: state.indicatorType, value }),
    });
    const data = await res.json();
    renderResult(data, res.ok);
    if (res.ok && !data.error) showToast(data.severity, state.indicatorType.toUpperCase(), data.value);
  } catch (err) {
    renderResult({ error: 'Request failed: ' + err.message }, false);
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = 'Analyze';
  }
});

function renderResult(data, ok) {
  const card = document.getElementById('result-card');
  card.classList.remove('hidden');
  if (!ok || data.error) {
    card.innerHTML = `<div class="error-box">${escapeHtml(data.error || 'Analysis failed.')}</div>`;
    return;
  }
  const findingsHtml = (data.findings || [])
    .map(
      (f) => `
      <div class="finding-row">
        <div class="f-source">${escapeHtml(f.source)}</div>
        <div class="f-reason">${escapeHtml(f.reason)}</div>
        ${f.reports ? `<div class="f-reports">${f.reports} report(s)</div>` : ''}
      </div>`
    )
    .join('');
  const note = data.details?.note
    ? `<div class="detail-note">${escapeHtml(data.details.note)}</div>`
    : '';
  const rec = RECOMMENDATIONS[data.severity];
  const banner = `
    <div class="recommendation-banner ${data.severity}">
      <span class="rec-icon">${rec.icon}</span>
      <div class="rec-text"><b>${rec.title}</b>${rec.text}</div>
    </div>
  `;
  card.innerHTML = `
    <div class="result-header">
      <span class="sev-pill ${data.severity}">${data.severity}</span>
      <div style="flex:1">
        <div class="ind-value">${escapeHtml(data.value)}</div>
        <div class="score">Threat score: ${data.score}/100</div>
      </div>
    </div>
    ${banner}
    <div class="result-body">${findingsHtml}</div>
    ${note}
  `;
}

// ---------- Dashboard ----------
async function loadDashboard() {
  const stats = await fetch('/api/stats').then((r) => r.json());
  renderStatTiles(stats);
  renderDonut(stats.bySeverity);
  renderBarChart(stats.timeline);
  renderAlerts(stats.alerts);
}

function renderStatTiles(stats) {
  const grid = document.getElementById('stat-grid');
  grid.innerHTML = `
    <div class="stat-tile"><div class="label">Total scans</div><div class="value">${stats.total}</div></div>
    <div class="stat-tile safe"><div class="label">Safe</div><div class="value">${stats.bySeverity.safe}</div></div>
    <div class="stat-tile suspicious"><div class="label">Suspicious</div><div class="value">${stats.bySeverity.suspicious}</div></div>
    <div class="stat-tile malicious"><div class="label">Malicious</div><div class="value">${stats.bySeverity.malicious}</div></div>
  `;
}

function renderDonut(bySeverity) {
  const wrap = document.getElementById('donut-chart');
  const entries = [
    ['safe', bySeverity.safe],
    ['suspicious', bySeverity.suspicious],
    ['malicious', bySeverity.malicious],
  ];
  const total = entries.reduce((a, [, v]) => a + v, 0);

  if (total === 0) {
    wrap.innerHTML = '<div class="empty-state">No scans yet — analyze an indicator to populate this chart.</div>';
    return;
  }

  const r = 70, cx = 90, cy = 90, strokeW = 26;
  const circumference = 2 * Math.PI * r;
  let offset = 0;
  const segments = entries
    .filter(([, v]) => v > 0)
    .map(([key, v]) => {
      const frac = v / total;
      const len = frac * circumference;
      const seg = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${STATUS_COLOR[key]}"
        stroke-width="${strokeW}" stroke-dasharray="${len} ${circumference - len}"
        stroke-dashoffset="${-offset}" transform="rotate(-90 ${cx} ${cy})"
        data-key="${key}" data-value="${v}" class="donut-seg" />`;
      offset += len;
      return seg;
    })
    .join('');

  wrap.innerHTML = `
    <div style="position:relative">
      <svg width="180" height="180" viewBox="0 0 180 180">
        ${segments}
        <text x="${cx}" y="${cy - 4}" text-anchor="middle" font-size="22" font-weight="700" fill="var(--text-primary)">${total}</text>
        <text x="${cx}" y="${cy + 16}" text-anchor="middle" font-size="11" fill="var(--text-muted)">scans</text>
      </svg>
      <div class="donut-tooltip" id="donut-tooltip"></div>
    </div>
    <div class="legend">
      ${entries.map(([key, v]) => `
        <div class="legend-item">
          <span class="legend-dot" style="background:${STATUS_COLOR[key]}"></span>
          ${key} (${v})
        </div>`).join('')}
    </div>
  `;

  const tooltip = document.getElementById('donut-tooltip');
  wrap.querySelectorAll('.donut-seg').forEach((seg) => {
    seg.addEventListener('mousemove', (e) => {
      tooltip.style.display = 'block';
      tooltip.textContent = `${seg.dataset.key}: ${seg.dataset.value} (${Math.round((seg.dataset.value / total) * 100)}%)`;
      const rect = wrap.getBoundingClientRect();
      tooltip.style.left = e.clientX - rect.left + 10 + 'px';
      tooltip.style.top = e.clientY - rect.top + 10 + 'px';
    });
    seg.addEventListener('mouseleave', () => { tooltip.style.display = 'none'; });
  });
}

function renderBarChart(timeline) {
  const wrap = document.getElementById('bar-chart');
  const max = Math.max(...timeline.map((d) => d.count), 1);
  const w = 360, h = 180, padL = 24, padB = 24, padT = 10;
  const chartH = h - padB - padT;
  const barW = (w - padL - 10) / timeline.length;

  const bars = timeline
    .map((d, i) => {
      const barH = (d.count / max) * chartH;
      const x = padL + i * barW + barW * 0.15;
      const y = padT + (chartH - barH);
      const bw = barW * 0.7;
      return `<rect x="${x}" y="${y}" width="${bw}" height="${Math.max(barH, 1)}" rx="4" fill="${SEQ_BLUE[500]}"
        class="bar-seg" data-date="${d.date}" data-count="${d.count}" />`;
    })
    .join('');

  const gridlines = [0, 0.5, 1]
    .map((f) => {
      const y = padT + chartH * (1 - f);
      return `<line x1="${padL}" y1="${y}" x2="${w - 6}" y2="${y}" stroke="var(--gridline)" stroke-width="1" />`;
    })
    .join('');

  const labels = timeline
    .map((d, i) => {
      const x = padL + i * barW + barW / 2;
      const day = d.date.slice(5).replace('-', '/');
      return `<text x="${x}" y="${h - 6}" text-anchor="middle" font-size="9" fill="var(--text-muted)">${day}</text>`;
    })
    .join('');

  wrap.innerHTML = `
    <div style="position:relative">
      <svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}">
        ${gridlines}
        ${bars}
        ${labels}
      </svg>
      <div class="bar-tooltip" id="bar-tooltip"></div>
    </div>
  `;

  const tooltip = document.getElementById('bar-tooltip');
  wrap.querySelectorAll('.bar-seg').forEach((bar) => {
    bar.addEventListener('mousemove', (e) => {
      tooltip.style.display = 'block';
      tooltip.textContent = `${bar.dataset.date}: ${bar.dataset.count} scan(s)`;
      const rect = wrap.getBoundingClientRect();
      tooltip.style.left = e.clientX - rect.left + 10 + 'px';
      tooltip.style.top = e.clientY - rect.top + 10 + 'px';
    });
    bar.addEventListener('mouseleave', () => { tooltip.style.display = 'none'; });
  });
}

function renderAlerts(alerts) {
  const list = document.getElementById('alerts-list');
  if (!alerts.length) {
    list.innerHTML = '<div class="empty-state">No malicious indicators detected yet.</div>';
    return;
  }
  list.innerHTML = alerts
    .map(
      (a) => `
      <div class="alert-row">
        <span class="badge">&#9888;</span>
        <span class="value">${escapeHtml(a.value)}</span>
        <span class="time">${new Date(a.timestamp).toLocaleString()}</span>
      </div>`
    )
    .join('');
}

// ---------- History ----------
async function loadHistory() {
  const query = document.getElementById('history-search').value.trim();
  const type = document.getElementById('history-type').value;
  const severity = document.getElementById('history-severity').value;
  const params = new URLSearchParams();
  if (query) params.set('query', query);
  if (type) params.set('type', type);
  if (severity) params.set('severity', severity);

  const rows = await fetch(`/api/history?${params.toString()}`).then((r) => r.json());
  const body = document.getElementById('history-body');
  if (!rows.length) {
    body.innerHTML = '<tr><td colspan="5" class="empty-state">No matching history.</td></tr>';
    return;
  }
  body.innerHTML = rows
    .map(
      (r) => `
      <tr>
        <td>${new Date(r.timestamp).toLocaleString()}</td>
        <td>${r.type.toUpperCase()}</td>
        <td class="value-cell">${escapeHtml(r.value)}</td>
        <td>${r.score}</td>
        <td><span class="sev-tag ${r.severity}">${r.severity}</span></td>
      </tr>`
    )
    .join('');
}

let searchDebounce;
document.getElementById('history-search').addEventListener('input', () => {
  clearTimeout(searchDebounce);
  searchDebounce = setTimeout(loadHistory, 250);
});
document.getElementById('history-type').addEventListener('change', loadHistory);
document.getElementById('history-severity').addEventListener('change', loadHistory);
document.getElementById('history-clear').addEventListener('click', async () => {
  if (!confirm('Clear all scan history? This cannot be undone.')) return;
  await fetch('/api/history', { method: 'DELETE' });
  loadHistory();
});

document.getElementById('history-seed').addEventListener('click', async () => {
  const status = document.getElementById('seed-status');
  const btn = document.getElementById('history-seed');
  btn.disabled = true;
  status.textContent = 'Running sample indicators through the analyzer and backdating results...';
  try {
    const res = await fetch('/api/demo/seed', { method: 'POST' });
    const data = await res.json();
    status.textContent = `Added ${data.added} scans spanning the last 7 days.`;
    loadHistory();
  } catch (err) {
    status.textContent = 'Seeding failed: ' + err.message;
  } finally {
    btn.disabled = false;
  }
});

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str ?? '';
  return div.innerHTML;
}

checkSession();
