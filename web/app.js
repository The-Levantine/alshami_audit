const form = document.getElementById('scan-form');
const urlInput = document.getElementById('url');
const scanBtn = document.getElementById('scan-btn');
const statusEl = document.getElementById('status');
const resultsEl = document.getElementById('results');
const liveStatus = document.getElementById('live-status');

function setStatus(message, isError = false) {
  statusEl.textContent = message;
  statusEl.classList.toggle('error', Boolean(isError));
}

function setLiveStatus(label, state = 'ok') {
  if (!liveStatus) return;
  liveStatus.className = `chip ${state}`.trim();
  const text = liveStatus.querySelector('.chip-text');
  if (text) {
    text.textContent = label;
  } else {
    liveStatus.textContent = label;
  }
}

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function pill(text, kind) {
  return `<span class="pill ${kind}">${escapeHtml(text)}</span>`;
}

function renderWarnings(warnings) {
  const list = document.getElementById('warnings-list');
  const empty = document.getElementById('warnings-empty');
  list.innerHTML = '';
  if (!warnings || warnings.length === 0) {
    empty.style.display = 'block';
    return;
  }
  empty.style.display = 'none';
  for (const warning of warnings) {
    const li = document.createElement('li');
    li.textContent = warning;
    list.appendChild(li);
  }
}

function renderHeaders(findings) {
  const container = document.getElementById('headers');
  if (!findings || findings.length === 0) {
    container.innerHTML = '<div class="muted">No header findings.</div>';
    return;
  }
  container.innerHTML = findings.map((f, idx) => {
    const status = f.passed ? pill('PASS', 'pass') : pill('FAIL', 'fail');
    const sev = pill(f.severity || 'info', 'info');
    const snippetId = `hdr-snippet-${idx}`;
    const snippet = f.remediation_snippet
      ? `
        <div class="snippet-wrap">
          <div class="small">Remediation snippet</div>
          <pre id="${snippetId}">${escapeHtml(f.remediation_snippet)}</pre>
          <div class="snippet-actions">
            <button type="button" class="secondary" data-copy-target="${snippetId}">Copy snippet</button>
          </div>
        </div>`
      : '';
    return `
      <div class="finding">
        <div class="finding-head">
          <span class="finding-name">${escapeHtml(f.name)}</span>
          ${status}
          ${sev}
        </div>
        <div>${escapeHtml(f.summary || '')}</div>
        ${snippet}
      </div>`;
  }).join('');
}

function renderCookies(cookies) {
  const container = document.getElementById('cookies');
  if (!cookies || cookies.length === 0) {
    container.innerHTML = '<div class="muted">No cookies observed in the response.</div>';
    return;
  }
  const rows = cookies.map((c) => {
    const status = (!c.issues || c.issues.length === 0) ? pill('OK', 'pass') : pill('ISSUES', 'fail');
    const issues = (c.issues && c.issues.length)
      ? `<ul class="clean">${c.issues.map((i) => `<li>${escapeHtml(i)}</li>`).join('')}</ul>`
      : '<span class="muted">None</span>';
    return `
      <tr>
        <td>${escapeHtml(c.name)}</td>
        <td>${status}</td>
        <td>${c.secure ? 'Yes' : 'No'}</td>
        <td>${c.httponly ? 'Yes' : 'No'}</td>
        <td>${escapeHtml(c.samesite ?? 'missing')}</td>
        <td>${issues}</td>
      </tr>`;
  }).join('');

  container.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>Name</th>
          <th>Status</th>
          <th>Secure</th>
          <th>HttpOnly</th>
          <th>SameSite</th>
          <th>Issues</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>`;
}

function renderTls(tls) {
  const container = document.getElementById('tls');
  if (!tls) {
    container.innerHTML = '<div class="muted">No TLS summary (target may be HTTP).</div>';
    return;
  }
  const status = tls.ok ? pill('OK', 'pass') : pill('FAIL', 'fail');
  const rows = [
    ['Status', status, true],
    ['Protocol', tls.protocol],
    ['Cipher', tls.cipher],
    ['Subject', tls.certificate_subject],
    ['Issuer', tls.certificate_issuer],
    ['Expires', tls.certificate_expires_at],
    ['Days until expiry', tls.days_until_expiry],
    ['Hostname matches', typeof tls.hostname_matches === 'boolean' ? (tls.hostname_matches ? 'Yes' : 'No') : null],
    ['Error', tls.error],
  ].filter(([, value]) => value !== null && value !== undefined && value !== '');

  container.innerHTML = `
    <dl class="tls-kv">
      ${rows.map(([label, value, isHtml]) => `
        <dt>${escapeHtml(label)}</dt>
        <dd>${isHtml ? value : escapeHtml(String(value))}</dd>
      `).join('')}
    </dl>`;
}

function renderReport(report) {
  const badge = document.getElementById('grade-badge');
  badge.textContent = report.grade || '-';
  badge.className = `badge ${report.grade || ''}`.trim();
  document.getElementById('score').textContent = report.score ?? '-';
  document.getElementById('target-url').textContent = report.target_url || '-';
  document.getElementById('normalized-url').textContent = report.normalized_url || '-';
  renderWarnings(report.warnings || []);
  renderHeaders(report.headers || []);
  renderCookies(report.cookies || []);
  renderTls(report.tls || null);
  resultsEl.classList.remove('hidden');
}

async function copyText(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.left = '-9999px';
  document.body.appendChild(ta);
  ta.select();
  document.execCommand('copy');
  document.body.removeChild(ta);
}

document.addEventListener('click', async (event) => {
  const btn = event.target.closest('[data-copy-target]');
  if (!btn) return;
  const id = btn.getAttribute('data-copy-target');
  const el = document.getElementById(id);
  if (!el) return;
  const text = el.textContent || '';
  try {
    await copyText(text);
    const original = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = original; }, 1200);
  } catch (_err) {
    setStatus('Could not copy snippet to clipboard.', true);
  }
});

document.querySelectorAll('[data-preset]').forEach((btn) => {
  btn.addEventListener('click', () => {
    if (scanBtn.disabled) return;
    urlInput.value = btn.getAttribute('data-preset') || '';
    urlInput.focus();
    if (typeof form.requestSubmit === 'function') {
      form.requestSubmit(scanBtn);
    } else {
      form.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    }
  });
});

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const url = urlInput.value.trim();
  if (!url) {
    setStatus('Enter a target URL.', true);
    setLiveStatus('Error', 'err');
    return;
  }

  scanBtn.disabled = true;
  setLiveStatus('Scanning', 'busy');
  setStatus('Scanning target...');
  try {
    const response = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = data && data.detail ? data.detail : `Scan failed (HTTP ${response.status})`;
      throw new Error(detail);
    }

    renderReport(data);
    setStatus('Scan complete.');
    setLiveStatus('Online', 'ok');
  } catch (err) {
    resultsEl.classList.add('hidden');
    setStatus(err && err.message ? err.message : 'Scan failed.', true);
    setLiveStatus('Error', 'err');
  } finally {
    scanBtn.disabled = false;
  }
});

setLiveStatus('Online', 'ok');
