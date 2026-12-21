(() => {
  'use strict';

  const STORAGE_KEY = 'ntm_billing_pwa_state_v3';

  const FACTORY_SETTINGS = {
    millName: 'M/S Nazmul Twisting Mills',
    address: 'Telkupi, Ward No. 7, Sirajganj Sadar, Sirajganj-6700, Bangladesh',
    mobile: '01516591993',
    rateMain: 45.0,
    rateDrum: 28.0,
    rateKun: 19.0,
    rateCustomer: 23.0,
    rateBasis: 1, // 1 = direct Prod * Rate (matches Bill_Calculator.py), 10 = per 10 lb unit
    defaultMainNames: ['Saddam', 'Nazmul'],
    defaultDrumNames: ['Ayesha', 'Rasheda'],
    defaultKunNames: ['Karim'],
    defaultDriverNames: ['Delivery Driver'],
    lockEnabled: false,
    lockSalt: '',
    lockHash: ''
  };

  function uid() {
    if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
    return 'id-' + Date.now() + '-' + Math.random().toString(16).slice(2);
  }

  function todayISO() {
    const d = new Date();
    const tzOff = d.getTimezoneOffset() * 60000;
    return new Date(d.getTime() - tzOff).toISOString().slice(0, 10);
  }

  function num(v) {
    const n = parseFloat(v);
    return Number.isFinite(n) ? n : 0;
  }

  function fmt(v) {
    return num(v).toLocaleString('en-BD', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }

  function tk(v) {
    return '৳ ' + fmt(v);
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function keyName(name) {
    return String(name ?? '').trim().toLowerCase();
  }

  function defaultState() {
    return {
      settings: { ...FACTORY_SETTINGS },
      bills: [],
      customers: [],
      expenses: []
    };
  }

  function loadState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return defaultState();
      const parsed = JSON.parse(raw);
      return {
        settings: { ...FACTORY_SETTINGS, ...(parsed.settings || {}) },
        bills: Array.isArray(parsed.bills) ? parsed.bills : [],
        customers: Array.isArray(parsed.customers) ? parsed.customers : [],
        expenses: Array.isArray(parsed.expenses) ? parsed.expenses : []
      };
    } catch {
      return defaultState();
    }
  }

  let state = loadState();
  let editingBillId = null;
  let draft = createDefaultDraft();

  function saveState() {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  }

  function createDefaultDraft() {
    const s = state.settings;
    return {
      date: todayISO(),
      cycleLabel: '',
      rateBasis: Number(s.rateBasis) || 1,
      autoSyncDrum: true,
      autoSyncKun: true,
      main: s.defaultMainNames.map((n) => ({ id: uid(), name: n, production: 0 })),
      drum: s.defaultDrumNames.map((n) => ({ id: uid(), name: n, production: 0 })),
      kun: s.defaultKunNames.map((n) => ({ id: uid(), name: n, production: 0 })),
      drivers: [],
      adjustments: {} // keyName -> { taken: 0, bonus: 0, rounding: 0 }
    };
  }

  function createBlankDraft() {
    return {
      date: todayISO(),
      cycleLabel: '',
      rateBasis: Number(state.settings.rateBasis) || 1,
      autoSyncDrum: true,
      autoSyncKun: true,
      main: [{ id: uid(), name: '', production: 0 }],
      drum: [{ id: uid(), name: '', production: 0 }],
      kun: [{ id: uid(), name: '', production: 0 }],
      drivers: [],
      adjustments: {}
    };
  }

  // -------------------- Toast --------------------
  let toastTimer = null;
  function toast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 2600);
  }

  // -------------------- Crypto Helpers (Offline Lock & Encrypted Backup) --------------------
  function bufToB64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function b64ToBuf(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }
  async function sha256Hex(str) {
    if (window.crypto && crypto.subtle) {
      const data = new TextEncoder().encode(str);
      const hash = await crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(hash)).map((b) => b.toString(16).padStart(2, '0')).join('');
    }
    // Simple deterministic fallback if subtle unavailable in insecure context
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return ('00000000' + (h >>> 0).toString(16)).slice(-8);
  }

  async function encryptJson(obj, password) {
    if (!(window.crypto && crypto.subtle)) {
      throw new Error('Encrypted backups require HTTPS or localhost.');
    }
    const enc = new TextEncoder();
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const keyMat = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
      keyMat,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt']
    );
    const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
    return {
      encrypted: true,
      app: 'ntm-billing-pwa',
      version: 3,
      salt: bufToB64(salt),
      iv: bufToB64(iv),
      data: bufToB64(cipher)
    };
  }

  async function decryptJson(payload, password) {
    if (!(window.crypto && crypto.subtle)) {
      throw new Error('Decrypting backups requires HTTPS or localhost.');
    }
    const enc = new TextEncoder();
    const salt = new Uint8Array(b64ToBuf(payload.salt));
    const iv = new Uint8Array(b64ToBuf(payload.iv));
    const keyMat = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
      keyMat,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, b64ToBuf(payload.data));
    return JSON.parse(new TextDecoder().decode(plain));
  }

  // -------------------- Navigation --------------------
  function switchTab(tab) {
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
    document.querySelectorAll('.nav-item').forEach((n) => n.classList.remove('active'));
    const panel = document.getElementById('tab-' + tab);
    if (panel) panel.classList.add('active');
    const navBtn = document.querySelector('.nav-item[data-tab="' + tab + '"]');
    if (navBtn) navBtn.classList.add('active');

    if (tab === 'dashboard') renderDashboard();
    if (tab === 'billing') renderBilling();
    if (tab === 'customers') renderCustomers();
    if (tab === 'expenses') renderExpenses();
    if (tab === 'history') renderHistory();
    if (tab === 'settings') renderSettings();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  // -------------------- Billing Computation (mirrors Bill_Calculator.py + extras) --------------------
  function applyAutoSync() {
    if (draft.autoSyncDrum && draft.drum.length === draft.main.length) {
      for (let i = 0; i < draft.drum.length; i++) {
        draft.drum[i].production = num(draft.main[i].production);
      }
    }
    if (draft.autoSyncKun && draft.kun.length === 1) {
      const totalMain = draft.main.reduce((acc, r) => acc + num(r.production), 0);
      draft.kun[0].production = Number(totalMain.toFixed(2));
    }
  }

  function computeBill(d, ratesOverride) {
    const s = ratesOverride || {
      rateMain: state.settings.rateMain,
      rateDrum: state.settings.rateDrum,
      rateKun: state.settings.rateKun
    };
    const basis = Number(d.rateBasis) || 1;
    const baseRows = [];

    (d.main || []).forEach((r) => {
      const prod = num(r.production);
      const gross = (prod / basis) * num(s.rateMain);
      if (String(r.name || '').trim() || prod > 0) {
        baseRows.push({
          type: 'Machine',
          name: String(r.name || 'Unnamed').trim(),
          production: prod,
          rate: num(s.rateMain),
          gross: Number(gross.toFixed(2)),
          note: ''
        });
      }
    });

    (d.drum || []).forEach((r) => {
      const prod = num(r.production);
      const gross = (prod / basis) * num(s.rateDrum);
      if (String(r.name || '').trim() || prod > 0) {
        baseRows.push({
          type: 'Drum',
          name: String(r.name || 'Unnamed').trim(),
          production: prod,
          rate: num(s.rateDrum),
          gross: Number(gross.toFixed(2)),
          note: ''
        });
      }
    });

    (d.kun || []).forEach((r) => {
      const prod = num(r.production);
      const gross = (prod / basis) * num(s.rateKun);
      if (String(r.name || '').trim() || prod > 0) {
        baseRows.push({
          type: 'Kun',
          name: String(r.name || 'Unnamed').trim(),
          production: prod,
          rate: num(s.rateKun),
          gross: Number(gross.toFixed(2)),
          note: ''
        });
      }
    });

    (d.drivers || []).forEach((r) => {
      const amt = num(r.amount);
      if (String(r.name || '').trim() || amt > 0) {
        baseRows.push({
          type: 'Delivery',
          name: String(r.name || 'Delivery Driver').trim(),
          production: null,
          rate: null,
          gross: Number(amt.toFixed(2)),
          note: String(r.note || '').trim()
        });
      }
    });

    // Group same worker names so Taken/Bonus/Rounding apply ONCE per person
    const groups = new Map();
    const order = [];
    baseRows.forEach((r) => {
      const k = keyName(r.name);
      if (!groups.has(k)) {
        groups.set(k, []);
        order.push(k);
      }
      groups.get(k).push(r);
    });

    const displayRows = [];
    const personSummaries = [];
    let totalProdMain = 0;
    let totalGross = 0;
    let totalBonus = 0;
    let totalRounding = 0;
    let totalTaken = 0;
    let totalDue = 0;

    baseRows.forEach((r) => {
      if (r.type === 'Machine') totalProdMain += num(r.production);
    });

    order.forEach((k) => {
      const grp = groups.get(k);
      const displayName = grp[0].name;
      const adj = (d.adjustments && d.adjustments[k]) || { taken: 0, bonus: 0, rounding: 0 };
      const pGross = grp.reduce((acc, x) => acc + num(x.gross), 0);
      const pBonus = num(adj.bonus);
      const pRound = num(adj.rounding);
      const pTaken = num(adj.taken);
      const pNet = pGross + pBonus + pRound;
      const pDue = pNet - pTaken;

      totalGross += pGross;
      totalBonus += pBonus;
      totalRounding += pRound;
      totalTaken += pTaken;
      totalDue += pDue;

      personSummaries.push({
        key: k,
        name: displayName,
        roles: grp.map((x) => x.type),
        gross: Number(pGross.toFixed(2)),
        bonus: Number(pBonus.toFixed(2)),
        rounding: Number(pRound.toFixed(2)),
        taken: Number(pTaken.toFixed(2)),
        netPayable: Number(pNet.toFixed(2)),
        due: Number(pDue.toFixed(2))
      });

      const multiple = grp.length > 1;
      grp.forEach((r) => {
        displayRows.push({
          ...r,
          isTotal: false,
          bonus: multiple ? null : pBonus,
          rounding: multiple ? null : pRound,
          taken: multiple ? null : pTaken,
          due: multiple ? null : pDue
        });
      });

      if (multiple) {
        displayRows.push({
          type: 'TOTAL',
          name: displayName,
          production: null,
          rate: null,
          gross: Number(pGross.toFixed(2)),
          bonus: Number(pBonus.toFixed(2)),
          rounding: Number(pRound.toFixed(2)),
          taken: Number(pTaken.toFixed(2)),
          due: Number(pDue.toFixed(2)),
          note: '',
          isTotal: true
        });
      }
      displayRows.push({ isGap: true });
    });

    return {
      basis,
      displayRows,
      personSummaries,
      totals: {
        machineProduction: Number(totalProdMain.toFixed(2)),
        gross: Number(totalGross.toFixed(2)),
        bonus: Number(totalBonus.toFixed(2)),
        rounding: Number(totalRounding.toFixed(2)),
        netPayable: Number((totalGross + totalBonus + totalRounding).toFixed(2)),
        taken: Number(totalTaken.toFixed(2)),
        due: Number(totalDue.toFixed(2))
      }
    };
  }

  function renderBillTableHtml(computed, allowSlip = false, billRef = null) {
    if (!computed.displayRows.length) {
      return '<div class="empty-state">Add workers, production (lb), or delivery driver amounts above to preview the bill.</div>';
    }
    const basisTxt = computed.basis === 10 ? '/10lb' : '/lb';
    let html = '<table><thead><tr>' +
      '<th>Type</th><th>Name</th><th class="num">Prod(lb)</th><th class="num">Rate</th>' +
      '<th class="num">Gross</th><th class="num">Bonus/Adj</th><th class="num">Taken</th><th class="num">Due</th>';
    if (allowSlip) html += '<th class="num">Slip</th>';
    html += '</tr></thead><tbody>';

    computed.displayRows.forEach((r) => {
      if (r.isGap) {
        html += `<tr class="row-gap"><td colspan="${allowSlip ? 9 : 8}"></td></tr>`;
        return;
      }
      const cls = r.isTotal ? 'row-subtotal' : '';
      const prodStr = r.production !== null ? fmt(r.production) : '—';
      const rateStr = r.rate !== null ? fmt(r.rate) + (r.type === 'Delivery' ? '' : basisTxt) : (r.type === 'Delivery' ? 'Manual' : '—');
      const adjVal = r.bonus !== null ? (num(r.bonus) + num(r.rounding)) : null;
      const adjStr = adjVal !== null ? (adjVal === 0 ? '0.00' : (adjVal > 0 ? '+' : '') + fmt(adjVal)) : '—';
      const takenStr = r.taken !== null ? fmt(r.taken) : '—';
      const dueStr = r.due !== null ? fmt(r.due) : '—';
      const noteHtml = r.note ? `<br><span class="muted small">${esc(r.note)}</span>` : '';

      html += `<tr class="${cls}">
        <td>${esc(r.type)}</td>
        <td>${esc(r.name)}${noteHtml}</td>
        <td class="num">${prodStr}</td>
        <td class="num">${rateStr}</td>
        <td class="num">${fmt(r.gross)}</td>
        <td class="num">${adjStr}</td>
        <td class="num">${takenStr}</td>
        <td class="num">${dueStr}</td>`;
      if (allowSlip) {
        const showBtn = r.isTotal || r.due !== null;
        html += `<td class="num">${showBtn ? `<button class="btn btn-ghost btn-sm slip-btn" data-person="${esc(keyName(r.name))}" data-bill="${esc(billRef || '')}">Slip</button>` : ''}</td>`;
      }
      html += '</tr>';
    });

    const t = computed.totals;
    const totalAdj = t.bonus + t.rounding;
    html += `<tr class="row-grand">
      <td colspan="2">GRAND TOTAL</td>
      <td class="num">${fmt(t.machineProduction)}</td>
      <td class="num">—</td>
      <td class="num">${fmt(t.gross)}</td>
      <td class="num">${totalAdj >= 0 && totalAdj !== 0 ? '+' : ''}${fmt(totalAdj)}</td>
      <td class="num">${fmt(t.taken)}</td>
      <td class="num">${fmt(t.due)}</td>
      ${allowSlip ? '<td></td>' : ''}
    </tr></tbody></table>`;
    return html;
  }

  // -------------------- Render Billing Tab --------------------
  function renderBilling() {
    applyAutoSync();
    const s = state.settings;
    document.getElementById('billingHeading').textContent = editingBillId ? 'Edit Saved Weekly Bill' : 'Weekly Labour Bill';
    document.getElementById('billDate').value = draft.date;
    document.getElementById('billCycleLabel').value = draft.cycleLabel || '';
    document.getElementById('billRateBasis').value = String(draft.rateBasis);
    document.getElementById('autoSyncDrum').checked = !!draft.autoSyncDrum;
    document.getElementById('autoSyncKun').checked = !!draft.autoSyncKun;

    const suffix = Number(draft.rateBasis) === 10 ? '/ 10 lb unit' : '/ lb';
    document.getElementById('lblRateMain').textContent = tk(s.rateMain);
    document.getElementById('lblRateDrum').textContent = tk(s.rateDrum);
    document.getElementById('lblRateKun').textContent = tk(s.rateKun);
    document.querySelectorAll('.basis-suffix').forEach((el) => (el.textContent = suffix));

    renderWorkerSection('machineRows', 'main', 'Main', false);
    renderWorkerSection('drumRows', 'drum', 'Drum', draft.autoSyncDrum && draft.drum.length === draft.main.length);
    renderWorkerSection('kunRows', 'kun', 'Kun', draft.autoSyncKun && draft.kun.length === 1);
    renderDriverSection();
    renderLivePreviewOnly();
  }

  function renderWorkerSection(containerId, listKey, label, lockedAuto) {
    const container = document.getElementById(containerId);
    const items = draft[listKey];
    if (!items.length) {
      container.innerHTML = `<div class="muted small">No ${label} workers added.</div>`;
      return;
    }
    container.innerHTML = items.map((r, idx) => `
      <div class="entry-row">
        <div class="field">
          <label><span class="slot-badge">${label} #${idx + 1}</span> Worker Name</label>
          <input type="text" data-sec="${listKey}" data-id="${r.id}" data-field="name" value="${esc(r.name)}" placeholder="Worker name" />
        </div>
        <div class="field">
          <label>Production (lb) ${lockedAuto ? '• Auto' : ''}</label>
          <input type="number" step="0.01" min="0" data-sec="${listKey}" data-id="${r.id}" data-field="production" value="${r.production ? esc(r.production) : ''}" placeholder="0.00" ${lockedAuto ? 'readonly' : ''} />
        </div>
        <button type="button" class="icon-btn" data-remove-sec="${listKey}" data-id="${r.id}" title="Remove">✕</button>
      </div>
    `).join('');
  }

  function renderDriverSection() {
    const container = document.getElementById('driverRows');
    if (!draft.drivers.length) {
      container.innerHTML = '<div class="muted small">No delivery drivers added for this cycle. Click <strong>+ Add Driver</strong> to enter a manual Taka bill.</div>';
      return;
    }
    container.innerHTML = draft.drivers.map((r, idx) => `
      <div class="entry-row driver-row">
        <div class="field">
          <label><span class="slot-badge">Driver #${idx + 1}</span> Name</label>
          <input type="text" data-sec="drivers" data-id="${r.id}" data-field="name" value="${esc(r.name)}" placeholder="Driver name" />
        </div>
        <div class="field">
          <label>Amount (৳ Manual)</label>
          <input type="number" step="0.01" min="0" data-sec="drivers" data-id="${r.id}" data-field="amount" value="${r.amount ? esc(r.amount) : ''}" placeholder="0.00" />
        </div>
        <div class="field driver-note-field">
          <label>Trip / Note</label>
          <input type="text" data-sec="drivers" data-id="${r.id}" data-field="note" value="${esc(r.note || '')}" placeholder="e.g., 2 trips" />
        </div>
        <div class="remove-btn-wrap">
          <button type="button" class="icon-btn" data-remove-sec="drivers" data-id="${r.id}" title="Remove">✕</button>
        </div>
      </div>
    `).join('');
  }

  function renderLivePreviewOnly() {
    applyAutoSync();
    // Sync readonly inputs visually if auto-sync updated values
    if (draft.autoSyncDrum && draft.drum.length === draft.main.length) {
      draft.drum.forEach((r) => {
        const inp = document.querySelector(`input[data-sec="drum"][data-id="${r.id}"][data-field="production"]`);
        if (inp) inp.value = r.production ? r.production : '';
      });
    }
    if (draft.autoSyncKun && draft.kun.length === 1) {
      const r = draft.kun[0];
      const inp = document.querySelector(`input[data-sec="kun"][data-id="${r.id}"][data-field="production"]`);
      if (inp) inp.value = r.production ? r.production : '';
    }

    const computed = computeBill(draft);

    // Per-person adjustments table
    const adjContainer = document.getElementById('personAdjustments');
    if (!computed.personSummaries.length) {
      adjContainer.innerHTML = '<div class="muted small">Adjustments appear once you add a worker or driver name.</div>';
    } else {
      let aHtml = '<table><thead><tr><th>Worker</th><th>Assigned Roles</th><th class="num">Gross (৳)</th><th class="num">Bonus (+)</th><th class="num">Rounding (±)</th><th class="num">Taken (-)</th><th class="num">Net Due (৳)</th></tr></thead><tbody>';
      computed.personSummaries.forEach((p) => {
        const adj = draft.adjustments[p.key] || { bonus: 0, rounding: 0, taken: 0 };
        aHtml += `<tr>
          <td><strong>${esc(p.name)}</strong></td>
          <td class="small muted">${esc(p.roles.join(', '))}</td>
          <td class="num">${fmt(p.gross)}</td>
          <td class="num"><input class="adj-input" type="number" step="0.01" min="0" data-adj-person="${esc(p.key)}" data-adj-field="bonus" value="${adj.bonus ? esc(adj.bonus) : ''}" placeholder="0" /></td>
          <td class="num"><input class="adj-input" type="number" step="0.01" data-adj-person="${esc(p.key)}" data-adj-field="rounding" value="${adj.rounding ? esc(adj.rounding) : ''}" placeholder="0" /></td>
          <td class="num"><input class="adj-input" type="number" step="0.01" min="0" data-adj-person="${esc(p.key)}" data-adj-field="taken" value="${adj.taken ? esc(adj.taken) : ''}" placeholder="0" /></td>
          <td class="num"><strong>${fmt(p.due)}</strong></td>
        </tr>`;
      });
      aHtml += '</tbody></table>';
      adjContainer.innerHTML = aHtml;
    }

    // Preview table + summary strip
    document.getElementById('previewMeta').textContent = `${draft.date}${draft.cycleLabel ? ' • ' + draft.cycleLabel : ''}`;
    document.getElementById('liveBillPreview').innerHTML = renderBillTableHtml(computed, true, 'draft');
    const t = computed.totals;
    document.getElementById('liveSummaryStrip').innerHTML = `
      <div class="sum-box"><span class="sum-label">Main Output</span><span class="sum-val">${fmt(t.machineProduction)} lb</span></div>
      <div class="sum-box"><span class="sum-label">Gross Wages</span><span class="sum-val">${tk(t.gross)}</span></div>
      <div class="sum-box"><span class="sum-label">Bonus / Round</span><span class="sum-val">${(t.bonus + t.rounding >= 0 && t.bonus + t.rounding !== 0 ? '+' : '')}${tk(t.bonus + t.rounding)}</span></div>
      <div class="sum-box"><span class="sum-label">Taken (Adv.)</span><span class="sum-val">${tk(t.taken)}</span></div>
      <div class="sum-box"><span class="sum-label">Total Due</span><span class="sum-val ${t.due > 0 ? 'due' : 'ok'}">${tk(t.due)}</span></div>
    `;
  }

  // -------------------- Export Helpers --------------------
  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function csvCell(v) {
    const s = String(v ?? '');
    if (/[",\n]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
    return s;
  }

  function formatTxtBill(computed, dateStr, cycleLabel) {
    const s = state.settings;
    const padR = (str, w) => String(str).slice(0, w).padEnd(w, ' ');
    const padL = (str, w) => String(str).slice(0, w).padStart(w, ' ');
    const lineLen = 10 + 14 + 11 + 10 + 12 + 11 + 12 + 12 + 8;
    const out = [];
    out.push(s.millName);
    out.push(s.address);
    out.push('Mobile: ' + s.mobile);
    out.push('Bill Date: ' + dateStr + (cycleLabel ? ' | ' + cycleLabel : ''));
    out.push('='.repeat(lineLen));
    out.push('');
    out.push([
      padR('Type', 10), padR('Name', 14), padL('Prod(lb)', 11), padL('Rate', 10),
      padL('Gross', 12), padL('Bonus/Adj', 11), padL('Taken', 12), padL('Due', 12)
    ].join(' '));
    out.push('-'.repeat(lineLen));

    computed.displayRows.forEach((r) => {
      if (r.isGap) { out.push(''); return; }
      const adjVal = r.bonus !== null ? (num(r.bonus) + num(r.rounding)) : null;
      out.push([
        padR(r.type, 10),
        padR(r.name, 14),
        padL(r.production !== null ? fmt(r.production) : '-', 11),
        padL(r.rate !== null ? fmt(r.rate) : (r.type === 'Delivery' ? 'Manual' : '-'), 10),
        padL(fmt(r.gross), 12),
        padL(adjVal !== null ? fmt(adjVal) : '-', 11),
        padL(r.taken !== null ? fmt(r.taken) : '-', 12),
        padL(r.due !== null ? fmt(r.due) : '-', 12)
      ].join(' '));
    });

    const t = computed.totals;
    out.push('-'.repeat(lineLen));
    out.push([
      padR('TOTAL', 25),
      padL(fmt(t.machineProduction), 11),
      padL('-', 10),
      padL(fmt(t.gross), 12),
      padL(fmt(t.bonus + t.rounding), 11),
      padL(fmt(t.taken), 12),
      padL(fmt(t.due), 12)
    ].join(' '));
    out.push('');
    out.push('='.repeat(lineLen));
    out.push('Generated by ' + s.millName + ' Labour Billing PWA');
    return out.join('\n');
  }

  function billToCsv(computed, dateStr, cycleLabel) {
    const rows = [['Date', 'Cycle', 'Type', 'Name', 'Prod(lb)', 'Rate', 'Gross(BDT)', 'Bonus(BDT)', 'Rounding(BDT)', 'Taken(BDT)', 'Due(BDT)', 'Note']];
    computed.displayRows.forEach((r) => {
      if (r.isGap) return;
      rows.push([
        dateStr, cycleLabel || '', r.type, r.name,
        r.production !== null ? r.production : '',
        r.rate !== null ? r.rate : '',
        r.gross,
        r.bonus !== null ? r.bonus : '',
        r.rounding !== null ? r.rounding : '',
        r.taken !== null ? r.taken : '',
        r.due !== null ? r.due : '',
        r.note || ''
      ]);
    });
    return rows.map((row) => row.map(csvCell).join(',')).join('\n');
  }

  function printDocument(title, subtitle, bodyHtml) {
    const s = state.settings;
    const printArea = document.getElementById('printArea');
    printArea.innerHTML = `
      <div class="print-header">
        <h1>${esc(s.millName)}</h1>
        <p>${esc(s.address)} • Mobile: ${esc(s.mobile)}</p>
        <p><strong>${esc(title)}</strong>${subtitle ? ' — ' + esc(subtitle) : ''}</p>
      </div>
      ${bodyHtml}
      <div class="print-footer">
        <span>Printed on ${esc(todayISO())}</span>
        <span>Authorized Signature: ______________________</span>
      </div>
    `;
    window.print();
  }

  function printWorkerSlip(billObj, personKey) {
    const computed = billObj.computed || computeBill(billObj.draft, billObj.rates);
    const person = computed.personSummaries.find((p) => p.key === personKey);
    if (!person) return;
    const rows = computed.displayRows.filter((r) => !r.isGap && !r.isTotal && keyName(r.name) === personKey);
    let html = `<p><strong>Worker:</strong> ${esc(person.name)} &nbsp;|&nbsp; <strong>Date:</strong> ${esc(billObj.date)} ${billObj.cycleLabel ? '&nbsp;|&nbsp; <strong>Cycle:</strong> ' + esc(billObj.cycleLabel) : ''}</p>`;
    html += '<table><thead><tr><th>Role / Machine</th><th class="num">Prod (lb)</th><th class="num">Rate</th><th class="num">Amount (৳)</th></tr></thead><tbody>';
    rows.forEach((r) => {
      html += `<tr><td>${esc(r.type)}${r.note ? ' (' + esc(r.note) + ')' : ''}</td><td class="num">${r.production !== null ? fmt(r.production) : '—'}</td><td class="num">${r.rate !== null ? fmt(r.rate) : 'Manual'}</td><td class="num">${fmt(r.gross)}</td></tr>`;
    });
    html += `<tr class="row-subtotal"><td colspan="3">Gross Earnings</td><td class="num">${fmt(person.gross)}</td></tr>`;
    if (person.bonus !== 0) html += `<tr><td colspan="3">Bonus</td><td class="num">+${fmt(person.bonus)}</td></tr>`;
    if (person.rounding !== 0) html += `<tr><td colspan="3">Rounding Adjustment</td><td class="num">${person.rounding > 0 ? '+' : ''}${fmt(person.rounding)}</td></tr>`;
    html += `<tr><td colspan="3">Taken / Advance Deducted</td><td class="num">-${fmt(person.taken)}</td></tr>`;
    html += `<tr class="row-grand"><td colspan="3">Net Payable Due</td><td class="num">৳ ${fmt(person.due)}</td></tr></tbody></table>`;
    printDocument('Worker Pay Slip', person.name, html);
  }

  // -------------------- Dashboard --------------------
  function renderDashboard() {
    const bills = [...state.bills].sort((a, b) => (b.date || '').localeCompare(a.date || ''));
    const latest = bills[0];
    document.getElementById('kpiOutput').textContent = latest ? fmt(latest.computed.totals.machineProduction) + ' lb' : '0.00 lb';
    document.getElementById('kpiOutputMeta').textContent = latest ? `Latest bill: ${latest.date}` : 'No saved bills yet';

    const totalDue = state.bills.reduce((acc, b) => acc + num(b.computed.totals.due), 0);
    document.getElementById('kpiDue').textContent = tk(totalDue);
    document.getElementById('kpiDueMeta').textContent = `${state.bills.length} saved weekly bill(s)`;

    const custRev = state.customers.filter((c) => c.type === 'delivery').reduce((a, c) => a + num(c.amount), 0);
    const custPaid = state.customers.filter((c) => c.type === 'payment').reduce((a, c) => a + num(c.amount), 0);
    document.getElementById('kpiReceivable').textContent = tk(custRev - custPaid);
    document.getElementById('kpiReceivableMeta').textContent = `Billed ${tk(custRev)} • Paid ${tk(custPaid)}`;

    const labourCost = state.bills.reduce((a, b) => a + num(b.computed.totals.netPayable), 0);
    const expTotal = state.expenses.reduce((a, e) => a + num(e.amount), 0);
    const netProfit = custRev - labourCost - expTotal;
    document.getElementById('kpiProfit').textContent = tk(netProfit);
    document.getElementById('kpiProfitMeta').textContent = `Rev − Labour (${tk(labourCost)}) − Exp (${tk(expTotal)})`;

    const recent = document.getElementById('recentBillsList');
    if (!bills.length) {
      recent.className = 'empty-state';
      recent.innerHTML = 'No weekly bills saved yet. Create your first bill under <strong>Bill</strong>.';
    } else {
      recent.className = '';
      recent.innerHTML = bills.slice(0, 5).map((b) => {
        const due = num(b.computed.totals.due);
        return `<div class="history-card" style="box-shadow:none;margin-bottom:8px;">
          <div class="history-top">
            <div>
              <div class="history-title">${esc(b.date)} ${b.cycleLabel ? '— ' + esc(b.cycleLabel) : ''}</div>
              <div class="history-meta">${fmt(b.computed.totals.machineProduction)} lb main output • ${b.computed.personSummaries.length} workers/drivers</div>
            </div>
            <span class="pill ${due > 0 ? 'pill-due' : 'pill-ok'}">${due > 0 ? 'Due ' + tk(due) : 'Settled'}</span>
          </div>
        </div>`;
      }).join('');
    }
    document.getElementById('lockTipCard').classList.toggle('hidden', !!state.settings.lockEnabled);
  }

  // -------------------- Customer Ledger --------------------
  function updateCustFormFields() {
    const type = document.getElementById('custType').value;
    const isPayment = type === 'payment';
    const isBeam = type === 'beam_in';
    document.getElementById('custWeightWrap').classList.toggle('hidden', isPayment);
    document.getElementById('custRateWrap').classList.toggle('hidden', isPayment || isBeam);
    document.getElementById('custAmountWrap').classList.toggle('hidden', isBeam);
    if (type === 'delivery') {
      const w = num(document.getElementById('custWeight').value);
      const r = num(document.getElementById('custRate').value);
      if (w > 0 && r > 0) document.getElementById('custAmount').value = (w * r).toFixed(2);
    }
  }

  function renderCustomers() {
    document.getElementById('lblCustomerRate').textContent = tk(state.settings.rateCustomer) + '/lb';
    if (!document.getElementById('custDate').value) document.getElementById('custDate').value = todayISO();
    if (!document.getElementById('custRate').value) document.getElementById('custRate').value = state.settings.rateCustomer;
    updateCustFormFields();

    const q = keyName(document.getElementById('customerSearch').value);
    const namesSet = new Set(state.customers.map((c) => c.name));
    document.getElementById('customerSuggestions').innerHTML = [...namesSet].map((n) => `<option value="${esc(n)}"></option>`).join('');

    // Group balances per customer
    const map = new Map();
    state.customers.forEach((c) => {
      const k = keyName(c.name);
      if (!map.has(k)) map.set(k, { name: c.name, beamsLb: 0, deliveredLb: 0, billed: 0, paid: 0 });
      const entry = map.get(k);
      if (c.type === 'beam_in') entry.beamsLb += num(c.weight);
      if (c.type === 'delivery') { entry.deliveredLb += num(c.weight); entry.billed += num(c.amount); }
      if (c.type === 'payment') entry.paid += num(c.amount);
    });

    const summaries = [...map.values()].filter((s) => !q || keyName(s.name).includes(q));
    const sumEl = document.getElementById('customerSummaryTable');
    if (!summaries.length) {
      sumEl.innerHTML = '<div class="empty-state">No customer balances yet.</div>';
    } else {
      let html = '<table><thead><tr><th>Customer</th><th class="num">Yarn In (lb)</th><th class="num">Delivered (lb)</th><th class="num">Yarn Bal (lb)</th><th class="num">Billed (৳)</th><th class="num">Paid (৳)</th><th class="num">Receivable (৳)</th></tr></thead><tbody>';
      summaries.forEach((x) => {
        const yBal = x.beamsLb - x.deliveredLb;
        const rec = x.billed - x.paid;
        html += `<tr>
          <td><strong>${esc(x.name)}</strong></td>
          <td class="num">${fmt(x.beamsLb)}</td>
          <td class="num">${fmt(x.deliveredLb)}</td>
          <td class="num">${fmt(yBal)}</td>
          <td class="num">${fmt(x.billed)}</td>
          <td class="num">${fmt(x.paid)}</td>
          <td class="num"><strong>${fmt(rec)}</strong></td>
        </tr>`;
      });
      html += '</tbody></table>';
      sumEl.innerHTML = html;
    }

    const filtered = [...state.customers]
      .sort((a, b) => (b.date || '').localeCompare(a.date || ''))
      .filter((c) => !q || keyName(c.name).includes(q) || keyName(c.note).includes(q) || keyName(c.date).includes(q));

    document.getElementById('custTxnCount').textContent = `${filtered.length} entr${filtered.length === 1 ? 'y' : 'ies'}`;
    const txnEl = document.getElementById('customerTxnTable');
    if (!filtered.length) {
      txnEl.innerHTML = '<div class="empty-state">No ledger transactions match.</div>';
    } else {
      const labelMap = { delivery: 'Delivery', beam_in: 'Beam In', payment: 'Payment' };
      const pillMap = { delivery: 'pill-info', beam_in: 'pill-gold', payment: 'pill-ok' };
      let html = '<table><thead><tr><th>Date</th><th>Customer</th><th>Type</th><th class="num">Weight (lb)</th><th class="num">Rate</th><th class="num">Amount (৳)</th><th>Note</th><th></th></tr></thead><tbody>';
      filtered.forEach((c) => {
        html += `<tr>
          <td>${esc(c.date)}</td>
          <td>${esc(c.name)}</td>
          <td><span class="pill ${pillMap[c.type] || 'pill-info'}">${labelMap[c.type] || c.type}</span></td>
          <td class="num">${c.type === 'payment' ? '—' : fmt(c.weight)}</td>
          <td class="num">${c.type === 'delivery' ? fmt(c.rate) : '—'}</td>
          <td class="num">${c.type === 'beam_in' ? '—' : fmt(c.amount)}</td>
          <td class="small muted">${esc(c.note || '')}</td>
          <td class="num"><button class="icon-btn" data-del-cust="${c.id}" title="Delete">✕</button></td>
        </tr>`;
      });
      html += '</tbody></table>';
      txnEl.innerHTML = html;
    }
  }

  // -------------------- Expenses & P&L --------------------
  function renderExpenses() {
    if (!document.getElementById('expDate').value) document.getElementById('expDate').value = todayISO();
    const from = document.getElementById('pnlFrom').value;
    const to = document.getElementById('pnlTo').value;
    const inRange = (d) => (!from || d >= from) && (!to || d <= to);

    const rev = state.customers.filter((c) => c.type === 'delivery' && inRange(c.date)).reduce((a, c) => a + num(c.amount), 0);
    const cashIn = state.customers.filter((c) => c.type === 'payment' && inRange(c.date)).reduce((a, c) => a + num(c.amount), 0);
    const labour = state.bills.filter((b) => inRange(b.date)).reduce((a, b) => a + num(b.computed.totals.netPayable), 0);
    const expByCat = {};
    let expTotal = 0;
    state.expenses.filter((e) => inRange(e.date)).forEach((e) => {
      expByCat[e.category] = (expByCat[e.category] || 0) + num(e.amount);
      expTotal += num(e.amount);
    });
    const net = rev - labour - expTotal;

    const pnlEl = document.getElementById('pnlStatement');
    let html = `<div class="pnl-grid">
      <div class="pnl-row"><span>Customer Processing Revenue (Billed)</span><strong>${tk(rev)}</strong></div>
      <div class="pnl-row"><span>Cash Collected from Customers</span><strong>${tk(cashIn)}</strong></div>
      <div class="pnl-row"><span>Labour &amp; Delivery Payroll</span><strong>- ${tk(labour)}</strong></div>
      <div class="pnl-row"><span>Total Factory Expenses</span><strong>- ${tk(expTotal)}</strong></div>`;
    Object.keys(expByCat).sort().forEach((cat) => {
      html += `<div class="pnl-row"><span class="muted small">↳ ${esc(cat)}</span><span class="small">${tk(expByCat[cat])}</span></div>`;
    });
    html += `<div class="pnl-row pnl-net ${net < 0 ? 'loss' : ''}"><span>${net >= 0 ? 'NET PROFIT' : 'NET LOSS'}</span><span>${tk(net)}</span></div></div>`;
    pnlEl.innerHTML = html;

    const q = keyName(document.getElementById('expenseSearch').value);
    const exps = [...state.expenses]
      .sort((a, b) => (b.date || '').localeCompare(a.date || ''))
      .filter((e) => !q || keyName(e.category).includes(q) || keyName(e.note).includes(q) || keyName(e.date).includes(q));

    const tbl = document.getElementById('expenseTable');
    if (!exps.length) {
      tbl.innerHTML = '<div class="empty-state">No expenses recorded yet.</div>';
    } else {
      let th = '<table><thead><tr><th>Date</th><th>Category</th><th>Description</th><th class="num">Amount (৳)</th><th></th></tr></thead><tbody>';
      exps.forEach((e) => {
        th += `<tr>
          <td>${esc(e.date)}</td>
          <td><strong>${esc(e.category)}</strong></td>
          <td class="muted small">${esc(e.note || '')}</td>
          <td class="num">${fmt(e.amount)}</td>
          <td class="num"><button class="icon-btn" data-del-exp="${e.id}" title="Delete">✕</button></td>
        </tr>`;
      });
      th += '</tbody></table>';
      tbl.innerHTML = th;
    }
  }

  // -------------------- History --------------------
  function renderHistory() {
    const q = keyName(document.getElementById('historySearch').value);
    const statusFilter = document.getElementById('historyStatusFilter').value;

    const list = [...state.bills]
      .sort((a, b) => (b.date || '').localeCompare(a.date || ''))
      .filter((b) => {
        const due = num(b.computed.totals.due);
        if (statusFilter === 'due' && due <= 0) return false;
        if (statusFilter === 'settled' && due > 0) return false;
        if (!q) return true;
        const hay = [
          b.date, b.cycleLabel,
          ...b.computed.personSummaries.map((p) => p.name)
        ].join(' ').toLowerCase();
        return hay.includes(q);
      });

    const el = document.getElementById('historyList');
    if (!list.length) {
      el.innerHTML = '<div class="card empty-state">No matching bills found.</div>';
      return;
    }
    el.innerHTML = list.map((b) => {
      const t = b.computed.totals;
      return `<div class="history-card">
        <div class="history-top">
          <div>
            <div class="history-title">${esc(b.date)} ${b.cycleLabel ? '— ' + esc(b.cycleLabel) : ''}</div>
            <div class="history-meta">${b.computed.personSummaries.map((p) => esc(p.name)).join(', ')}</div>
          </div>
          <span class="pill ${t.due > 0 ? 'pill-due' : 'pill-ok'}">${t.due > 0 ? 'Due ' + tk(t.due) : 'Settled'}</span>
        </div>
        <div class="history-stats">
          <span>Output: <strong>${fmt(t.machineProduction)} lb</strong></span>
          <span>Gross: <strong>${tk(t.gross)}</strong></span>
          <span>Adj: <strong>${tk(t.bonus + t.rounding)}</strong></span>
          <span>Taken: <strong>${tk(t.taken)}</strong></span>
        </div>
        <div class="action-bar" style="margin-top:6px;">
          <button class="btn btn-primary btn-sm" data-hist-edit="${b.id}">Edit</button>
          <button class="btn btn-outline btn-sm" data-hist-print="${b.id}">Print / PDF</button>
          <button class="btn btn-outline btn-sm" data-hist-txt="${b.id}">.TXT</button>
          <button class="btn btn-outline btn-sm" data-hist-csv="${b.id}">.CSV</button>
          <button class="btn btn-danger-outline btn-sm" data-hist-del="${b.id}">Delete</button>
        </div>
      </div>`;
    }).join('');
  }

  // -------------------- Settings --------------------
  function renderSettings() {
    const s = state.settings;
    document.getElementById('setMillName').value = s.millName;
    document.getElementById('setMillAddress').value = s.address;
    document.getElementById('setMillMobile').value = s.mobile;
    document.getElementById('setRateMain').value = s.rateMain;
    document.getElementById('setRateDrum').value = s.rateDrum;
    document.getElementById('setRateKun').value = s.rateKun;
    document.getElementById('setRateCustomer').value = s.rateCustomer;
    document.getElementById('setRateBasis').value = String(s.rateBasis || 1);
    document.getElementById('setDefaultMainNames').value = (s.defaultMainNames || []).join(', ');
    document.getElementById('setDefaultDrumNames').value = (s.defaultDrumNames || []).join(', ');
    document.getElementById('setDefaultKunNames').value = (s.defaultKunNames || []).join(', ');
    document.getElementById('setDefaultDriverNames').value = (s.defaultDriverNames || []).join(', ');

    const lockLine = document.getElementById('lockStatusLine');
    lockLine.innerHTML = s.lockEnabled
      ? '<span class="pill pill-ok">Lock Enabled</span> App asks for password on launch.'
      : '<span class="pill pill-gold">Unlocked</span> No password lock is currently set.';
    document.getElementById('disableLockBtn').classList.toggle('hidden', !s.lockEnabled);
    document.getElementById('lockNowBtn').classList.toggle('hidden', !s.lockEnabled);
  }

  function applyHeaderInfo() {
    document.getElementById('headerMillName').textContent = state.settings.millName;
    document.getElementById('headerMillSub').textContent = state.settings.address.split(',')[0] + ' • ' + state.settings.mobile;
    document.getElementById('lockNowBtn').classList.toggle('hidden', !state.settings.lockEnabled);
  }

  function parseCsvNames(val, fallback) {
    const arr = String(val || '').split(',').map((s) => s.trim()).filter(Boolean);
    return arr.length ? arr : fallback;
  }

  // -------------------- Event Bindings --------------------
  document.addEventListener('click', (e) => {
    const tabBtn = e.target.closest('.nav-item[data-tab]');
    if (tabBtn) { switchTab(tabBtn.dataset.tab); return; }

    const gotoBtn = e.target.closest('[data-goto]');
    if (gotoBtn) { switchTab(gotoBtn.dataset.goto); return; }

    const rmBtn = e.target.closest('[data-remove-sec]');
    if (rmBtn) {
      const sec = rmBtn.dataset.removeSec;
      const id = rmBtn.dataset.id;
      draft[sec] = draft[sec].filter((x) => x.id !== id);
      renderBilling();
      return;
    }

    const slipBtn = e.target.closest('.slip-btn');
    if (slipBtn) {
      const pKey = slipBtn.dataset.person;
      const billRef = slipBtn.dataset.bill;
      if (billRef === 'draft') {
        printWorkerSlip({ date: draft.date, cycleLabel: draft.cycleLabel, draft, computed: computeBill(draft) }, pKey);
      } else {
        const b = state.bills.find((x) => x.id === billRef);
        if (b) printWorkerSlip(b, pKey);
      }
      return;
    }

    const delCust = e.target.closest('[data-del-cust]');
    if (delCust) {
      if (confirm('Delete this ledger entry?')) {
        state.customers = state.customers.filter((x) => x.id !== delCust.dataset.delCust);
        saveState(); renderCustomers(); toast('Ledger entry deleted.');
      }
      return;
    }

    const delExp = e.target.closest('[data-del-exp]');
    if (delExp) {
      if (confirm('Delete this expense entry?')) {
        state.expenses = state.expenses.filter((x) => x.id !== delExp.dataset.delExp);
        saveState(); renderExpenses(); toast('Expense deleted.');
      }
      return;
    }

    const hEdit = e.target.closest('[data-hist-edit]');
    if (hEdit) {
      const b = state.bills.find((x) => x.id === hEdit.dataset.histEdit);
      if (b) {
        editingBillId = b.id;
        draft = JSON.parse(JSON.stringify(b.draft));
        switchTab('billing');
        toast('Loaded bill for editing.');
      }
      return;
    }

    const hPrint = e.target.closest('[data-hist-print]');
    if (hPrint) {
      const b = state.bills.find((x) => x.id === hPrint.dataset.histPrint);
      if (b) printDocument('Weekly Labour Bill', `${b.date}${b.cycleLabel ? ' | ' + b.cycleLabel : ''}`, renderBillTableHtml(b.computed, false));
      return;
    }

    const hTxt = e.target.closest('[data-hist-txt]');
    if (hTxt) {
      const b = state.bills.find((x) => x.id === hTxt.dataset.histTxt);
      if (b) downloadFile(`NTM_Bill_${b.date}.txt`, formatTxtBill(b.computed, b.date, b.cycleLabel), 'text/plain;charset=utf-8');
      return;
    }

    const hCsv = e.target.closest('[data-hist-csv]');
    if (hCsv) {
      const b = state.bills.find((x) => x.id === hCsv.dataset.histCsv);
      if (b) downloadFile(`NTM_Bill_${b.date}.csv`, billToCsv(b.computed, b.date, b.cycleLabel), 'text/csv;charset=utf-8');
      return;
    }

    const hDel = e.target.closest('[data-hist-del]');
    if (hDel) {
      if (confirm('Delete this saved weekly bill?')) {
        state.bills = state.bills.filter((x) => x.id !== hDel.dataset.histDel);
        saveState(); renderHistory(); renderDashboard(); toast('Bill deleted.');
      }
    }
  });

  // Live billing inputs
  document.getElementById('tab-billing').addEventListener('input', (e) => {
    const t = e.target;
    if (t.id === 'billDate') { draft.date = t.value; renderLivePreviewOnly(); return; }
    if (t.id === 'billCycleLabel') { draft.cycleLabel = t.value; renderLivePreviewOnly(); return; }

    if (t.dataset.sec) {
      const list = draft[t.dataset.sec];
      const item = list.find((x) => x.id === t.dataset.id);
      if (!item) return;
      const field = t.dataset.field;
      item[field] = (field === 'production' || field === 'amount') ? num(t.value) : t.value;
      renderLivePreviewOnly();
      return;
    }

    if (t.dataset.adjPerson) {
      const k = t.dataset.adjPerson;
      if (!draft.adjustments[k]) draft.adjustments[k] = { bonus: 0, rounding: 0, taken: 0 };
      draft.adjustments[k][t.dataset.adjField] = num(t.value);
      // Update only preview & grand total without stealing focus from adj input
      const computed = computeBill(draft);
      const p = computed.personSummaries.find((x) => x.key === k);
      const tr = t.closest('tr');
      if (p && tr) tr.lastElementChild.innerHTML = '<strong>' + fmt(p.due) + '</strong>';
      document.getElementById('liveBillPreview').innerHTML = renderBillTableHtml(computed, true, 'draft');
      const tot = computed.totals;
      document.getElementById('liveSummaryStrip').innerHTML = `
        <div class="sum-box"><span class="sum-label">Main Output</span><span class="sum-val">${fmt(tot.machineProduction)} lb</span></div>
        <div class="sum-box"><span class="sum-label">Gross Wages</span><span class="sum-val">${tk(tot.gross)}</span></div>
        <div class="sum-box"><span class="sum-label">Bonus / Round</span><span class="sum-val">${(tot.bonus + tot.rounding >= 0 && tot.bonus + tot.rounding !== 0 ? '+' : '')}${tk(tot.bonus + tot.rounding)}</span></div>
        <div class="sum-box"><span class="sum-label">Taken (Adv.)</span><span class="sum-val">${tk(tot.taken)}</span></div>
        <div class="sum-box"><span class="sum-label">Total Due</span><span class="sum-val ${tot.due > 0 ? 'due' : 'ok'}">${tk(tot.due)}</span></div>
      `;
    }
  });

  document.getElementById('billRateBasis').addEventListener('change', (e) => {
    draft.rateBasis = Number(e.target.value) || 1;
    renderBilling();
  });
  document.getElementById('autoSyncDrum').addEventListener('change', (e) => {
    draft.autoSyncDrum = e.target.checked;
    renderBilling();
  });
  document.getElementById('autoSyncKun').addEventListener('change', (e) => {
    draft.autoSyncKun = e.target.checked;
    renderBilling();
  });

  document.getElementById('addMachineBtn').addEventListener('click', () => {
    draft.main.push({ id: uid(), name: '', production: 0 });
    renderBilling();
  });
  document.getElementById('addDrumBtn').addEventListener('click', () => {
    draft.drum.push({ id: uid(), name: '', production: 0 });
    renderBilling();
  });
  document.getElementById('addKunBtn').addEventListener('click', () => {
    draft.kun.push({ id: uid(), name: '', production: 0 });
    renderBilling();
  });
  document.getElementById('addDriverBtn').addEventListener('click', () => {
    const defName = (state.settings.defaultDriverNames && state.settings.defaultDriverNames[0]) || 'Delivery Driver';
    draft.drivers.push({ id: uid(), name: defName, amount: 0, note: '' });
    renderBilling();
  });

  document.getElementById('resetBillBtn').addEventListener('click', () => {
    editingBillId = null;
    draft = createBlankDraft();
    renderBilling();
    toast('Started a blank bill.');
  });
  document.getElementById('loadDefaultsBtn').addEventListener('click', () => {
    editingBillId = null;
    draft = createDefaultDraft();
    renderBilling();
    toast('Loaded default workers & rates.');
  });

  document.getElementById('saveBillBtn').addEventListener('click', () => {
    applyAutoSync();
    const computed = computeBill(draft);
    if (!computed.displayRows.length) {
      toast('Add at least one worker or driver entry first.');
      return;
    }
    const billObj = {
      id: editingBillId || uid(),
      date: draft.date || todayISO(),
      cycleLabel: String(draft.cycleLabel || '').trim(),
      rates: {
        rateMain: state.settings.rateMain,
        rateDrum: state.settings.rateDrum,
        rateKun: state.settings.rateKun
      },
      draft: JSON.parse(JSON.stringify(draft)),
      computed
    };
    if (editingBillId) {
      const idx = state.bills.findIndex((b) => b.id === editingBillId);
      if (idx >= 0) state.bills[idx] = billObj;
      else state.bills.push(billObj);
      toast('Weekly bill updated.');
    } else {
      state.bills.push(billObj);
      toast('Weekly bill saved offline.');
    }
    saveState();
    editingBillId = null;
    draft = createDefaultDraft();
    renderBilling();
    renderDashboard();
  });

  document.getElementById('printBillBtn').addEventListener('click', () => {
    const computed = computeBill(draft);
    if (!computed.displayRows.length) { toast('Nothing to print yet.'); return; }
    printDocument('Weekly Labour Bill', `${draft.date}${draft.cycleLabel ? ' | ' + draft.cycleLabel : ''}`, renderBillTableHtml(computed, false));
  });
  document.getElementById('exportTxtBtn').addEventListener('click', () => {
    const computed = computeBill(draft);
    if (!computed.displayRows.length) { toast('Nothing to export yet.'); return; }
    downloadFile(`NTM_Bill_${draft.date}.txt`, formatTxtBill(computed, draft.date, draft.cycleLabel), 'text/plain;charset=utf-8');
  });
  document.getElementById('exportCsvBtn').addEventListener('click', () => {
    const computed = computeBill(draft);
    if (!computed.displayRows.length) { toast('Nothing to export yet.'); return; }
    downloadFile(`NTM_Bill_${draft.date}.csv`, billToCsv(computed, draft.date, draft.cycleLabel), 'text/csv;charset=utf-8');
  });

  // Customer Ledger Events
  document.getElementById('custType').addEventListener('change', updateCustFormFields);
  document.getElementById('custWeight').addEventListener('input', updateCustFormFields);
  document.getElementById('custRate').addEventListener('input', updateCustFormFields);
  document.getElementById('customerSearch').addEventListener('input', renderCustomers);

  document.getElementById('customerEntryForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const type = document.getElementById('custType').value;
    const weight = type === 'payment' ? 0 : num(document.getElementById('custWeight').value);
    const rate = type === 'delivery' ? num(document.getElementById('custRate').value) : 0;
    let amount = num(document.getElementById('custAmount').value);
    if (type === 'delivery' && amount === 0 && weight > 0 && rate > 0) {
      amount = Number((weight * rate).toFixed(2));
    }
    if (type === 'beam_in') amount = 0;

    state.customers.push({
      id: uid(),
      date: document.getElementById('custDate').value || todayISO(),
      name: document.getElementById('custName').value.trim(),
      type,
      weight: Number(weight.toFixed(2)),
      rate: Number(rate.toFixed(2)),
      amount: Number(amount.toFixed(2)),
      note: document.getElementById('custNote').value.trim()
    });
    saveState();
    document.getElementById('custWeight').value = '';
    document.getElementById('custAmount').value = '';
    document.getElementById('custNote').value = '';
    renderCustomers();
    toast('Customer entry saved.');
  });

  document.getElementById('exportCustomersCsvBtn').addEventListener('click', () => {
    const rows = [['Date', 'Customer', 'Type', 'Weight(lb)', 'Rate(BDT)', 'Amount(BDT)', 'Note']];
    state.customers.forEach((c) => rows.push([c.date, c.name, c.type, c.weight, c.rate, c.amount, c.note || '']));
    downloadFile(`NTM_Customer_Ledger_${todayISO()}.csv`, rows.map((r) => r.map(csvCell).join(',')).join('\n'), 'text/csv;charset=utf-8');
  });
  document.getElementById('printCustomerBtn').addEventListener('click', () => {
    const sumHtml = document.getElementById('customerSummaryTable').innerHTML;
    const txnHtml = document.getElementById('customerTxnTable').innerHTML;
    printDocument('Customer Ledger Statement', todayISO(), `<h3>Customer Balances</h3>${sumHtml}<h3>Transactions</h3>${txnHtml}`);
  });

  // Expense & P&L Events
  document.getElementById('expenseForm').addEventListener('submit', (e) => {
    e.preventDefault();
    state.expenses.push({
      id: uid(),
      date: document.getElementById('expDate').value || todayISO(),
      category: document.getElementById('expCategory').value,
      amount: Number(num(document.getElementById('expAmount').value).toFixed(2)),
      note: document.getElementById('expNote').value.trim()
    });
    saveState();
    document.getElementById('expAmount').value = '';
    document.getElementById('expNote').value = '';
    renderExpenses();
    toast('Expense recorded.');
  });
  document.getElementById('pnlFrom').addEventListener('change', renderExpenses);
  document.getElementById('pnlTo').addEventListener('change', renderExpenses);
  document.getElementById('pnlClearFilter').addEventListener('click', () => {
    document.getElementById('pnlFrom').value = '';
    document.getElementById('pnlTo').value = '';
    renderExpenses();
  });
  document.getElementById('expenseSearch').addEventListener('input', renderExpenses);
  document.getElementById('exportExpCsvBtn').addEventListener('click', () => {
    const rows = [['Date', 'Category', 'Amount(BDT)', 'Description']];
    state.expenses.forEach((e) => rows.push([e.date, e.category, e.amount, e.note || '']));
    downloadFile(`NTM_Expenses_${todayISO()}.csv`, rows.map((r) => r.map(csvCell).join(',')).join('\n'), 'text/csv;charset=utf-8');
  });
  document.getElementById('printPnlBtn').addEventListener('click', () => {
    const from = document.getElementById('pnlFrom').value || 'Start';
    const to = document.getElementById('pnlTo').value || todayISO();
    printDocument('Profit & Loss Statement', `${from} to ${to}`, document.getElementById('pnlStatement').innerHTML);
  });

  // History Events
  document.getElementById('historySearch').addEventListener('input', renderHistory);
  document.getElementById('historyStatusFilter').addEventListener('change', renderHistory);
  document.getElementById('exportAllHistoryCsvBtn').addEventListener('click', () => {
    if (!state.bills.length) { toast('No saved bills to export.'); return; }
    const rows = [['Date', 'Cycle', 'Type', 'Name', 'Prod(lb)', 'Rate', 'Gross(BDT)', 'Bonus(BDT)', 'Rounding(BDT)', 'Taken(BDT)', 'Due(BDT)', 'Note']];
    state.bills.forEach((b) => {
      b.computed.displayRows.forEach((r) => {
        if (r.isGap) return;
        rows.push([
          b.date, b.cycleLabel || '', r.type, r.name,
          r.production !== null ? r.production : '',
          r.rate !== null ? r.rate : '',
          r.gross, r.bonus !== null ? r.bonus : '', r.rounding !== null ? r.rounding : '',
          r.taken !== null ? r.taken : '', r.due !== null ? r.due : '', r.note || ''
        ]);
      });
    });
    downloadFile(`NTM_All_Bills_${todayISO()}.csv`, rows.map((r) => r.map(csvCell).join(',')).join('\n'), 'text/csv;charset=utf-8');
  });

  // Settings Events
  document.getElementById('millProfileForm').addEventListener('submit', (e) => {
    e.preventDefault();
    state.settings = {
      ...state.settings,
      millName: document.getElementById('setMillName').value.trim() || FACTORY_SETTINGS.millName,
      address: document.getElementById('setMillAddress').value.trim() || FACTORY_SETTINGS.address,
      mobile: document.getElementById('setMillMobile').value.trim() || FACTORY_SETTINGS.mobile,
      rateMain: num(document.getElementById('setRateMain').value),
      rateDrum: num(document.getElementById('setRateDrum').value),
      rateKun: num(document.getElementById('setRateKun').value),
      rateCustomer: num(document.getElementById('setRateCustomer').value),
      rateBasis: Number(document.getElementById('setRateBasis').value) || 1,
      defaultMainNames: parseCsvNames(document.getElementById('setDefaultMainNames').value, FACTORY_SETTINGS.defaultMainNames),
      defaultDrumNames: parseCsvNames(document.getElementById('setDefaultDrumNames').value, FACTORY_SETTINGS.defaultDrumNames),
      defaultKunNames: parseCsvNames(document.getElementById('setDefaultKunNames').value, FACTORY_SETTINGS.defaultKunNames),
      defaultDriverNames: parseCsvNames(document.getElementById('setDefaultDriverNames').value, FACTORY_SETTINGS.defaultDriverNames)
    };
    saveState();
    applyHeaderInfo();
    toast('Settings saved.');
  });

  document.getElementById('restoreFactorySettingsBtn').addEventListener('click', () => {
    if (!confirm('Reset mill name, rates, and default workers back to original defaults?')) return;
    const { lockEnabled, lockSalt, lockHash } = state.settings;
    state.settings = { ...FACTORY_SETTINGS, lockEnabled, lockSalt, lockHash };
    saveState();
    applyHeaderInfo();
    renderSettings();
    toast('Mill defaults restored.');
  });

  // App Password Lock
  document.getElementById('setPasswordForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const p1 = document.getElementById('newAppPass').value;
    const p2 = document.getElementById('confirmAppPass').value;
    if (p1.length < 4) { toast('Password must be at least 4 characters.'); return; }
    if (p1 !== p2) { toast('Passwords do not match.'); return; }
    const salt = uid();
    state.settings.lockSalt = salt;
    state.settings.lockHash = await sha256Hex(salt + '::' + p1);
    state.settings.lockEnabled = true;
    saveState();
    document.getElementById('newAppPass').value = '';
    document.getElementById('confirmAppPass').value = '';
    renderSettings();
    toast('Password lock enabled.');
  });

  document.getElementById('disableLockBtn').addEventListener('click', () => {
    if (!confirm('Disable app password lock?')) return;
    state.settings.lockEnabled = false;
    state.settings.lockSalt = '';
    state.settings.lockHash = '';
    saveState();
    renderSettings();
    toast('Password lock disabled.');
  });

  document.getElementById('lockNowBtn').addEventListener('click', () => {
    if (!state.settings.lockEnabled) return;
    document.getElementById('lockScreen').classList.remove('hidden');
    document.getElementById('appShell').classList.add('hidden');
    document.getElementById('unlockPassword').value = '';
    document.getElementById('unlockError').classList.add('hidden');
  });

  document.getElementById('unlockForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const attempt = document.getElementById('unlockPassword').value;
    const h = await sha256Hex(state.settings.lockSalt + '::' + attempt);
    if (h === state.settings.lockHash) {
      document.getElementById('lockScreen').classList.add('hidden');
      document.getElementById('appShell').classList.remove('hidden');
    } else {
      const err = document.getElementById('unlockError');
      err.textContent = 'Incorrect password. Try again.';
      err.classList.remove('hidden');
    }
  });

  // Backup & Restore
  document.getElementById('exportBackupBtn').addEventListener('click', async () => {
    const pass = document.getElementById('backupPass').value;
    try {
      const payload = pass
        ? await encryptJson(state, pass)
        : { encrypted: false, app: 'ntm-billing-pwa', version: 3, exportedAt: new Date().toISOString(), state };
      const tag = pass ? 'encrypted' : 'backup';
      downloadFile(`NTM_${tag}_${todayISO()}.json`, JSON.stringify(payload, null, 2), 'application/json');
      toast(pass ? 'Encrypted backup downloaded.' : 'Backup JSON downloaded.');
    } catch (err) {
      toast(err.message || 'Backup failed.');
    }
  });

  document.getElementById('importBackupBtn').addEventListener('click', async () => {
    const file = document.getElementById('importBackupFile').files[0];
    if (!file) { toast('Choose a .json backup file first.'); return; }
    try {
      const parsed = JSON.parse(await file.text());
      let restored = null;
      if (parsed.encrypted) {
        const pass = document.getElementById('importBackupPass').value;
        if (!pass) { toast('Enter the password for this encrypted backup.'); return; }
        restored = await decryptJson(parsed, pass);
      } else {
        restored = parsed.state || parsed;
      }
      if (!restored || !Array.isArray(restored.bills)) {
        throw new Error('Invalid backup format.');
      }
      if (!confirm('Replace current local data with this backup?')) return;
      state = {
        settings: { ...FACTORY_SETTINGS, ...(restored.settings || {}) },
        bills: restored.bills || [],
        customers: restored.customers || [],
        expenses: restored.expenses || []
      };
      saveState();
      applyHeaderInfo();
      draft = createDefaultDraft();
      renderDashboard();
      renderSettings();
      toast('Backup restored successfully.');
    } catch (err) {
      toast(err.message || 'Could not restore backup.');
    }
  });

  document.getElementById('loadDemoDataBtn').addEventListener('click', () => {
    if (!confirm('Add 1 sample weekly bill, customer ledger entry, and expense to preview reports?')) return;
    const sampleDate = todayISO();
    const sampleDraft = {
      date: sampleDate,
      cycleLabel: 'Sample Week',
      rateBasis: 1,
      autoSyncDrum: true,
      autoSyncKun: true,
      main: [
        { id: uid(), name: 'Saddam', production: 220 },
        { id: uid(), name: 'Nazmul', production: 185 }
      ],
      drum: [
        { id: uid(), name: 'Ayesha', production: 220 },
        { id: uid(), name: 'Rasheda', production: 185 }
      ],
      kun: [{ id: uid(), name: 'Karim', production: 405 }],
      drivers: [{ id: uid(), name: 'Delivery Driver', amount: 1200, note: '2 weekly deliveries' }],
      adjustments: {
        saddam: { bonus: 200, rounding: 0, taken: 3000 },
        nazmul: { bonus: 0, rounding: -5, taken: 2000 }
      }
    };
    const comp = computeBill(sampleDraft);
    state.bills.push({
      id: uid(),
      date: sampleDate,
      cycleLabel: 'Sample Week',
      rates: { rateMain: state.settings.rateMain, rateDrum: state.settings.rateDrum, rateKun: state.settings.rateKun },
      draft: sampleDraft,
      computed: comp
    });
    state.customers.push(
      { id: uid(), date: sampleDate, name: 'Sample Party', type: 'beam_in', weight: 500, rate: 0, amount: 0, note: 'Opening raw beam' },
      { id: uid(), date: sampleDate, name: 'Sample Party', type: 'delivery', weight: 405, rate: 23, amount: 9315, note: 'Slip #101' },
      { id: uid(), date: sampleDate, name: 'Sample Party', type: 'payment', weight: 0, rate: 0, amount: 7000, note: 'Hand cash' }
    );
    state.expenses.push(
      { id: uid(), date: sampleDate, category: 'Industrial Electricity', amount: 4200, note: 'Sample meter reading' },
      { id: uid(), date: sampleDate, category: 'Maintenance & Repair', amount: 850, note: 'Belt & bearing oil' }
    );
    saveState();
    renderDashboard();
    toast('Sample week added.');
  });

  document.getElementById('clearAllDataBtn').addEventListener('click', () => {
    if (!confirm('Erase ALL bills, customers, and expenses from this device?')) return;
    state.bills = [];
    state.customers = [];
    state.expenses = [];
    saveState();
    editingBillId = null;
    draft = createDefaultDraft();
    renderDashboard();
    renderSettings();
    toast('All transaction data erased.');
  });

  // Online/Offline Badge
  function updateConnBadge() {
    const b = document.getElementById('offlineBadge');
    if (navigator.onLine) {
      b.textContent = 'Offline Ready';
      b.classList.remove('offline');
    } else {
      b.textContent = 'Offline Mode';
      b.classList.add('offline');
    }
  }
  window.addEventListener('online', updateConnBadge);
  window.addEventListener('offline', updateConnBadge);

  // Register Service Worker
  if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => {
      navigator.serviceWorker.register('./sw.js').catch(() => {});
    });
  }

  // Boot
  applyHeaderInfo();
  updateConnBadge();
  if (state.settings.lockEnabled && state.settings.lockHash) {
    document.getElementById('lockScreen').classList.remove('hidden');
    document.getElementById('appShell').classList.add('hidden');
  }
  renderDashboard();
})();
