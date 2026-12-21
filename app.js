/* =====================================================================
   M/S Nazmul Twisting Mills — Offline-First Business & Labour Billing PWA
   ===================================================================== */
'use strict';

const STORAGE_KEY = 'ntm_erp_state_v1';
const DRIVE_BACKUP_FILENAME = 'ntm_twisting_mills_backup.json';

/* ---------- Utilities ---------- */
const $ = (id) => document.getElementById(id);
const round2 = (n) => Math.round((Number(n) || 0) * 100) / 100;
const fmtNum = (n, d = 2) => {
  const v = Number(n) || 0;
  return v.toLocaleString('en-US', { minimumFractionDigits: d, maximumFractionDigits: d });
};
const fmtTk = (n, decimals = true) => {
  const v = round2(n);
  const abs = Math.abs(v);
  const s = abs.toLocaleString('en-US', {
    minimumFractionDigits: decimals && abs % 1 !== 0 ? 2 : 0,
    maximumFractionDigits: 2
  });
  return (v < 0 ? '-৳ ' : '৳ ') + s;
};
const fmtDate = (iso) => {
  if (!iso) return '—';
  const [y, m, d] = String(iso).slice(0, 10).split('-');
  if (!y || !m || !d) return iso;
  return `${d}/${m}/${y}`;
};
const todayIso = () => {
  const d = new Date();
  const off = d.getTimezoneOffset();
  const local = new Date(d.getTime() - off * 60000);
  return local.toISOString().slice(0, 10);
};
const addDays = (iso, days) => {
  const d = new Date(iso + 'T12:00:00');
  d.setDate(d.getDate() + days);
  return d.toISOString().slice(0, 10);
};
const nextFridayIso = (fromIso) => {
  const d = new Date((fromIso || todayIso()) + 'T12:00:00');
  const diff = (5 - d.getDay() + 7) % 7;
  d.setDate(d.getDate() + (diff === 0 ? 6 : diff));
  return d.toISOString().slice(0, 10);
};
const uid = (p = 'id') => `${p}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[c]));
const csvEsc = (v) => {
  const s = String(v ?? '');
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

/* ---------- Pure JS SHA-256 fallback (for non-HTTPS WebViews) ---------- */
function sha256Fallback(ascii) {
  function rrot(v, a) { return (v >>> a) | (v << (32 - a)); }
  const maxWord = Math.pow(2, 32);
  let i, j, result = '';
  const words = [];
  const asciiBitLength = ascii.length * 8;
  const hash = [];
  const k = [];
  let primeCounter = 0;
  const isComp = {};
  for (let candidate = 2; primeCounter < 64; candidate++) {
    if (!isComp[candidate]) {
      for (i = 0; i < 313; i += candidate) isComp[i] = candidate;
      hash[primeCounter] = (Math.pow(candidate, 0.5) * maxWord) | 0;
      k[primeCounter++] = (Math.pow(candidate, 1 / 3) * maxWord) | 0;
    }
  }
  ascii += '\x80';
  while ((ascii.length % 64) - 56) ascii += '\x00';
  for (i = 0; i < ascii.length; i++) {
    j = ascii.charCodeAt(i);
    words[i >> 2] |= j << (((3 - i) % 4) * 8);
  }
  words[words.length] = (asciiBitLength / maxWord) | 0;
  words[words.length] = asciiBitLength;
  for (j = 0; j < words.length;) {
    const w = words.slice(j, (j += 16));
    const oldHash = hash.slice(0);
    for (i = 0; i < 64; i++) {
      const w15 = w[i - 15], w2 = w[i - 2];
      const a = hash[0], e = hash[4];
      const t1 = hash[7]
        + (rrot(e, 6) ^ rrot(e, 11) ^ rrot(e, 25))
        + ((e & hash[5]) ^ (~e & hash[6]))
        + k[i]
        + (w[i] = i < 16 ? w[i] : (
          w[i - 16]
          + (rrot(w15, 7) ^ rrot(w15, 18) ^ (w15 >>> 3))
          + w[i - 7]
          + (rrot(w2, 17) ^ rrot(w2, 19) ^ (w2 >>> 10))
        ) | 0);
      const t2 = (rrot(a, 2) ^ rrot(a, 13) ^ rrot(a, 22))
        + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
      hash[7] = hash[6]; hash[6] = hash[5]; hash[5] = hash[4];
      hash[4] = (hash[3] + t1) | 0;
      hash[3] = hash[2]; hash[2] = hash[1]; hash[1] = hash[0];
      hash[0] = (t1 + t2) | 0;
    }
    for (i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
  }
  for (i = 0; i < 8; i++) {
    for (j = 3; j + 1; j--) {
      const b = (hash[i] >> (j * 8)) & 255;
      result += (b < 16 ? '0' : '') + b.toString(16);
    }
  }
  return result;
}

async function sha256Hex(str) {
  const utf8 = unescape(encodeURIComponent(String(str)));
  if (window.crypto && crypto.subtle) {
    try {
      const data = new TextEncoder().encode(String(str));
      const buf = await crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
    } catch (_) { /* fall back */ }
  }
  return sha256Fallback(utf8);
}

function makeSalt() {
  const arr = new Uint8Array(12);
  if (window.crypto && crypto.getRandomValues) {
    crypto.getRandomValues(arr);
  } else {
    for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(arr).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function generateRecoveryKey() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const pick = (n) => Array.from({ length: n }, () => chars[Math.floor(Math.random() * chars.length)]).join('');
  return `NTM-${pick(4)}-${pick(4)}`;
}

/* ---------- Default Factory Seed (Real Business Details, Zero Fake Money) ---------- */
function defaultState() {
  return {
    version: 1,
    auth: {
      passwordHash: '',
      salt: '',
      recoveryEmail: 'nazmul.759293@gmail.com',
      recoveryKeyHash: '',
      autoLockMinutes: 0,
      lastBackupAt: '',
      lastDriveBackupAt: '',
      driveClientId: '',
      emailMethod: 'gas',
      gasUrl: '',
      emailjsServiceId: '',
      emailjsTemplateId: '',
      emailjsPublicKey: ''
    },
    business: {
      name: 'M/S Nazmul Twisting Mills',
      proprietor: 'Md Nazmul Islam',
      fatherName: 'Md Nurul Islam',
      address: 'Telkupi, Ward: 7, Post: Sirajganj, Post Code: 6700, Sirajganj Sadar, Sirajganj',
      issuingAuthority: '5 No Khokshabari Union Parishad, Sirajganj Sadar, Sirajganj',
      licenseNo: '20258878460000115',
      licenseIssueDate: '09-11-2026',
      licenseValidTill: '30th June 2027',
      fiscalYear: '2026-2027',
      nid: '7354547866',
      tin: '227633948944',
      phone: '01516591993',
      email: 'nazmul.759293@gmail.com',
      startingYear: '2022',
      historyNote: 'Originally established and operated by late father (Md Nurul Islam). Following his passing in 2016, operated by mother until 2022. Since completing B.Sc. in Mechanical Engineering in 2022, managed under individual proprietorship trade licence by Md Nazmul Islam. Job-work yarn twisting only (customer supplies imported beams).',
      unitDivisor: 10,
      defaultCustomerRate: 23,
      beamsPerCarton: 4,
      customerOpeningDue: 0,
      signatureDataUrl: ''
    },
    machines: [
      { id: 'kun', code: 'KUN', name: 'Kun Machine (Winding)', shortName: 'Kun', stage: 'pre', rateType: 'per_unit', rate: 19, autoSource: 'm1+m2', active: true },
      { id: 'main1', code: 'M1', name: 'Main Twisting Machine 1', shortName: 'Main 1', stage: 'main', rateType: 'per_unit', rate: 45, autoSource: 'm1', active: true },
      { id: 'main2', code: 'M2', name: 'Main Twisting Machine 2', shortName: 'Main 2', stage: 'main', rateType: 'per_unit', rate: 45, autoSource: 'm2', active: true },
      { id: 'drum1', code: 'D1', name: 'Drum Machine 1 (2 machines • Main 1)', shortName: 'Drum 1', stage: 'drum', rateType: 'per_unit', rate: 28, autoSource: 'm1', active: true },
      { id: 'drum2', code: 'D2', name: 'Drum Machine 2 (2 machines • Main 2)', shortName: 'Drum 2', stage: 'drum', rateType: 'per_unit', rate: 28, autoSource: 'm2', active: true },
      { id: 'driver', code: 'DLV', name: 'Delivery (Customer Drop)', shortName: 'Delivery', stage: 'delivery', rateType: 'manual_amount', rate: 0, autoSource: 'manual', active: true }
    ],
    workers: [
      { id: 'w_muhammad', name: 'Muhammad', phone: '', role: 'Main Machine Operator', defaultMachineIds: ['main1'], openingBalance: 0, active: true, joinedDate: '', notes: 'Operates Main Twisting Machine 1' },
      { id: 'w_numi', name: 'Numi', phone: '', role: 'Main Machine Operator', defaultMachineIds: ['main2'], openingBalance: 0, active: true, joinedDate: '', notes: 'Operates Main Twisting Machine 2' },
      { id: 'w_halima', name: 'Halima', phone: '', role: 'Drum Machine Operator', defaultMachineIds: ['drum1'], openingBalance: 0, active: true, joinedDate: '', notes: 'Operates Drum Group 1 (2 machines, Main 1 output)' },
      { id: 'w_rabeya', name: 'Rabeya', phone: '', role: 'Drum Machine Operator', defaultMachineIds: ['drum2'], openingBalance: 0, active: true, joinedDate: '', notes: 'Operates Drum Group 2 (2 machines, Main 2 output)' },
      { id: 'w_kun', name: 'Kun Operator', phone: '', role: 'Kun Machine Operator', defaultMachineIds: ['kun'], openingBalance: 0, active: true, joinedDate: '', notes: 'Rename or add rotating workers anytime' },
      { id: 'w_haydar', name: 'Haydar', phone: '', role: 'Delivery Driver', defaultMachineIds: ['driver'], openingBalance: 0, active: true, joinedDate: '', notes: 'Weekly delivery driver — enter manual delivery amount per cycle' }
    ],
    cycles: [],
    customer: {
      deliveries: [],
      payments: [],
      beams: []
    },
    expenses: []
  };
}

let state = loadState();
let unlocked = false;
let activeCycleId = null;
let custTab = 'ledger';
let expFilter = 'all';
let computedCache = { cycles: {}, workerBalances: {} };
let lastActivityTs = Date.now();
let pendingSetupKey = '';
let pendingOtp = null; // { hash, expiresAt }
let pendingPdfFn = null;
let driveAccessToken = null;
let deferredInstallPrompt = null;
let toastTimer = null;

function loadState() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return defaultState();
    const parsed = JSON.parse(raw);
    const def = defaultState();
    const machines = Array.isArray(parsed.machines) && parsed.machines.length ? parsed.machines : def.machines;
    machines.forEach((m) => {
      if (m.id === 'driver' && m.stage === 'delivery' && m.rateType === 'fixed' && (!m.rate || Number(m.rate) === 0)) {
        m.rateType = 'manual_amount';
      }
    });
    const workers = Array.isArray(parsed.workers) ? parsed.workers : def.workers;
    workers.forEach((w) => {
      if (w.id === 'w_haydar' && w.notes === 'Weekly delivery driver — set rate in Machines & Rates') {
        w.notes = 'Weekly delivery driver — enter manual delivery amount per cycle';
      }
    });
    return {
      ...def,
      ...parsed,
      auth: { ...def.auth, ...(parsed.auth || {}) },
      business: { ...def.business, ...(parsed.business || {}) },
      customer: {
        deliveries: Array.isArray(parsed.customer?.deliveries) ? parsed.customer.deliveries : [],
        payments: Array.isArray(parsed.customer?.payments) ? parsed.customer.payments : [],
        beams: Array.isArray(parsed.customer?.beams) ? parsed.customer.beams : []
      },
      machines,
      workers,
      cycles: Array.isArray(parsed.cycles) ? parsed.cycles : [],
      expenses: Array.isArray(parsed.expenses) ? parsed.expenses : []
    };
  } catch (e) {
    console.error('State load error:', e);
    return defaultState();
  }
}

function saveState() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch (e) {
    toast('Storage almost full! Please backup and remove large images.');
  }
  recomputeAll();
  updateBackupIndicator();
}

function toast(msg, ms = 2600) {
  const el = $('toast');
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, ms);
}

/* ---------- Core Lookups & Chronological Balance Engine ---------- */
const getMachine = (id) => state.machines.find((m) => m.id === id);
const getWorker = (id) => state.workers.find((w) => w.id === id);
const getCycle = (id) => state.cycles.find((c) => c.id === id);
const getUnitDivisor = () => Math.max(1, Number(state.business.unitDivisor) || 10);

function calcAllocEarned(machine, qty, rateOverride) {
  if (!machine) return { units: 0, rate: 0, earned: 0 };
  const q = Number(qty) || 0;
  const hasOvr = rateOverride !== null && rateOverride !== undefined && rateOverride !== '' && !isNaN(rateOverride);
  const rate = hasOvr ? Number(rateOverride) : Number(machine.rate) || 0;
  const div = getUnitDivisor();
  let units = q;
  let earned = 0;
  if (machine.rateType === 'per_unit') {
    units = round2(q / div);
    earned = round2((q / div) * rate);
  } else if (machine.rateType === 'manual_amount') {
    const amt = round2(Math.max(0, q));
    return { units: amt > 0 ? 1 : 0, rate: amt, earned: amt };
  } else if (machine.rateType === 'fixed') {
    units = q || 1;
    earned = round2(rate * (q > 0 ? q : 0));
  } else {
    units = round2(q);
    earned = round2(q * rate);
  }
  return { units, rate, earned };
}

function targetQtyForMachine(machine, cycle) {
  const m1 = Number(cycle.main1Lbs) || 0;
  const m2 = Number(cycle.main2Lbs) || 0;
  if (machine.autoSource === 'm1') return m1;
  if (machine.autoSource === 'm2') return m2;
  if (machine.autoSource === 'm1+m2') return round2(m1 + m2);
  return null;
}

function sortedCyclesAsc() {
  return [...state.cycles].sort((a, b) => {
    if (a.fromDate !== b.fromDate) return (a.fromDate || '').localeCompare(b.fromDate || '');
    return (a.createdAt || '').localeCompare(b.createdAt || '');
  });
}

function recomputeAll() {
  const running = {};
  state.workers.forEach((w) => {
    running[w.id] = round2(w.openingBalance || 0);
  });
  const cyclesMap = {};

  sortedCyclesAsc().forEach((cy) => {
    const workerIds = new Set();
    (cy.allocations || []).forEach((a) => { if (a.workerId) workerIds.add(a.workerId); });
    Object.keys(cy.adjustments || {}).forEach((wid) => {
      const adj = cy.adjustments[wid];
      if (!adj) return;
      const hasAdv = Array.isArray(adj.advances) && adj.advances.length > 0;
      const hasBonus = (Number(adj.bonus) || 0) !== 0;
      const hasPaid = adj.cashPaid !== null && adj.cashPaid !== undefined && adj.cashPaid !== '';
      if (hasAdv || hasBonus || hasPaid) workerIds.add(wid);
    });

    const workersSummary = {};
    let totalGross = 0, totalBonus = 0, totalAdvances = 0, totalNet = 0, totalPaid = 0, totalQtyLbs = 0;

    workerIds.forEach((wid) => {
      const w = getWorker(wid);
      const lines = (cy.allocations || []).filter((a) => a.workerId === wid).map((a) => {
        const m = getMachine(a.machineId);
        const calc = calcAllocEarned(m, a.qty, a.rateOverride);
        return {
          allocId: a.id,
          machineId: a.machineId,
          machineName: m ? m.shortName : 'Unknown',
          rateType: m ? m.rateType : 'per_unit',
          qty: Number(a.qty) || 0,
          units: calc.units,
          rate: calc.rate,
          earned: calc.earned
        };
      });

      const grossWork = round2(lines.reduce((s, l) => s + l.earned, 0));
      const adj = (cy.adjustments && cy.adjustments[wid]) || {};
      const bonus = round2(adj.bonus || 0);
      const bonusNote = adj.bonusNote || '';
      const advances = Array.isArray(adj.advances) ? adj.advances : [];
      const advancesTotal = round2(advances.reduce((s, av) => s + (Number(av.amount) || 0), 0));
      const prevBalance = round2(running[wid] || 0);
      const netPayable = round2(prevBalance + grossWork + bonus - advancesTotal);
      const hasPaidEntry = adj.cashPaid !== null && adj.cashPaid !== undefined && adj.cashPaid !== '';
      const cashPaid = hasPaidEntry ? round2(adj.cashPaid) : null;
      const paidDate = adj.paidDate || cy.payDate || '';
      const isSettled = hasPaidEntry || cy.status === 'finalized';
      const effectivePaid = hasPaidEntry ? cashPaid : 0;
      const closingBalance = isSettled ? round2(netPayable - effectivePaid) : netPayable;

      if (isSettled) {
        running[wid] = closingBalance;
      }

      totalGross = round2(totalGross + grossWork);
      totalBonus = round2(totalBonus + bonus);
      totalAdvances = round2(totalAdvances + advancesTotal);
      totalNet = round2(totalNet + netPayable);
      totalPaid = round2(totalPaid + (hasPaidEntry ? cashPaid : 0));

      workersSummary[wid] = {
        workerId: wid,
        name: w ? w.name : (adj.workerNameSnapshot || 'Removed Worker'),
        role: w ? w.role : '',
        phone: w ? w.phone : '',
        lines,
        grossWork,
        bonus,
        bonusNote,
        advances,
        advancesTotal,
        prevBalance,
        netPayable,
        hasPaidEntry,
        cashPaid,
        paidDate,
        closingBalance,
        isSettled,
        note: adj.note || ''
      };
    });

    totalQtyLbs = round2((Number(cy.main1Lbs) || 0) + (Number(cy.main2Lbs) || 0));
    cyclesMap[cy.id] = {
      cycleId: cy.id,
      workers: workersSummary,
      totalGross,
      totalBonus,
      totalEarnedWithBonus: round2(totalGross + totalBonus),
      totalAdvances,
      totalNet,
      totalPaid,
      totalOutCash: round2(totalAdvances + totalPaid),
      totalQtyLbs,
      costPerLb: totalQtyLbs > 0 ? round2((totalGross + totalBonus) / totalQtyLbs) : 0
    };
  });

  computedCache = { cycles: cyclesMap, workerBalances: running };
}

function computeCustomerLedger(fromDate = '', toDate = '') {
  const openDue = round2(state.business.customerOpeningDue || 0);
  const deliveries = [...state.customer.deliveries].sort((a, b) => (a.date || '').localeCompare(b.date || ''));
  const payments = [...state.customer.payments].sort((a, b) => (a.date || '').localeCompare(b.date || ''));
  const beams = [...state.customer.beams].sort((a, b) => (a.date || '').localeCompare(b.date || ''));

  const allEvents = [];
  deliveries.forEach((d) => allEvents.push({ type: 'delivery', date: d.date, data: d, sort: 1 }));
  payments.forEach((p) => allEvents.push({ type: 'payment', date: p.date, data: p, sort: 2 }));
  allEvents.sort((a, b) => {
    if (a.date !== b.date) return (a.date || '').localeCompare(b.date || '');
    return a.sort - b.sort;
  });

  let running = openDue;
  let openingAtFrom = openDue;
  const rowsInRange = [];
  let totalBilled = 0, totalPaid = 0, totalLbs = 0;

  allEvents.forEach((ev) => {
    if (fromDate && ev.date < fromDate) {
      if (ev.type === 'delivery') openingAtFrom = round2(openingAtFrom + (Number(ev.data.billAmount) || 0));
      else openingAtFrom = round2(openingAtFrom - (Number(ev.data.amount) || 0));
    }
    if (ev.type === 'delivery') running = round2(running + (Number(ev.data.billAmount) || 0));
    else running = round2(running - (Number(ev.data.amount) || 0));

    const inFrom = !fromDate || ev.date >= fromDate;
    const inTo = !toDate || ev.date <= toDate;
    if (inFrom && inTo) {
      rowsInRange.push({ ...ev, runningDue: running });
      if (ev.type === 'delivery') {
        totalBilled = round2(totalBilled + (Number(ev.data.billAmount) || 0));
        totalLbs = round2(totalLbs + (Number(ev.data.lbs) || 0));
      } else {
        totalPaid = round2(totalPaid + (Number(ev.data.amount) || 0));
      }
    }
  });

  const beamsInRange = beams.filter((b) => (!fromDate || b.date >= fromDate) && (!toDate || b.date <= toDate));
  const totalCartons = beamsInRange.reduce((s, b) => s + (Number(b.cartons) || 0), 0);
  const totalBeams = beamsInRange.reduce((s, b) => s + (Number(b.totalBeams) || 0), 0);

  return {
    openingDue: fromDate ? openingAtFrom : openDue,
    closingDue: running,
    totalBilled,
    totalPaid,
    totalLbs,
    avgRate: totalLbs > 0 ? round2(totalBilled / totalLbs) : 0,
    totalCartons,
    totalBeams,
    rows: rowsInRange,
    deliveries: deliveries.filter((d) => (!fromDate || d.date >= fromDate) && (!toDate || d.date <= toDate)),
    payments: payments.filter((p) => (!fromDate || p.date >= fromDate) && (!toDate || p.date <= toDate)),
    beams: beamsInRange
  };
}

function computePnL(fromDate = '', toDate = '') {
  const inRange = (d) => (!fromDate || (d && d >= fromDate)) && (!toDate || (d && d <= toDate));
  const cust = computeCustomerLedger(fromDate, toDate);

  // Direct Labour Accrued (cycles whose toDate or payDate is in range)
  let labourMain = 0, labourKun = 0, labourDrum = 0, labourDriver = 0, labourOther = 0, labourBonus = 0;
  let labourCashOut = 0, lbsProduced = 0, closedCount = 0;

  state.cycles.forEach((cy) => {
    const refDate = cy.toDate || cy.payDate || cy.fromDate;
    if (!inRange(refDate)) return;
    if (cy.status === 'closed') { closedCount++; return; }
    lbsProduced = round2(lbsProduced + (Number(cy.main1Lbs) || 0) + (Number(cy.main2Lbs) || 0));
    const snap = computedCache.cycles[cy.id];
    if (!snap) return;
    Object.values(snap.workers).forEach((ws) => {
      labourBonus = round2(labourBonus + ws.bonus);
      ws.lines.forEach((l) => {
        const m = getMachine(l.machineId);
        const st = m ? m.stage : 'other';
        if (st === 'main') labourMain = round2(labourMain + l.earned);
        else if (st === 'pre') labourKun = round2(labourKun + l.earned);
        else if (st === 'drum') labourDrum = round2(labourDrum + l.earned);
        else if (st === 'delivery') labourDriver = round2(labourDriver + l.earned);
        else labourOther = round2(labourOther + l.earned);
      });
    });
  });

  // Cash actually paid to workers by payment/advance dates in range
  state.cycles.forEach((cy) => {
    Object.values(cy.adjustments || {}).forEach((adj) => {
      if (!adj) return;
      (adj.advances || []).forEach((av) => {
        if (inRange(av.date)) labourCashOut = round2(labourCashOut + (Number(av.amount) || 0));
      });
      if (adj.cashPaid !== null && adj.cashPaid !== undefined && adj.cashPaid !== '') {
        const pd = adj.paidDate || cy.payDate || cy.toDate;
        if (inRange(pd)) labourCashOut = round2(labourCashOut + (Number(adj.cashPaid) || 0));
      }
    });
  });

  const totalLabourAccrued = round2(labourMain + labourKun + labourDrum + labourDriver + labourOther + labourBonus);

  // Expenses (industrial vs residential excluded!)
  let indElec = 0, maint = 0, transport = 0, misc = 0, resElecExcluded = 0;
  state.expenses.forEach((e) => {
    if (!inRange(e.date)) return;
    const amt = round2(e.amount || 0);
    if (e.category === 'electricity_industrial') indElec = round2(indElec + amt);
    else if (e.category === 'electricity_residential') resElecExcluded = round2(resElecExcluded + amt);
    else if (e.category === 'maintenance') maint = round2(maint + amt);
    else if (e.category === 'transport') transport = round2(transport + amt);
    else misc = round2(misc + amt);
  });
  const totalOpExp = round2(indElec + maint + transport + misc);
  const totalAllMillCosts = round2(totalLabourAccrued + totalOpExp);
  const accrualNetProfit = round2(cust.totalBilled - totalAllMillCosts);
  const cashNetFlow = round2(cust.totalPaid - (labourCashOut + totalOpExp));

  return {
    fromDate, toDate,
    grossBilled: cust.totalBilled,
    cashCollected: cust.totalPaid,
    lbsDelivered: cust.totalLbs,
    lbsProduced,
    avgRate: cust.avgRate,
    cartonsIn: cust.totalCartons,
    beamsIn: cust.totalBeams,
    closedCount,
    labourMain, labourKun, labourDrum, labourDriver, labourOther, labourBonus,
    totalLabourAccrued, labourCashOut,
    indElec, maint, transport, misc, totalOpExp, resElecExcluded,
    totalAllMillCosts,
    accrualNetProfit,
    cashNetFlow,
    customerClosingDue: cust.closingDue
  };
}

function monthBounds() {
  const now = todayIso();
  const ym = now.slice(0, 7);
  const [y, m] = ym.split('-').map(Number);
  const last = new Date(y, m, 0).getDate();
  return { from: `${ym}-01`, to: `${ym}-${String(last).padStart(2, '0')}` };
}

function presetToDates(preset) {
  const now = todayIso();
  if (preset === 'fy2627') return { from: '2026-07-01', to: '2027-06-30', label: 'FY 2026-2027' };
  if (preset === 'fy2526') return { from: '2025-07-01', to: '2026-06-30', label: 'FY 2025-2026' };
  if (preset === 'month') {
    const b = monthBounds();
    return { ...b, label: `Month ${b.from.slice(0, 7)}` };
  }
  if (preset === 'qtr') return { from: addDays(now, -90), to: now, label: 'Last 90 Days' };
  if (preset === 'custom') return { from: $('repPnlFrom').value || '', to: $('repPnlTo').value || '', label: 'Custom Period' };
  return { from: '', to: '', label: 'All Time' };
}

/* ---------- Modal Helper ---------- */
function openModal(title, html, onReady) {
  $('modalTitle').textContent = title;
  $('modalBody').innerHTML = html;
  $('modalBackdrop').hidden = false;
  if (onReady) onReady($('modalBody'));
}
function closeModal() {
  $('modalBackdrop').hidden = true;
  $('modalBody').innerHTML = '';
}

/* ---------- Auth & Security ---------- */
function showAuthScreen() {
  $('appShell').hidden = true;
  if (!state.auth.passwordHash) {
    pendingSetupKey = generateRecoveryKey();
    $('setupRecoveryKey').textContent = pendingSetupKey;
    $('setupEmail').value = state.auth.recoveryEmail || state.business.email || '';
    $('setupPass').value = '';
    $('setupPass2').value = '';
    $('setupKeySaved').checked = false;
    $('setupError').hidden = true;
    $('setupScreen').hidden = false;
    $('lockScreen').hidden = true;
  } else {
    $('setupScreen').hidden = true;
    $('lockScreen').hidden = false;
    $('loginPass').value = '';
    $('loginError').hidden = true;
    setTimeout(() => $('loginPass').focus(), 100);
  }
}

function enterApp() {
  unlocked = true;
  lastActivityTs = Date.now();
  $('setupScreen').hidden = true;
  $('lockScreen').hidden = true;
  $('appShell').hidden = false;
  recomputeAll();
  renderAll();
  updateBackupIndicator();
}

function lockApp() {
  unlocked = false;
  showAuthScreen();
}

async function verifyPassword(pw) {
  if (!pw || !state.auth.passwordHash) return false;
  const h = await sha256Hex(state.auth.salt + ':' + pw);
  return h === state.auth.passwordHash;
}

function requirePdfPassword(desc, fn) {
  pendingPdfFn = fn;
  $('pdfAuthDesc').textContent = desc || 'Enter your app password to unlock and export this PDF document with your authorized signature.';
  $('pdfPwInput').value = '';
  $('pdfPwErr').hidden = true;
  $('pdfAuthModal').hidden = false;
  setTimeout(() => $('pdfPwInput').focus(), 80);
}

/* ---------- Navigation ---------- */
function switchTab(tab) {
  document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
  const target = $(`view-${tab}`);
  if (target) target.classList.add('active');
  document.querySelectorAll('.nav-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.nav === tab);
  });
  if (tab === 'dashboard') renderDashboard();
  if (tab === 'payroll') {
    if (activeCycleId && getCycle(activeCycleId)) renderCycleEditor(activeCycleId);
    else { activeCycleId = null; renderCycleList(); }
  }
  if (tab === 'customer') renderCustomerView();
  if (tab === 'expenses') renderExpensesView();
  if (tab === 'more') openMorePane(null);
  window.scrollTo({ top: 0, behavior: 'instant' });
}

function openMorePane(paneName) {
  $('moreMenuPane').hidden = !!paneName;
  document.querySelectorAll('.more-sub').forEach((el) => { el.hidden = true; });
  if (paneName) {
    const el = $(`pane-${paneName}`);
    if (el) el.hidden = false;
    if (paneName === 'workers') renderWorkersRoster();
    if (paneName === 'machines') renderMachinesConfig();
    if (paneName === 'reports') renderReportsTab();
    if (paneName === 'settings') renderSettingsTab();
    if (paneName === 'backup') renderBackupTab();
  }
  window.scrollTo({ top: 0, behavior: 'instant' });
}

/* ---------- Render All ---------- */
function renderAll() {
  $('hdrTitle').textContent = state.business.name || 'M/S Nazmul Twisting Mills';
  $('hdrSub').textContent = `FY ${state.business.fiscalYear || '2026-2027'} • Sirajganj`;
  renderDashboard();
  if (activeCycleId && getCycle(activeCycleId)) renderCycleEditor(activeCycleId);
  else renderCycleList();
  renderCustomerView();
  renderExpensesView();
}

function updateBackupIndicator() {
  const lastAny = state.auth.lastDriveBackupAt || state.auth.lastBackupAt || '';
  const dot = $('backupDot');
  const banner = $('backupAlertBanner');
  if (!lastAny) {
    dot.className = 'dot warn';
    if (state.cycles.length || state.customer.deliveries.length || state.expenses.length) {
      banner.hidden = false;
      $('backupAlertText').textContent = 'No backup saved yet. Tap to save to Drive.';
    } else {
      banner.hidden = true;
    }
    return;
  }
  const days = Math.floor((Date.now() - new Date(lastAny).getTime()) / 86400000);
  if (days >= 7) {
    dot.className = 'dot warn';
    banner.hidden = false;
    $('backupAlertText').textContent = `Last backup was ${days} days ago.`;
  } else {
    dot.className = 'dot ok';
    banner.hidden = true;
  }
}

/* ---------- DASHBOARD ---------- */
function renderDashboard() {
  const cust = computeCustomerLedger();
  const mb = monthBounds();
  const pnlM = computePnL(mb.from, mb.to);

  $('dashCustDue').textContent = fmtTk(cust.closingDue);
  $('dashCustSub').textContent = cust.closingDue > 0 ? 'Customer owes you' : (cust.closingDue < 0 ? 'Advance from customer' : 'All settled');

  let owedToWorkers = 0, owedByWorkers = 0;
  Object.values(computedCache.workerBalances).forEach((b) => {
    if (b > 0) owedToWorkers = round2(owedToWorkers + b);
    else if (b < 0) owedByWorkers = round2(owedByWorkers + Math.abs(b));
  });
  const netW = round2(owedToWorkers - owedByWorkers);
  $('dashWorkerDue').textContent = fmtTk(netW);
  $('dashWorkerSub').textContent = `Due ${fmtTk(owedToWorkers, false)} | Adv ${fmtTk(owedByWorkers, false)}`;

  $('dashMonthBill').textContent = fmtTk(pnlM.grossBilled);
  $('dashMonthLbs').textContent = `${fmtNum(pnlM.lbsDelivered, 0)} lb delivered`;
  $('dashMonthProfit').textContent = fmtTk(pnlM.accrualNetProfit);
  $('dashMonthExp').textContent = `Cost: ${fmtTk(pnlM.totalAllMillCosts, false)} (incl. labour)`;

  // Active/latest cycle
  const sortedDesc = sortedCyclesAsc().reverse();
  const latest = sortedDesc[0];
  if (!latest) {
    $('dashActiveCycle').innerHTML = `<div class="empty">No billing cycles yet.<br><button type="button" class="btn primary sm" style="margin-top:8px;" id="dashStartCycleBtn">+ Start First Weekly Cycle</button></div>`;
    const btn = $('dashStartCycleBtn');
    if (btn) btn.onclick = createNewCycle;
  } else {
    const snap = computedCache.cycles[latest.id] || { totalQtyLbs: 0, totalEarnedWithBonus: 0, totalPaid: 0 };
    $('dashActiveCycle').innerHTML = `
      <div class="item-top">
        <div>
          <div class="item-title">${esc(latest.code)} • ${fmtDate(latest.fromDate)} – ${fmtDate(latest.toDate)}</div>
          <div class="item-sub">${latest.status === 'closed' ? `Closed: ${esc(latest.closedReason || 'Factory idle')}` : `${fmtNum(snap.totalQtyLbs, 1)} lb (${fmtNum(snap.totalQtyLbs / getUnitDivisor(), 2)} units) • Pay: ${fmtDate(latest.payDate)}`}</div>
        </div>
        <span class="pill ${latest.status}">${latest.status}</span>
      </div>
      <div class="item-foot">
        <span class="sub">Labour: <strong>${fmtTk(snap.totalEarnedWithBonus)}</strong> | Paid: <strong>${fmtTk(snap.totalPaid)}</strong></span>
        <button type="button" class="chip-btn primary-chip" id="dashOpenLatestBtn">Open Cycle</button>
      </div>`;
    $('dashOpenLatestBtn').onclick = () => {
      activeCycleId = latest.id;
      switchTab('payroll');
    };
  }

  // Worker balances
  const actWorkers = state.workers.filter((w) => w.active || (computedCache.workerBalances[w.id] || 0) !== 0);
  $('dashWorkerBalances').innerHTML = actWorkers.length ? actWorkers.map((w) => {
    const b = round2(computedCache.workerBalances[w.id] || 0);
    const cls = b > 0 ? 'pos' : (b < 0 ? 'neg' : 'ok');
    const lbl = b > 0 ? `Due ${fmtTk(b)}` : (b < 0 ? `Adv ${fmtTk(Math.abs(b))}` : 'Settled');
    return `<div class="compact-row">
      <div><strong>${esc(w.name)}</strong>${!w.active ? ' <span class="pill slate">Left</span>' : ''}<div class="item-sub">${esc(w.role)}</div></div>
      <span class="item-amt ${cls}" style="font-size:0.86rem;">${lbl}</span>
    </div>`;
  }).join('') : '<div class="empty">No workers configured.</div>';

  // Legal card
  const biz = state.business;
  $('dashLegalCard').innerHTML = `
    <div style="font-size:0.8rem;line-height:1.5;">
      <strong>${esc(biz.name)}</strong> • Prop: ${esc(biz.proprietor)}<br>
      Trade License: <strong>${esc(biz.licenseNo)}</strong> (Valid: ${esc(biz.licenseValidTill)})<br>
      TIN: <strong>${esc(biz.tin)}</strong> • Tel: ${esc(biz.phone)}<br>
      <span class="sub">${esc(biz.address)}</span>
    </div>`;
}

/* ---------- PAYROLL CYCLES ---------- */
function renderCycleList() {
  $('payrollListPane').hidden = false;
  $('payrollEditorPane').hidden = true;
  const list = sortedCyclesAsc().reverse();
  if (!list.length) {
    $('cycleList').innerHTML = `<div class="empty">No weekly cycles created yet.<br>Tap <strong>+ New Cycle</strong> to enter Main 1 &amp; Main 2 lbs and auto-calculate Kun, Drum &amp; worker bills.</div>`;
    return;
  }
  $('cycleList').innerHTML = list.map((cy) => {
    const snap = computedCache.cycles[cy.id] || { totalQtyLbs: 0, totalEarnedWithBonus: 0, totalPaid: 0, workers: {} };
    const wCount = Object.keys(snap.workers).length;
    return `<div class="item-card" data-open-cycle="${esc(cy.id)}" style="cursor:pointer;">
      <div class="item-top">
        <div>
          <div class="item-title">${esc(cy.code)} <span class="pill ${cy.status}">${cy.status}</span></div>
          <div class="item-sub">${fmtDate(cy.fromDate)} → ${fmtDate(cy.toDate)} • Pay: ${fmtDate(cy.payDate)}</div>
        </div>
        <div class="item-amt">
          ${cy.status === 'closed' ? '<span class="sub">Closed</span>' : fmtTk(snap.totalEarnedWithBonus)}
          <div class="item-sub">${cy.status === 'closed' ? esc(cy.closedReason || 'Bondho') : `${fmtNum(snap.totalQtyLbs, 1)} lb`}</div>
        </div>
      </div>
      <div class="item-foot">
        <span class="sub">${wCount} worker(s) • Paid: ${fmtTk(snap.totalPaid)}</span>
        <span class="text-link">Edit / Bills →</span>
      </div>
    </div>`;
  }).join('');

  $('cycleList').querySelectorAll('[data-open-cycle]').forEach((el) => {
    el.onclick = () => {
      activeCycleId = el.dataset.openCycle;
      renderCycleEditor(activeCycleId);
    };
  });
}

function createNewCycle() {
  const existing = sortedCyclesAsc();
  let from = addDays(todayIso(), -6);
  if (existing.length) {
    const lastTo = existing[existing.length - 1].toDate;
    if (lastTo) from = addDays(lastTo, 1);
  }
  const to = addDays(from, 6);
  const payDate = nextFridayIso(addDays(to, -2));
  const yr = to.slice(0, 4);
  const code = `W-${yr}-${String(existing.length + 1).padStart(2, '0')}`;
  const cy = {
    id: uid('cy'),
    code,
    fromDate: from,
    toDate: to,
    payDate,
    status: 'draft',
    closedReason: '',
    main1Lbs: 0,
    main2Lbs: 0,
    allocations: [],
    adjustments: {},
    notes: '',
    createdAt: new Date().toISOString()
  };
  state.cycles.push(cy);
  saveState();
  activeCycleId = cy.id;
  switchTab('payroll');
  toast(`Created ${code}`);
}

function autoFillRoster(cy) {
  const m1 = Number(cy.main1Lbs) || 0;
  const m2 = Number(cy.main2Lbs) || 0;
  if (m1 <= 0 && m2 <= 0) {
    toast('Enter Main 1 or Main 2 lbs first.');
    return;
  }
  const newAllocs = [];
  state.machines.filter((m) => m.active).forEach((m) => {
    let q = targetQtyForMachine(m, cy);
    if (m.rateType === 'manual_amount') q = 0;
    else if (m.rateType === 'fixed') q = 1;
    else if (q === null) q = (m.stage === 'delivery') ? 1 : 0;
    if (q <= 0 && m.stage !== 'delivery' && m.rateType !== 'manual_amount') return;
    // Find active worker assigned by default to this machine
    const defW = state.workers.find((w) => w.active && Array.isArray(w.defaultMachineIds) && w.defaultMachineIds.includes(m.id));
    if (defW) {
      newAllocs.push({
        id: uid('al'),
        machineId: m.id,
        workerId: defW.id,
        qty: q,
        rateOverride: '',
        note: ''
      });
    }
  });
  if (cy.allocations.length && !confirm('Replace existing machine allocations with the standard roster?')) return;
  cy.allocations = newAllocs;
  saveState();
  renderCycleEditor(cy.id);
  toast('Standard roster auto-filled!');
}

function renderCycleEditor(id) {
  const cy = getCycle(id);
  if (!cy) { activeCycleId = null; renderCycleList(); return; }
  recomputeAll();
  $('payrollListPane').hidden = true;
  $('payrollEditorPane').hidden = false;

  $('cyCode').value = cy.code || '';
  $('cyStatus').value = cy.status || 'draft';
  $('cycleStatusPill').className = `pill ${cy.status}`;
  $('cycleStatusPill').textContent = cy.status;
  $('cyFrom').value = cy.fromDate || '';
  $('cyTo').value = cy.toDate || '';
  $('cyPayDate').value = cy.payDate || '';
  $('cyClosedReason').value = cy.closedReason || '';
  $('cyNotes').value = cy.notes || '';
  $('cyClosedWrap').hidden = cy.status !== 'closed';
  $('cyProductionBlock').hidden = cy.status === 'closed';

  const div = getUnitDivisor();
  $('cyDivisorTxt').textContent = div;
  $('cyMain1Lbs').value = cy.main1Lbs || '';
  $('cyMain2Lbs').value = cy.main2Lbs || '';

  updateCycleTotalsHeader(cy);
  renderMachineAllocCards(cy);
  renderWorkerSettlementCards(cy);
}

function updateCycleTotalsHeader(cy) {
  const div = getUnitDivisor();
  const m1 = Number(cy.main1Lbs) || 0;
  const m2 = Number(cy.main2Lbs) || 0;
  const tot = round2(m1 + m2);
  $('cyM1Hint').textContent = `${fmtNum(m1 / div, 2)} units`;
  $('cyM2Hint').textContent = `${fmtNum(m2 / div, 2)} units`;
  $('cyTotalLbs').textContent = `${fmtNum(tot, 1)} lb`;
  $('cyTotalUnits').textContent = fmtNum(tot / div, 2);

  // Estimate labour based on active machine rates
  let est = 0;
  state.machines.filter((m) => m.active).forEach((m) => {
    if (m.rateType === 'manual_amount') return;
    const t = targetQtyForMachine(m, cy);
    if (t !== null && t > 0) est += calcAllocEarned(m, t, '').earned;
    else if (m.rateType === 'fixed' && m.rate > 0) est += Number(m.rate);
  });
  $('cyEstLabour').textContent = fmtTk(est);

  const snap = computedCache.cycles[cy.id] || { totalEarnedWithBonus: 0, totalPaid: 0 };
  $('cySumEarned').textContent = fmtTk(snap.totalEarnedWithBonus);
  $('cySumPaid').textContent = fmtTk(snap.totalPaid);
}

function workerOptionsHtml(selectedId) {
  const active = state.workers.filter((w) => w.active);
  const inactive = state.workers.filter((w) => !w.active);
  let html = `<option value="">-- Select worker --</option>`;
  active.forEach((w) => {
    html += `<option value="${esc(w.id)}" ${w.id === selectedId ? 'selected' : ''}>${esc(w.name)}</option>`;
  });
  if (inactive.length) {
    html += `<optgroup label="Inactive / Left">`;
    inactive.forEach((w) => {
      html += `<option value="${esc(w.id)}" ${w.id === selectedId ? 'selected' : ''}>${esc(w.name)} (Left)</option>`;
    });
    html += `</optgroup>`;
  }
  return html;
}

function renderMachineAllocCards(cy) {
  const machines = state.machines.filter((m) => m.active || cy.allocations.some((a) => a.machineId === m.id));
  const div = getUnitDivisor();

  $('cyMachineCards').innerHTML = machines.map((m) => {
    const rows = cy.allocations.filter((a) => a.machineId === m.id);
    const target = targetQtyForMachine(m, cy);
    const assignedQty = round2(rows.reduce((s, r) => s + (Number(r.qty) || 0), 0));
    const rateLabel = m.rateType === 'per_unit' ? `৳${m.rate}/unit (÷${div})`
      : m.rateType === 'manual_amount' ? 'Manual amount (৳ entered per cycle)'
      : m.rateType === 'fixed' ? `৳${m.rate}/week`
      : m.rateType === 'per_trip' ? `৳${m.rate}/trip`
      : `৳${m.rate}/lb`;

    let badge = '';
    if (m.rateType === 'manual_amount') {
      badge = assignedQty > 0
        ? `<span class="alloc-bar ok">Manual: ${fmtTk(assignedQty)}</span>`
        : `<span class="alloc-bar warn">Enter amount (৳)</span>`;
    } else if (target !== null && target > 0) {
      const diff = round2(assignedQty - target);
      if (Math.abs(diff) < 0.01) badge = `<span class="alloc-bar ok">${fmtNum(assignedQty, 1)} / ${fmtNum(target, 1)} lb ✓</span>`;
      else if (diff < 0) badge = `<span class="alloc-bar warn">${fmtNum(Math.abs(diff), 1)} lb left</span>`;
      else badge = `<span class="alloc-bar warn">Over +${fmtNum(diff, 1)} lb</span>`;
    } else if (m.stage === 'delivery' && m.rate === 0) {
      badge = `<span class="alloc-bar warn">Set rate in Machines</span>`;
    }

    const qtyPh = m.rateType === 'manual_amount' ? 'Amount (৳)'
      : m.rateType === 'fixed' ? 'Weeks (1)'
      : (m.rateType === 'per_trip' ? 'Trips' : 'lbs');
    const qtyStep = m.rateType === 'manual_amount' ? '1' : '0.1';

    return `<div class="mach-card">
      <div class="mach-head">
        <div>
          <strong style="font-size:0.88rem;">${esc(m.name)}</strong>
          <div class="item-sub">${esc(rateLabel)}</div>
        </div>
        ${badge}
      </div>
      <div>
        ${rows.map((r) => {
          const calc = calcAllocEarned(m, r.qty, r.rateOverride);
          const showVal = (m.rateType === 'manual_amount' && Number(r.qty) === 0)
            ? '' : (r.qty !== '' && r.qty !== null ? esc(r.qty) : '');
          return `<div class="mach-alloc-row" data-alloc-id="${esc(r.id)}">
            <select data-al-field="workerId">${workerOptionsHtml(r.workerId)}</select>
            <input type="number" step="${qtyStep}" min="0" inputmode="decimal" placeholder="${qtyPh}" data-al-field="qty" value="${showVal}" />
            <div class="mach-earned">${fmtTk(calc.earned)}</div>
            <button type="button" class="chip-btn danger" data-al-del="${esc(r.id)}" title="Remove">×</button>
          </div>`;
        }).join('')}
      </div>
      <div style="display:flex;justify-content:space-between;align-items:center;margin-top:4px;">
        <button type="button" class="chip-btn" data-al-add="${esc(m.id)}">+ ${rows.length ? 'Split / Add Worker' : 'Assign Worker'}</button>
        ${m.rateType !== 'manual_amount' && target !== null && target > 0 && rows.length === 0 ? `<small class="sub">Auto target: ${fmtNum(target, 1)} lb</small>` : ''}
      </div>
    </div>`;
  }).join('');

  // Bind add allocation
  $('cyMachineCards').querySelectorAll('[data-al-add]').forEach((btn) => {
    btn.onclick = () => {
      const mId = btn.dataset.alAdd;
      const m = getMachine(mId);
      const target = targetQtyForMachine(m, cy);
      const used = cy.allocations.filter((a) => a.machineId === mId).reduce((s, r) => s + (Number(r.qty) || 0), 0);
      let sugQty = 0;
      if (m.rateType === 'manual_amount') sugQty = 0;
      else if (target !== null) sugQty = Math.max(0, round2(target - used));
      else if (m.rateType === 'fixed') sugQty = 1;
      const defW = state.workers.find((w) => w.active && (w.defaultMachineIds || []).includes(mId));
      const alreadyUsed = cy.allocations.some((a) => a.machineId === mId && defW && a.workerId === defW.id);
      cy.allocations.push({
        id: uid('al'),
        machineId: mId,
        workerId: (!alreadyUsed && defW) ? defW.id : '',
        qty: sugQty,
        rateOverride: '',
        note: ''
      });
      saveState();
      renderCycleEditor(cy.id);
    };
  });

  // Bind delete allocation
  $('cyMachineCards').querySelectorAll('[data-al-del]').forEach((btn) => {
    btn.onclick = () => {
      cy.allocations = cy.allocations.filter((a) => a.id !== btn.dataset.alDel);
      saveState();
      renderCycleEditor(cy.id);
    };
  });

  // Bind live edits
  $('cyMachineCards').querySelectorAll('[data-alloc-id]').forEach((rowEl) => {
    const alId = rowEl.dataset.allocId;
    const al = cy.allocations.find((a) => a.id === alId);
    if (!al) return;
    rowEl.querySelector('[data-al-field="workerId"]').onchange = (e) => {
      al.workerId = e.target.value;
      saveState();
      renderCycleEditor(cy.id);
    };
    const qtyEl = rowEl.querySelector('[data-al-field="qty"]');
    qtyEl.oninput = (e) => {
      al.qty = e.target.value === '' ? 0 : Number(e.target.value);
      const m = getMachine(al.machineId);
      rowEl.querySelector('.mach-earned').textContent = fmtTk(calcAllocEarned(m, al.qty, al.rateOverride).earned);
      saveState();
      updateCycleTotalsHeader(cy);
      renderWorkerSettlementCards(cy);
    };
    qtyEl.onchange = () => renderCycleEditor(cy.id);
  });
}

function renderWorkerSettlementCards(cy) {
  const snap = computedCache.cycles[cy.id];
  const entries = snap ? Object.values(snap.workers) : [];
  if (!entries.length) {
    $('cyWorkerCards').innerHTML = `<div class="empty">Assign workers to machines above (or tap <strong>Auto-Fill Roster</strong>) to generate individual bills.</div>`;
    return;
  }

  $('cyWorkerCards').innerHTML = entries.map((ws) => {
    const net = ws.netPayable;
    const r50d = Math.floor(net / 50) * 50;
    const r50u = Math.ceil(net / 50) * 50;
    const r100d = Math.floor(net / 100) * 100;
    const r100u = Math.ceil(net / 100) * 100;

    const balCls = ws.closingBalance > 0.009 ? 'due' : (ws.closingBalance < -0.009 ? 'over' : 'zero');
    const balTxt = ws.closingBalance > 0.009
      ? `Mill owes worker: +${fmtTk(ws.closingBalance)} (carried forward)`
      : ws.closingBalance < -0.009
      ? `Worker overpaid: -${fmtTk(Math.abs(ws.closingBalance))} (deducted next)`
      : 'Fully settled (৳ 0)';

    const prevTxt = ws.prevBalance > 0.009 ? `+${fmtTk(ws.prevBalance)} (Prev Due)`
      : ws.prevBalance < -0.009 ? `-${fmtTk(Math.abs(ws.prevBalance))} (Prev Overpaid)`
      : '৳ 0';

    return `<div class="ws-card" data-ws-id="${esc(ws.workerId)}">
      <div class="item-top">
        <div>
          <div class="item-title">${esc(ws.name)}</div>
          <div class="item-sub">${esc(ws.role || 'Worker')} • ${ws.lines.length} machine line(s)</div>
        </div>
        <button type="button" class="chip-btn primary-chip" data-ws-pdf="${esc(ws.workerId)}">PDF Bill</button>
      </div>

      <div class="ws-lines">
        ${ws.lines.map((l) => {
          const detail = l.rateType === 'per_unit'
            ? `${fmtNum(l.qty, 1)} lb (${fmtNum(l.units, 2)} u × ৳${l.rate})`
            : l.rateType === 'fixed'
            ? `${l.qty} wk × ৳${l.rate}`
            : l.rateType === 'manual_amount'
            ? (getMachine(l.machineId)?.stage === 'delivery' ? 'Manual delivery amount' : 'Manual amount')
            : `${l.qty} × ৳${l.rate}`;
          return `<div class="ws-line">
            <span><strong>${esc(l.machineName)}</strong>: ${detail}</span>
            <span>${fmtTk(l.earned)}</span>
          </div>`;
        }).join('') || '<div class="sub">No machine work recorded (advance/bonus only)</div>'}
      </div>

      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:5px;">
        <button type="button" class="chip-btn" data-ws-add-adv="${esc(ws.workerId)}">+ Advance</button>
        <button type="button" class="chip-btn" data-ws-bonus="${esc(ws.workerId)}">${ws.bonus ? `Bonus: ${fmtTk(ws.bonus)}` : '+ Bonus'}</button>
      </div>
      ${ws.advances.map((av) => `<div class="adv-item">
        <span>Adv (${fmtDate(av.date)})${av.note ? ': ' + esc(av.note) : ''}</span>
        <span><strong>-${fmtTk(av.amount)}</strong> <button type="button" style="border:0;background:none;color:var(--danger);font-weight:700;cursor:pointer;" data-del-adv="${esc(ws.workerId)}|${esc(av.id)}">×</button></span>
      </div>`).join('')}

      <div class="ws-calc">
        <div class="ws-line"><span>Gross Work Earned</span><span>${fmtTk(ws.grossWork)}</span></div>
        ${ws.bonus ? `<div class="ws-line"><span>Bonus ${ws.bonusNote ? `(${esc(ws.bonusNote)})` : ''}</span><span>+${fmtTk(ws.bonus)}</span></div>` : ''}
        <div class="ws-line"><span>Previous Carry-Forward Balance</span><span>${prevTxt}</span></div>
        ${ws.advancesTotal ? `<div class="ws-line"><span>Less: Mid-week Advances</span><span>-${fmtTk(ws.advancesTotal)}</span></div>` : ''}
        <div class="ws-line net"><span>Net Payable</span><span>${fmtTk(ws.netPayable)}</span></div>
      </div>

      <div class="row-2" style="margin-top:8px;">
        <div class="field" style="margin-bottom:2px;">
          <label>Actual Cash Paid (৳)</label>
          <input type="number" step="1" min="0" inputmode="decimal" placeholder="Enter cash given" data-ws-paid="${esc(ws.workerId)}" value="${ws.hasPaidEntry ? esc(ws.cashPaid) : ''}" />
        </div>
        <div class="field" style="margin-bottom:2px;">
          <label>Paid Date</label>
          <input type="date" data-ws-pdate="${esc(ws.workerId)}" value="${esc(ws.paidDate || cy.payDate || '')}" />
        </div>
      </div>
      <div class="round-row">
        <button type="button" class="chip-btn round-btn" data-ws-setpaid="${esc(ws.workerId)}|${Math.max(0, round2(net))}">Exact ${fmtTk(Math.max(0, net), false)}</button>
        ${r100d >= 0 && r100d !== net ? `<button type="button" class="chip-btn round-btn" data-ws-setpaid="${esc(ws.workerId)}|${r100d}">↓ ${fmtTk(r100d, false)}</button>` : ''}
        ${r50d >= 0 && r50d !== r100d && r50d !== net ? `<button type="button" class="chip-btn round-btn" data-ws-setpaid="${esc(ws.workerId)}|${r50d}">↓ ${fmtTk(r50d, false)}</button>` : ''}
        ${r50u >= 0 && r50u !== net && r50u !== r100u ? `<button type="button" class="chip-btn round-btn" data-ws-setpaid="${esc(ws.workerId)}|${r50u}">↑ ${fmtTk(r50u, false)}</button>` : ''}
        ${r100u >= 0 && r100u !== net ? `<button type="button" class="chip-btn round-btn" data-ws-setpaid="${esc(ws.workerId)}|${r100u}">↑ ${fmtTk(r100u, false)}</button>` : ''}
      </div>

      <div class="balance-banner ${balCls}">
        <span>${ws.hasPaidEntry || cy.status === 'finalized' ? balTxt : `Unpaid Draft Balance: ${fmtTk(ws.netPayable)}`}</span>
      </div>
    </div>`;
  }).join('');

  // Bind PDF button
  $('cyWorkerCards').querySelectorAll('[data-ws-pdf]').forEach((b) => {
    b.onclick = () => {
      const wid = b.dataset.wsPdf;
      requirePdfPassword(`Export Individual Worker Bill for ${getWorker(wid)?.name || 'worker'}?`, () => printIndividualWorkerBill(cy.id, wid));
    };
  });

  // Bind Advance modal
  $('cyWorkerCards').querySelectorAll('[data-ws-add-adv]').forEach((b) => {
    b.onclick = () => openAdvanceModal(cy.id, b.dataset.wsAddAdv);
  });

  // Bind Delete advance
  $('cyWorkerCards').querySelectorAll('[data-del-adv]').forEach((b) => {
    b.onclick = () => {
      const [wid, avId] = b.dataset.delAdv.split('|');
      const adj = ensureAdj(cy, wid);
      adj.advances = (adj.advances || []).filter((av) => av.id !== avId);
      saveState();
      renderCycleEditor(cy.id);
    };
  });

  // Bind Bonus modal
  $('cyWorkerCards').querySelectorAll('[data-ws-bonus]').forEach((b) => {
    b.onclick = () => {
      const wid = b.dataset.wsBonus;
      const adj = ensureAdj(cy, wid);
      openModal(`Bonus — ${getWorker(wid)?.name || 'Worker'}`, `
        <div class="field"><label>Bonus Amount (৳)</label><input id="mBonusAmt" type="number" min="0" step="10" value="${esc(adj.bonus || '')}" /></div>
        <div class="field"><label>Reason / Note</label><input id="mBonusNote" type="text" placeholder="e.g. Eid bonus, attendance" value="${esc(adj.bonusNote || '')}" /></div>
        <button type="button" class="btn primary full" id="mBonusSave">Save Bonus</button>
      `, (body) => {
        body.querySelector('#mBonusSave').onclick = () => {
          adj.bonus = round2(body.querySelector('#mBonusAmt').value || 0);
          adj.bonusNote = body.querySelector('#mBonusNote').value.trim();
          saveState();
          closeModal();
          renderCycleEditor(cy.id);
        };
      });
    };
  });

  // Bind rounding buttons
  $('cyWorkerCards').querySelectorAll('[data-ws-setpaid]').forEach((b) => {
    b.onclick = () => {
      const [wid, amt] = b.dataset.wsSetpaid.split('|');
      const adj = ensureAdj(cy, wid);
      adj.cashPaid = round2(Number(amt));
      if (!adj.paidDate) adj.paidDate = cy.payDate || todayIso();
      adj.workerNameSnapshot = getWorker(wid)?.name || '';
      saveState();
      renderCycleEditor(cy.id);
    };
  });

  // Bind manual cash paid input
  $('cyWorkerCards').querySelectorAll('[data-ws-paid]').forEach((inp) => {
    inp.onchange = (e) => {
      const wid = inp.dataset.wsPaid;
      const adj = ensureAdj(cy, wid);
      adj.cashPaid = e.target.value === '' ? null : round2(Number(e.target.value));
      adj.workerNameSnapshot = getWorker(wid)?.name || '';
      saveState();
      renderCycleEditor(cy.id);
    };
  });

  $('cyWorkerCards').querySelectorAll('[data-ws-pdate]').forEach((inp) => {
    inp.onchange = (e) => {
      const wid = inp.dataset.wsPdate;
      const adj = ensureAdj(cy, wid);
      adj.paidDate = e.target.value;
      saveState();
    };
  });
}

function ensureAdj(cy, wid) {
  if (!cy.adjustments) cy.adjustments = {};
  if (!cy.adjustments[wid]) cy.adjustments[wid] = { bonus: 0, bonusNote: '', advances: [], cashPaid: null, paidDate: cy.payDate || '', note: '' };
  return cy.adjustments[wid];
}

function openAdvanceModal(preCycleId, preWorkerId) {
  const cyList = sortedCyclesAsc().reverse();
  if (!cyList.length) {
    toast('Create a weekly cycle first so advances link cleanly to payroll.');
    return;
  }
  const cyOpts = cyList.map((c) => `<option value="${esc(c.id)}" ${c.id === (preCycleId || cyList[0].id) ? 'selected' : ''}>${esc(c.code)} (${fmtDate(c.fromDate)}–${fmtDate(c.toDate)})</option>`).join('');
  openModal('Record Mid-Week Cash Advance', `
    <div class="field"><label>Billing Cycle</label><select id="mAdvCycle">${cyOpts}</select></div>
    <div class="field"><label>Worker</label><select id="mAdvWorker">${workerOptionsHtml(preWorkerId || '')}</select></div>
    <div class="row-2">
      <div class="field"><label>Date Taken</label><input id="mAdvDate" type="date" value="${todayIso()}" /></div>
      <div class="field"><label>Amount (৳)</label><input id="mAdvAmt" type="number" min="1" step="10" inputmode="numeric" placeholder="500" /></div>
    </div>
    <div class="field"><label>Note (Optional)</label><input id="mAdvNote" type="text" placeholder="e.g. Tuesday advance" /></div>
    <button type="button" class="btn primary full" id="mAdvSave">Save Advance</button>
  `, (body) => {
    body.querySelector('#mAdvSave').onclick = () => {
      const cy = getCycle(body.querySelector('#mAdvCycle').value);
      const wid = body.querySelector('#mAdvWorker').value;
      const amt = round2(body.querySelector('#mAdvAmt').value);
      if (!cy || !wid || amt <= 0) { toast('Choose worker and enter valid amount.'); return; }
      const adj = ensureAdj(cy, wid);
      adj.advances = adj.advances || [];
      adj.advances.push({
        id: uid('adv'),
        date: body.querySelector('#mAdvDate').value || todayIso(),
        amount: amt,
        note: body.querySelector('#mAdvNote').value.trim()
      });
      adj.workerNameSnapshot = getWorker(wid)?.name || '';
      saveState();
      closeModal();
      toast(`Advance of ${fmtTk(amt)} recorded`);
      if (activeCycleId === cy.id) renderCycleEditor(cy.id);
      renderDashboard();
    };
  });
}

/* ---------- CUSTOMER LEDGER ---------- */
function renderCustomerView() {
  const c = computeCustomerLedger();
  $('custTotalBilled').textContent = fmtTk(c.totalBilled);
  $('custTotalLbs').textContent = `${fmtNum(c.totalLbs, 0)} lb delivered`;
  $('custTotalPaid').textContent = fmtTk(c.totalPaid);
  $('custAvgRate').textContent = `Avg ৳${fmtNum(c.avgRate, 2)}/lb`;
  $('custBalanceDue').textContent = fmtTk(c.closingDue);
  $('custDueStatus').textContent = c.closingDue > 0 ? 'Customer owes you' : (c.closingDue < 0 ? 'Customer overpaid' : 'Settled');
  $('custTotalBeams').textContent = `${c.totalBeams}`;
  $('custTotalCartons').textContent = `${c.totalCartons} cartons`;

  document.querySelectorAll('[data-ctab]').forEach((b) => b.classList.toggle('active', b.dataset.ctab === custTab));

  const listEl = $('custList');
  if (custTab === 'ledger') {
    const rows = [...c.rows].reverse();
    if (!rows.length) {
      listEl.innerHTML = `<div class="empty">No customer bills or payments yet.<br>Tap <strong>+ Entry</strong> to log weekly notebook entries (lbs × rate = bill, payment).</div>`;
      return;
    }
    listEl.innerHTML = rows.map((r) => {
      const isDel = r.type === 'delivery';
      return `<div class="item-card">
        <div class="item-top">
          <div>
            <div class="item-title">${isDel ? `Bill: ${fmtNum(r.data.lbs, 1)} lb × ৳${r.data.rate}` : 'Cash Payment Received'}</div>
            <div class="item-sub">${fmtDate(r.date)}${r.data.notebookRef ? ` • Ref: ${esc(r.data.notebookRef)}` : ''}${r.data.notes ? ` • ${esc(r.data.notes)}` : ''}</div>
          </div>
          <div class="item-amt ${isDel ? 'pos' : 'ok'}">
            ${isDel ? `+${fmtTk(r.data.billAmount)}` : `-${fmtTk(r.data.amount)}`}
            <div class="item-sub">Due: ${fmtTk(r.runningDue)}</div>
          </div>
        </div>
        <div class="item-foot">
          <span class="pill ${isDel ? 'copper' : 'ok'}">${isDel ? 'Delivery Bill' : 'Hand Cash'}</span>
          <button type="button" class="chip-btn danger" data-cdel="${r.type}|${esc(r.data.id)}">Delete</button>
        </div>
      </div>`;
    }).join('');
  } else if (custTab === 'deliveries') {
    const items = [...c.deliveries].reverse();
    listEl.innerHTML = items.length ? items.map((d) => `<div class="item-card">
      <div class="item-top">
        <div>
          <div class="item-title">${fmtNum(d.lbs, 1)} lb × ৳${d.rate} / lb</div>
          <div class="item-sub">${fmtDate(d.date)}${d.notebookRef ? ` • Notebook: ${esc(d.notebookRef)}` : ''}${d.notes ? ` • ${esc(d.notes)}` : ''}</div>
        </div>
        <div class="item-amt">${fmtTk(d.billAmount)}</div>
      </div>
      <div class="item-foot">
        <span class="sub">Delivery bill</span>
        <button type="button" class="chip-btn danger" data-cdel="delivery|${esc(d.id)}">Delete</button>
      </div>
    </div>`).join('') : '<div class="empty">No delivery bills recorded.</div>';
  } else if (custTab === 'payments') {
    const items = [...c.payments].reverse();
    listEl.innerHTML = items.length ? items.map((p) => `<div class="item-card">
      <div class="item-top">
        <div>
          <div class="item-title">Hand Cash Received</div>
          <div class="item-sub">${fmtDate(p.date)}${p.notes ? ` • ${esc(p.notes)}` : ''}</div>
        </div>
        <div class="item-amt ok">${fmtTk(p.amount)}</div>
      </div>
      <div class="item-foot">
        <span class="pill ok">Cash</span>
        <button type="button" class="chip-btn danger" data-cdel="payment|${esc(p.id)}">Delete</button>
      </div>
    </div>`).join('') : '<div class="empty">No customer cash payments recorded yet.</div>';
  } else if (custTab === 'beams') {
    const items = [...c.beams].reverse();
    listEl.innerHTML = items.length ? items.map((b) => `<div class="item-card">
      <div class="item-top">
        <div>
          <div class="item-title">${b.cartons} Carton(s) → ${b.totalBeams} Beams</div>
          <div class="item-sub">${fmtDate(b.date)} (${b.beamsPerCarton} beams/carton)${b.yarnType ? ` • ${esc(b.yarnType)}` : ''}</div>
        </div>
        <button type="button" class="chip-btn danger" data-cdel="beam|${esc(b.id)}">Delete</button>
      </div>
      ${b.notes ? `<div class="item-sub" style="margin-top:4px;">${esc(b.notes)}</div>` : ''}
    </div>`).join('') : '<div class="empty">No raw yarn cartons logged yet.</div>';
  }

  listEl.querySelectorAll('[data-cdel]').forEach((btn) => {
    btn.onclick = () => {
      if (!confirm('Delete this record?')) return;
      const [type, id] = btn.dataset.cdel.split('|');
      if (type === 'delivery') state.customer.deliveries = state.customer.deliveries.filter((x) => x.id !== id);
      if (type === 'payment') state.customer.payments = state.customer.payments.filter((x) => x.id !== id);
      if (type === 'beam') state.customer.beams = state.customer.beams.filter((x) => x.id !== id);
      saveState();
      renderCustomerView();
      renderDashboard();
    };
  });
}

function openDeliveryModal(prefill = {}) {
  const defRate = prefill.rate || state.business.defaultCustomerRate || 23;
  openModal('Add Customer Delivery Bill', `
    <div class="row-2">
      <div class="field"><label>Delivery Date</label><input id="mDelDate" type="date" value="${esc(prefill.date || todayIso())}" /></div>
      <div class="field"><label>Notebook Ref (opt.)</label><input id="mDelRef" type="text" placeholder="e.g. Page 12" /></div>
    </div>
    <div class="row-2">
      <div class="field"><label>Quantity (lbs)</label><input id="mDelLbs" type="number" step="0.1" min="0" inputmode="decimal" value="${esc(prefill.lbs || '')}" placeholder="1470" /></div>
      <div class="field"><label>Rate (৳ / lb)</label><input id="mDelRate" type="number" step="0.1" min="0" inputmode="decimal" value="${esc(defRate)}" /></div>
    </div>
    <div class="total-strip" style="margin-bottom:10px;">
      <span>Calculated Bill:</span><strong id="mDelTotal">৳ 0</strong>
    </div>
    <div class="card muted-card" style="padding:9px;margin-bottom:10px;">
      <small style="font-weight:700;display:block;margin-bottom:5px;">Optional: Cash Paid for this Bill (Notebook Style)</small>
      <div class="row-2">
        <div class="field" style="margin-bottom:0;"><label>Cash Paid (৳)</label><input id="mDelCash" type="number" min="0" step="10" inputmode="numeric" placeholder="Leave blank if unpaid" /></div>
        <div class="field" style="margin-bottom:0;"><label>Payment Date</label><input id="mDelPayDate" type="date" value="${todayIso()}" /></div>
      </div>
    </div>
    <div class="field"><label>Notes</label><input id="mDelNote" type="text" value="${esc(prefill.notes || '')}" placeholder="Optional note" /></div>
    <button type="button" class="btn primary full" id="mDelSave">Save Entry</button>
  `, (body) => {
    const calc = () => {
      const l = Number(body.querySelector('#mDelLbs').value) || 0;
      const r = Number(body.querySelector('#mDelRate').value) || 0;
      body.querySelector('#mDelTotal').textContent = fmtTk(round2(l * r));
    };
    body.querySelector('#mDelLbs').oninput = calc;
    body.querySelector('#mDelRate').oninput = calc;
    calc();
    body.querySelector('#mDelSave').onclick = () => {
      const lbs = round2(body.querySelector('#mDelLbs').value);
      const rate = round2(body.querySelector('#mDelRate').value);
      const date = body.querySelector('#mDelDate').value || todayIso();
      if (lbs <= 0 || rate <= 0) { toast('Enter valid lbs and rate.'); return; }
      const dId = uid('del');
      state.customer.deliveries.push({
        id: dId,
        date,
        cycleId: prefill.cycleId || '',
        lbs,
        rate,
        billAmount: round2(lbs * rate),
        notebookRef: body.querySelector('#mDelRef').value.trim(),
        notes: body.querySelector('#mDelNote').value.trim()
      });
      const cash = round2(body.querySelector('#mDelCash').value);
      if (cash > 0) {
        state.customer.payments.push({
          id: uid('pay'),
          date: body.querySelector('#mDelPayDate').value || date,
          amount: cash,
          method: 'Hand Cash',
          linkedDeliveryId: dId,
          notes: body.querySelector('#mDelRef').value.trim() ? `Ref: ${body.querySelector('#mDelRef').value.trim()}` : 'Cash received'
        });
      }
      saveState();
      closeModal();
      renderCustomerView();
      renderDashboard();
      toast('Customer entry saved!');
    };
  });
}

function openPaymentModal() {
  openModal('Record Customer Cash Payment', `
    <div class="row-2">
      <div class="field"><label>Payment Date</label><input id="mPayDate" type="date" value="${todayIso()}" /></div>
      <div class="field"><label>Amount Received (৳)</label><input id="mPayAmt" type="number" min="1" step="10" inputmode="numeric" placeholder="33000" /></div>
    </div>
    <div class="field"><label>Notes / Reference</label><input id="mPayNote" type="text" placeholder="e.g. Hand cash for previous 2 weeks" /></div>
    <button type="button" class="btn primary full" id="mPaySave">Save Payment</button>
  `, (body) => {
    body.querySelector('#mPaySave').onclick = () => {
      const amt = round2(body.querySelector('#mPayAmt').value);
      if (amt <= 0) { toast('Enter valid amount.'); return; }
      state.customer.payments.push({
        id: uid('pay'),
        date: body.querySelector('#mPayDate').value || todayIso(),
        amount: amt,
        method: 'Hand Cash',
        notes: body.querySelector('#mPayNote').value.trim()
      });
      saveState();
      closeModal();
      renderCustomerView();
      renderDashboard();
      toast(`Payment ${fmtTk(amt)} recorded!`);
    };
  });
}

function openBeamModal() {
  const bpc = Number(state.business.beamsPerCarton) || 4;
  openModal('Log Raw Yarn Beams (Customer Supply)', `
    <div class="field"><label>Date Received</label><input id="mBeamDate" type="date" value="${todayIso()}" /></div>
    <div class="row-2">
      <div class="field"><label>Cartons Count</label><input id="mBeamCartons" type="number" min="1" step="1" value="1" /></div>
      <div class="field"><label>Beams / Carton</label><input id="mBeamPer" type="number" min="1" step="1" value="${bpc}" /></div>
    </div>
    <div class="total-strip" style="margin-bottom:9px;"><span>Total Beams:</span><strong id="mBeamTot">${bpc}</strong></div>
    <div class="field"><label>Yarn Type / Lot (Optional)</label><input id="mBeamType" type="text" placeholder="e.g. China imported yarn lot" /></div>
    <div class="field"><label>Notes</label><input id="mBeamNote" type="text" /></div>
    <button type="button" class="btn primary full" id="mBeamSave">Save Beam Receipt</button>
  `, (body) => {
    const upd = () => {
      const c = Number(body.querySelector('#mBeamCartons').value) || 0;
      const p = Number(body.querySelector('#mBeamPer').value) || 0;
      body.querySelector('#mBeamTot').textContent = c * p;
    };
    body.querySelector('#mBeamCartons').oninput = upd;
    body.querySelector('#mBeamPer').oninput = upd;
    body.querySelector('#mBeamSave').onclick = () => {
      const cartons = Number(body.querySelector('#mBeamCartons').value) || 0;
      const per = Number(body.querySelector('#mBeamPer').value) || 4;
      if (cartons <= 0) { toast('Enter valid carton count.'); return; }
      state.customer.beams.push({
        id: uid('bm'),
        date: body.querySelector('#mBeamDate').value || todayIso(),
        cartons,
        beamsPerCarton: per,
        totalBeams: cartons * per,
        yarnType: body.querySelector('#mBeamType').value.trim(),
        notes: body.querySelector('#mBeamNote').value.trim()
      });
      saveState();
      closeModal();
      renderCustomerView();
      toast('Raw beam receipt logged!');
    };
  });
}

/* ---------- EXPENSES ---------- */
const EXP_LABELS = {
  electricity_industrial: 'Industrial Electricity (Mill)',
  electricity_residential: 'Residential Electricity (Excluded)',
  maintenance: 'Machinery Maintenance & Repair',
  transport: 'Transport / Delivery Fuel',
  misc: 'Miscellaneous Factory Expense'
};

function renderExpensesView() {
  let indE = 0, maint = 0, misc = 0;
  state.expenses.forEach((e) => {
    const a = round2(e.amount || 0);
    if (e.category === 'electricity_industrial') indE = round2(indE + a);
    else if (e.category === 'maintenance') maint = round2(maint + a);
    else if (e.category === 'transport' || e.category === 'misc') misc = round2(misc + a);
  });
  $('expIndElec').textContent = fmtTk(indE);
  $('expMaint').textContent = fmtTk(maint);
  $('expMisc').textContent = fmtTk(misc);

  document.querySelectorAll('#expFilterChips .filter-chip').forEach((c) => c.classList.toggle('active', c.dataset.ef === expFilter));

  const items = [...state.expenses]
    .filter((e) => expFilter === 'all' || e.category === expFilter)
    .sort((a, b) => (b.date || '').localeCompare(a.date || ''));

  if (!items.length) {
    $('expList').innerHTML = `<div class="empty">No expenses recorded in this category yet.</div>`;
    return;
  }
  $('expList').innerHTML = items.map((e) => {
    const isRes = e.category === 'electricity_residential';
    const mName = e.machineId ? (getMachine(e.machineId)?.shortName || '') : '';
    return `<div class="item-card" style="${isRes ? 'opacity:0.82;border-style:dashed;' : ''}">
      <div class="item-top">
        <div>
          <div class="item-title">${esc(e.subType || EXP_LABELS[e.category] || 'Expense')}</div>
          <div class="item-sub">${fmtDate(e.date)} • ${esc(EXP_LABELS[e.category] || e.category)}${mName ? ` • ${esc(mName)}` : ''}${e.refNo ? ` • Ref: ${esc(e.refNo)}` : ''}</div>
          ${e.notes ? `<div class="item-sub">${esc(e.notes)}</div>` : ''}
        </div>
        <div class="item-amt ${isRes ? '' : 'pos'}">${fmtTk(e.amount)}</div>
      </div>
      <div class="item-foot">
        <span class="pill ${isRes ? 'slate' : 'teal'}">${isRes ? 'Excluded from P&L' : 'Mill Cost'}</span>
        <button type="button" class="chip-btn danger" data-edel="${esc(e.id)}">Delete</button>
      </div>
    </div>`;
  }).join('');

  $('expList').querySelectorAll('[data-edel]').forEach((b) => {
    b.onclick = () => {
      if (!confirm('Delete this expense?')) return;
      state.expenses = state.expenses.filter((x) => x.id !== b.dataset.edel);
      saveState();
      renderExpensesView();
      renderDashboard();
    };
  });
}

function openExpenseModal() {
  const machOpts = `<option value="">General / All Mill</option>` + state.machines.map((m) => `<option value="${esc(m.id)}">${esc(m.shortName)}</option>`).join('');
  openModal('Add Operating Expense', `
    <div class="field">
      <label>Category</label>
      <select id="mExpCat">
        <option value="electricity_industrial">Industrial Electricity (Mill Meter)</option>
        <option value="maintenance">Machinery Maintenance &amp; Repair</option>
        <option value="misc">Miscellaneous Factory Cost</option>
        <option value="transport">Transport / Fuel (Extra)</option>
        <option value="electricity_residential">Residential Electricity (Reference Only — Excl.)</option>
      </select>
    </div>
    <div class="row-2">
      <div class="field"><label>Date</label><input id="mExpDate" type="date" value="${todayIso()}" /></div>
      <div class="field"><label>Amount (৳)</label><input id="mExpAmt" type="number" min="1" step="1" inputmode="decimal" placeholder="0" /></div>
    </div>
    <div class="row-2">
      <div class="field"><label>Sub-Type / Item</label><input id="mExpSub" type="text" placeholder="e.g. Prepaid recharge, bearing, oil" /></div>
      <div class="field"><label>Machine (if repair)</label><select id="mExpMach">${machOpts}</select></div>
    </div>
    <div class="field"><label>Receipt / Meter / Slip Ref</label><input id="mExpRef" type="text" placeholder="Optional reference" /></div>
    <div class="field"><label>Notes</label><input id="mExpNote" type="text" placeholder="Optional details" /></div>
    <button type="button" class="btn primary full" id="mExpSave">Save Expense</button>
  `, (body) => {
    body.querySelector('#mExpSave').onclick = () => {
      const amt = round2(body.querySelector('#mExpAmt').value);
      if (amt <= 0) { toast('Enter valid amount.'); return; }
      state.expenses.push({
        id: uid('ex'),
        date: body.querySelector('#mExpDate').value || todayIso(),
        category: body.querySelector('#mExpCat').value,
        subType: body.querySelector('#mExpSub').value.trim(),
        machineId: body.querySelector('#mExpMach').value,
        amount: amt,
        refNo: body.querySelector('#mExpRef').value.trim(),
        notes: body.querySelector('#mExpNote').value.trim()
      });
      saveState();
      closeModal();
      renderExpensesView();
      renderDashboard();
      toast('Expense saved!');
    };
  });
}

/* ---------- MORE: WORKERS ROSTER ---------- */
function renderWorkersRoster() {
  recomputeAll();
  $('workersRosterList').innerHTML = state.workers.map((w) => {
    const bal = round2(computedCache.workerBalances[w.id] || 0);
    const machNames = (w.defaultMachineIds || []).map((id) => getMachine(id)?.shortName).filter(Boolean).join(', ') || 'None';
    const bCls = bal > 0 ? 'pos' : (bal < 0 ? 'neg' : 'ok');
    return `<div class="item-card">
      <div class="item-top">
        <div>
          <div class="item-title">${esc(w.name)} ${w.active ? '<span class="pill ok">Active</span>' : '<span class="pill slate">Left</span>'}</div>
          <div class="item-sub">${esc(w.role || 'Worker')} • Default: <strong>${esc(machNames)}</strong></div>
          ${w.phone ? `<div class="item-sub">Tel: ${esc(w.phone)}</div>` : ''}
        </div>
        <div class="item-amt ${bCls}">
          ${bal > 0 ? `+${fmtTk(bal)}` : (bal < 0 ? `-${fmtTk(Math.abs(bal))}` : '৳ 0')}
          <div class="item-sub">${bal > 0 ? 'Due to worker' : (bal < 0 ? 'Overpaid' : 'Settled')}</div>
        </div>
      </div>
      <div class="item-foot">
        <span class="sub">Opening bal: ${fmtTk(w.openingBalance || 0)}</span>
        <button type="button" class="chip-btn" data-edit-worker="${esc(w.id)}">Edit</button>
      </div>
    </div>`;
  }).join('');

  $('workersRosterList').querySelectorAll('[data-edit-worker]').forEach((b) => {
    b.onclick = () => openWorkerModal(getWorker(b.dataset.editWorker));
  });
}

function openWorkerModal(existing) {
  const isEdit = !!existing;
  const w = existing || { name: '', phone: '', role: 'Operator', defaultMachineIds: [], openingBalance: 0, active: true, notes: '' };
  const checks = state.machines.map((m) => `
    <label class="check-row" style="margin-top:4px;">
      <input type="checkbox" value="${esc(m.id)}" ${(w.defaultMachineIds || []).includes(m.id) ? 'checked' : ''} />
      <span>${esc(m.shortName)} (${esc(m.name)})</span>
    </label>`).join('');

  openModal(isEdit ? `Edit Worker: ${w.name}` : 'Add New Worker', `
    <div class="row-2">
      <div class="field"><label>Name</label><input id="mWName" type="text" value="${esc(w.name)}" placeholder="Full name" /></div>
      <div class="field"><label>Phone</label><input id="mWPhone" type="tel" value="${esc(w.phone)}" placeholder="01..." /></div>
    </div>
    <div class="row-2">
      <div class="field"><label>Role</label><input id="mWRole" type="text" value="${esc(w.role)}" placeholder="Operator / Driver" /></div>
      <div class="field"><label>Status</label><select id="mWActive"><option value="1" ${w.active ? 'selected' : ''}>Active</option><option value="0" ${!w.active ? 'selected' : ''}>Inactive / Left</option></select></div>
    </div>
    <div class="field"><label>Opening Balance (৳, + owed to worker / − worker owes mill)</label><input id="mWOpen" type="number" step="1" value="${esc(w.openingBalance || 0)}" /></div>
    <div class="field"><label>Default Machine(s)</label>${checks}</div>
    <div class="field"><label>Notes</label><input id="mWNote" type="text" value="${esc(w.notes || '')}" /></div>
    <div class="btn-grid-2">
      <button type="button" class="btn primary" id="mWSave">Save Worker</button>
      ${isEdit ? '<button type="button" class="btn danger-outline" id="mWDel">Delete (if unused)</button>' : '<span></span>'}
    </div>
  `, (body) => {
    body.querySelector('#mWSave').onclick = () => {
      const name = body.querySelector('#mWName').value.trim();
      if (!name) { toast('Name is required.'); return; }
      const defIds = Array.from(body.querySelectorAll('input[type=checkbox]:checked')).map((c) => c.value);
      const data = {
        name,
        phone: body.querySelector('#mWPhone').value.trim(),
        role: body.querySelector('#mWRole').value.trim(),
        active: body.querySelector('#mWActive').value === '1',
        openingBalance: round2(body.querySelector('#mWOpen').value || 0),
        defaultMachineIds: defIds,
        notes: body.querySelector('#mWNote').value.trim()
      };
      if (isEdit) Object.assign(existing, data);
      else state.workers.push({ id: uid('w'), joinedDate: todayIso(), ...data });
      saveState();
      closeModal();
      renderWorkersRoster();
      renderDashboard();
      toast('Worker saved!');
    };
    const delBtn = body.querySelector('#mWDel');
    if (delBtn) {
      delBtn.onclick = () => {
        const used = state.cycles.some((cy) => cy.allocations.some((a) => a.workerId === existing.id) || (cy.adjustments && cy.adjustments[existing.id]));
        if (used) {
          toast('Worker has past bills! Mark as Inactive / Left instead.');
          return;
        }
        if (!confirm(`Delete ${existing.name}?`)) return;
        state.workers = state.workers.filter((x) => x.id !== existing.id);
        saveState();
        closeModal();
        renderWorkersRoster();
      };
    }
  });
}

/* ---------- MORE: MACHINES & RATES ---------- */
function renderMachinesConfig() {
  $('setUnitDivisor').value = state.business.unitDivisor || 10;
  $('setDefCustRate').value = state.business.defaultCustomerRate || 23;
  $('machinesConfigList').innerHTML = state.machines.map((m) => {
    const rt = m.rateType === 'per_unit' ? `৳${m.rate} / unit (÷${getUnitDivisor()})`
      : m.rateType === 'manual_amount' ? 'Manual amount (৳ per cycle)'
      : m.rateType === 'fixed' ? `৳${m.rate} / week`
      : m.rateType === 'per_trip' ? `৳${m.rate} / trip`
      : `৳${m.rate} / lb`;
    const src = m.rateType === 'manual_amount' ? 'Entered per cycle'
      : m.autoSource === 'm1+m2' ? 'Auto: Main 1 + Main 2'
      : m.autoSource === 'm1' ? 'Auto: Main 1 lbs'
      : m.autoSource === 'm2' ? 'Auto: Main 2 lbs'
      : 'Manual qty';
    return `<div class="item-card">
      <div class="item-top">
        <div>
          <div class="item-title">${esc(m.name)} ${m.active ? '<span class="pill ok">Active</span>' : '<span class="pill slate">Off</span>'}</div>
          <div class="item-sub">${esc(rt)} • ${esc(src)}</div>
        </div>
        <button type="button" class="chip-btn" data-edit-mach="${esc(m.id)}">Edit</button>
      </div>
    </div>`;
  }).join('');

  $('machinesConfigList').querySelectorAll('[data-edit-mach]').forEach((b) => {
    b.onclick = () => openMachineModal(getMachine(b.dataset.editMach));
  });
}

function openMachineModal(existing) {
  const isEdit = !!existing;
  const m = existing || { code: '', name: '', shortName: '', stage: 'main', rateType: 'per_unit', rate: 0, autoSource: 'manual', active: true };
  openModal(isEdit ? `Edit: ${m.shortName}` : 'Add Machine', `
    <div class="row-2">
      <div class="field"><label>Full Name</label><input id="mMName" type="text" value="${esc(m.name)}" /></div>
      <div class="field"><label>Short Name</label><input id="mMShort" type="text" value="${esc(m.shortName)}" /></div>
    </div>
    <div class="row-2">
      <div class="field"><label>Stage</label>
        <select id="mMStage">
          <option value="pre" ${m.stage === 'pre' ? 'selected' : ''}>Kun / Pre-Process</option>
          <option value="main" ${m.stage === 'main' ? 'selected' : ''}>Main Twisting</option>
          <option value="drum" ${m.stage === 'drum' ? 'selected' : ''}>Drum Winding</option>
          <option value="delivery" ${m.stage === 'delivery' ? 'selected' : ''}>Delivery</option>
          <option value="other" ${m.stage === 'other' ? 'selected' : ''}>Other</option>
        </select>
      </div>
      <div class="field"><label>Rate Mode</label>
        <select id="mMType">
          <option value="per_unit" ${m.rateType === 'per_unit' ? 'selected' : ''}>Per 10-lb Unit</option>
          <option value="per_lb" ${m.rateType === 'per_lb' ? 'selected' : ''}>Per Pound (lb)</option>
          <option value="fixed" ${m.rateType === 'fixed' ? 'selected' : ''}>Fixed Weekly</option>
          <option value="per_trip" ${m.rateType === 'per_trip' ? 'selected' : ''}>Per Trip</option>
          <option value="manual_amount" ${m.rateType === 'manual_amount' ? 'selected' : ''}>Manual Amount (৳ per cycle)</option>
        </select>
      </div>
    </div>
    <div class="row-2">
      <div class="field"><label id="mMRateLbl">Rate (৳)</label><input id="mMRate" type="number" step="0.5" min="0" value="${esc(m.rate)}" /></div>
      <div class="field"><label>Auto Qty Source</label>
        <select id="mMSrc">
          <option value="m1" ${m.autoSource === 'm1' ? 'selected' : ''}>Main 1 lbs</option>
          <option value="m2" ${m.autoSource === 'm2' ? 'selected' : ''}>Main 2 lbs</option>
          <option value="m1+m2" ${m.autoSource === 'm1+m2' ? 'selected' : ''}>Main 1 + Main 2 lbs</option>
          <option value="manual" ${m.autoSource === 'manual' ? 'selected' : ''}>Manual Entry</option>
        </select>
      </div>
    </div>
    <div class="field"><label>Status</label><select id="mMAct"><option value="1" ${m.active ? 'selected' : ''}>Active</option><option value="0" ${!m.active ? 'selected' : ''}>Disabled</option></select></div>
    <button type="button" class="btn primary full" id="mMSave">Save Machine</button>
  `, (body) => {
    const syncRateMode = () => {
      const isMan = body.querySelector('#mMType').value === 'manual_amount';
      const rInp = body.querySelector('#mMRate');
      const rLbl = body.querySelector('#mMRateLbl');
      const sInp = body.querySelector('#mMSrc');
      rInp.disabled = isMan;
      rLbl.textContent = isMan ? 'Rate (৳ — entered per cycle)' : 'Rate (৳)';
      if (isMan) sInp.value = 'manual';
      sInp.disabled = isMan;
    };
    body.querySelector('#mMType').onchange = syncRateMode;
    syncRateMode();
    body.querySelector('#mMSave').onclick = () => {
      const name = body.querySelector('#mMName').value.trim();
      const shortName = body.querySelector('#mMShort').value.trim() || name;
      if (!name) { toast('Name required.'); return; }
      const rateType = body.querySelector('#mMType').value;
      const data = {
        name,
        shortName,
        code: shortName.slice(0, 4).toUpperCase(),
        stage: body.querySelector('#mMStage').value,
        rateType,
        rate: rateType === 'manual_amount' ? 0 : round2(body.querySelector('#mMRate').value || 0),
        autoSource: rateType === 'manual_amount' ? 'manual' : body.querySelector('#mMSrc').value,
        active: body.querySelector('#mMAct').value === '1'
      };
      if (isEdit) Object.assign(existing, data);
      else state.machines.push({ id: uid('m'), ...data });
      saveState();
      closeModal();
      renderMachinesConfig();
      toast('Machine saved!');
    };
  });
}

/* ---------- MORE: REPORTS & LIVE P&L PREVIEW ---------- */
function renderReportsTab() {
  const cyOpts = sortedCyclesAsc().reverse().map((c) => `<option value="${esc(c.id)}">${esc(c.code)} (${fmtDate(c.fromDate)})</option>`).join('');
  $('repIndCycle').innerHTML = cyOpts || '<option value="">No cycles</option>';
  $('repWeekCycle').innerHTML = cyOpts || '<option value="">No cycles</option>';
  refreshIndWorkerOpts();
  updatePnlPreview();
}

function refreshIndWorkerOpts() {
  const cyId = $('repIndCycle').value;
  const snap = computedCache.cycles[cyId];
  if (!snap) { $('repIndWorker').innerHTML = '<option value="">None</option>'; return; }
  const ws = Object.values(snap.workers);
  $('repIndWorker').innerHTML = ws.length
    ? ws.map((w) => `<option value="${esc(w.workerId)}">${esc(w.name)} (${fmtTk(w.netPayable)})</option>`).join('')
    : '<option value="">No workers in cycle</option>';
}

function updatePnlPreview() {
  const p = presetToDates($('repPnlPreset').value);
  $('repPnlCustomDates').hidden = $('repPnlPreset').value !== 'custom';
  const r = computePnL(p.from, p.to);
  $('pnlLivePreview').innerHTML = `
    <div class="ws-line"><span>Gross Billed (${fmtNum(r.lbsDelivered, 0)} lb)</span><span>${fmtTk(r.grossBilled)}</span></div>
    <div class="ws-line"><span>Customer Cash Collected</span><span>${fmtTk(r.cashCollected)}</span></div>
    <div class="ws-line"><span>Less: Total Labour (Accrued)</span><span>-${fmtTk(r.totalLabourAccrued)}</span></div>
    <div class="ws-line"><span>Less: Mill OpEx (Ind. Elec + Maint + Misc)</span><span>-${fmtTk(r.totalOpExp)}</span></div>
    <div class="ws-line net"><span>Net Operating Surplus (Accrual)</span><span>${fmtTk(r.accrualNetProfit)}</span></div>
    <div class="ws-line" style="font-size:0.75rem;color:var(--muted);"><span>Residential Elec. (Excluded)</span><span>${fmtTk(r.resElecExcluded)}</span></div>
  `;
}

/* ---------- PRINT / PDF GENERATORS (ALL 4 REPORTS) ---------- */
function reportHeaderHtml(docTitle, subBadge) {
  const b = state.business;
  return `<div class="rep-header">
    <div>
      <h1>${esc(b.name)}</h1>
      <p>${esc(b.address)}</p>
      <p><strong>Prop:</strong> ${esc(b.proprietor)} • <strong>Tel:</strong> ${esc(b.phone)} • <strong>Email:</strong> ${esc(b.email)}</p>
      <p><strong>Trade License:</strong> ${esc(b.licenseNo)} (Valid: ${esc(b.licenseValidTill)}) • <strong>TIN:</strong> ${esc(b.tin)}</p>
    </div>
    <div class="rep-badge">
      <strong>${esc(docTitle)}</strong>
      <span>${esc(subBadge)}</span><br>
      <span>Issued: ${fmtDate(todayIso())}</span>
    </div>
  </div>`;
}

function reportSignatureHtml(leftLabel = 'Receiver / Worker Signature') {
  const sig = state.business.signatureDataUrl;
  return `<div class="rep-signs">
    <div class="rep-sign-col">
      <div style="height:44px;"></div>
      <div class="rep-sign-line">${esc(leftLabel)}</div>
    </div>
    <div class="rep-sign-col">
      ${sig ? `<img src="${sig}" class="rep-sign-img" alt="Proprietor Signature" />` : '<div style="height:44px;"></div>'}
      <div class="rep-sign-line">Proprietor — ${esc(state.business.proprietor)}</div>
      <div style="font-size:9px;color:#555;">${esc(state.business.name)}</div>
    </div>
  </div>
  <div class="rep-footer">
    <span>Computer-generated accounting voucher • ${esc(state.business.name)}</span>
    <span>License: ${esc(state.business.licenseNo)} • Generated ${new Date().toLocaleString()}</span>
  </div>`;
}

function triggerPrint(html, landscape = false) {
  let dyn = document.getElementById('dynPageStyle');
  if (dyn) dyn.remove();
  if (landscape) {
    dyn = document.createElement('style');
    dyn.id = 'dynPageStyle';
    dyn.textContent = '@media print { @page { size: A4 landscape; margin: 9mm; } }';
    document.head.appendChild(dyn);
  }
  $('printArea').innerHTML = html;
  setTimeout(() => {
    window.print();
    setTimeout(() => {
      $('printArea').innerHTML = '';
      const d = document.getElementById('dynPageStyle');
      if (d) d.remove();
    }, 600);
  }, 120);
}

function printIndividualWorkerBill(cyId, wid) {
  const cy = getCycle(cyId);
  const snap = computedCache.cycles[cyId];
  if (!cy || !snap || !snap.workers[wid]) { toast('Bill data not found.'); return; }
  const ws = snap.workers[wid];
  const div = getUnitDivisor();
  const linesRows = ws.lines.map((l, i) => `
    <tr>
      <td>${i + 1}</td>
      <td>${esc(l.machineName)}</td>
      <td class="num">${l.rateType === 'per_unit' ? `${fmtNum(l.qty, 1)} lb` : (l.rateType === 'fixed' ? `${l.qty} wk` : (l.rateType === 'manual_amount' ? 'Manual' : l.qty))}</td>
      <td class="num">${l.rateType === 'per_unit' ? fmtNum(l.units, 2) : '—'}</td>
      <td class="num">${l.rateType === 'manual_amount' ? 'Variable' : `৳ ${fmtNum(l.rate, 2)}`}</td>
      <td class="num"><strong>${fmtTk(l.earned)}</strong></td>
    </tr>`).join('') || '<tr><td colspan="6">No machine output lines recorded for this cycle.</td></tr>';

  const advRows = ws.advances.length ? `
    <div class="rep-section-title">Mid-Week Cash Advances</div>
    <table class="rep-table">
      <thead><tr><th>Date</th><th>Note</th><th class="num">Amount (৳)</th></tr></thead>
      <tbody>${ws.advances.map((a) => `<tr><td>${fmtDate(a.date)}</td><td>${esc(a.note || 'Cash advance')}</td><td class="num">${fmtTk(a.amount)}</td></tr>`).join('')}</tbody>
    </table>` : '';

  const balLabel = ws.closingBalance > 0.009 ? 'Closing Due (Owed to Worker)'
    : ws.closingBalance < -0.009 ? 'Closing Overpaid (Carried Forward)'
    : 'Closing Balance (Settled)';

  const html = `<div class="rep-doc">
    ${reportHeaderHtml('Individual Labour Bill', `Bill Ref: ${cy.code}`)}
    <div class="rep-info-grid">
      <div><strong>Worker Name:</strong> ${esc(ws.name)}</div>
      <div><strong>Role:</strong> ${esc(ws.role || 'Mill Worker')}</div>
      <div><strong>Cycle Period:</strong> ${fmtDate(cy.fromDate)} to ${fmtDate(cy.toDate)}</div>
      <div><strong>Payment Date:</strong> ${fmtDate(ws.paidDate || cy.payDate)} (Hand Cash)</div>
      <div><strong>Phone:</strong> ${esc(ws.phone || '—')}</div>
      <div><strong>Unit Rule:</strong> 1 unit = ${div} lbs</div>
    </div>
    <div class="rep-section-title">Machine-Wise Work Breakdown</div>
    <table class="rep-table">
      <thead><tr><th>#</th><th>Machine / Task</th><th class="num">Qty</th><th class="num">Units (÷${div})</th><th class="num">Rate</th><th class="num">Amount</th></tr></thead>
      <tbody>${linesRows}</tbody>
      <tfoot><tr><td colspan="5">Gross Work Earnings</td><td class="num">${fmtTk(ws.grossWork)}</td></tr></tfoot>
    </table>
    ${advRows}
    <div class="rep-summary-box">
      <div class="rep-summary-row"><span>Gross Work Earnings</span><span>${fmtTk(ws.grossWork)}</span></div>
      ${ws.bonus ? `<div class="rep-summary-row"><span>Bonus ${ws.bonusNote ? `(${esc(ws.bonusNote)})` : ''}</span><span>+ ${fmtTk(ws.bonus)}</span></div>` : ''}
      <div class="rep-summary-row"><span>Previous Carry-Forward Balance</span><span>${ws.prevBalance >= 0 ? '+ ' : ''}${fmtTk(ws.prevBalance)}</span></div>
      ${ws.advancesTotal ? `<div class="rep-summary-row"><span>Less: Mid-Week Advances</span><span>- ${fmtTk(ws.advancesTotal)}</span></div>` : ''}
      <div class="rep-summary-row total"><span>Net Payable</span><span>${fmtTk(ws.netPayable)}</span></div>
      <div class="rep-summary-row"><span>Actual Cash Paid (Hand Cash)</span><span>${ws.hasPaidEntry ? fmtTk(ws.cashPaid) : 'Pending'}</span></div>
      <div class="rep-summary-row bal"><span>${balLabel}</span><span>${ws.hasPaidEntry || cy.status === 'finalized' ? fmtTk(ws.closingBalance) : fmtTk(ws.netPayable)}</span></div>
    </div>
    ${reportSignatureHtml('Worker Signature (Cash Received)')}
  </div>`;
  triggerPrint(html, false);
}

function printWeeklyAllWorkersPdf(cyId) {
  const cy = getCycle(cyId);
  const snap = computedCache.cycles[cyId];
  if (!cy || !snap) { toast('Cycle not found.'); return; }
  const rows = Object.values(snap.workers);
  const totPrev = round2(rows.reduce((s, r) => s + r.prevBalance, 0));
  const totClose = round2(rows.reduce((s, r) => s + r.closingBalance, 0));

  const html = `<div class="rep-doc rep-landscape">
    ${reportHeaderHtml('Weekly All-Workers Payroll Sheet', `Cycle: ${cy.code}`)}
    <div class="rep-kpi-row">
      <div class="rep-kpi"><small>Cycle Period</small><strong>${fmtDate(cy.fromDate)} – ${fmtDate(cy.toDate)}</strong></div>
      <div class="rep-kpi"><small>Total Production</small><strong>${fmtNum(snap.totalQtyLbs, 1)} lb (M1: ${cy.main1Lbs} / M2: ${cy.main2Lbs})</strong></div>
      <div class="rep-kpi"><small>Total Labour (+Bonus)</small><strong>${fmtTk(snap.totalEarnedWithBonus)}</strong></div>
      <div class="rep-kpi"><small>Labour Cost / lb</small><strong>৳ ${fmtNum(snap.costPerLb, 2)} / lb</strong></div>
    </div>
    <table class="rep-table">
      <thead>
        <tr>
          <th>#</th>
          <th>Worker Name</th>
          <th>Machines Worked</th>
          <th class="num">Gross Work</th>
          <th class="num">Bonus</th>
          <th class="num">Prev Bal</th>
          <th class="num">Advances</th>
          <th class="num">Net Payable</th>
          <th class="num">Cash Paid</th>
          <th class="num">Closing Bal</th>
          <th>Sign</th>
        </tr>
      </thead>
      <tbody>
        ${rows.map((w, i) => `<tr>
          <td>${i + 1}</td>
          <td><strong>${esc(w.name)}</strong></td>
          <td>${w.lines.map((l) => l.rateType === 'manual_amount' ? `${esc(l.machineName)}: ${fmtTk(l.earned)}` : `${esc(l.machineName)}: ${l.qty}`).join(', ') || '—'}</td>
          <td class="num">${fmtTk(w.grossWork)}</td>
          <td class="num">${w.bonus ? fmtTk(w.bonus) : '—'}</td>
          <td class="num">${w.prevBalance ? fmtTk(w.prevBalance) : '0'}</td>
          <td class="num">${w.advancesTotal ? fmtTk(w.advancesTotal) : '—'}</td>
          <td class="num"><strong>${fmtTk(w.netPayable)}</strong></td>
          <td class="num">${w.hasPaidEntry ? fmtTk(w.cashPaid) : 'Pending'}</td>
          <td class="num">${fmtTk(w.closingBalance)}</td>
          <td style="width:72px;"></td>
        </tr>`).join('')}
      </tbody>
      <tfoot>
        <tr>
          <td colspan="3">TOTAL (${rows.length} workers)</td>
          <td class="num">${fmtTk(snap.totalGross)}</td>
          <td class="num">${fmtTk(snap.totalBonus)}</td>
          <td class="num">${fmtTk(totPrev)}</td>
          <td class="num">${fmtTk(snap.totalAdvances)}</td>
          <td class="num">${fmtTk(snap.totalNet)}</td>
          <td class="num">${fmtTk(snap.totalPaid)}</td>
          <td class="num">${fmtTk(totClose)}</td>
          <td></td>
        </tr>
      </tfoot>
    </table>
    <div class="rep-footnote">Positive Closing Balance (+৳) = Mill owes worker (carried forward to next cycle). Negative Closing Balance (-৳) = Worker overpaid/advance (deducted next cycle). Payment Mode: Hand Cash.</div>
    ${reportSignatureHtml('Checked / Prepared By')}
  </div>`;
  triggerPrint(html, true);
}

function printCustomerLedgerPdf(fromDate, toDate) {
  const c = computeCustomerLedger(fromDate, toDate);
  const periodLabel = (fromDate || toDate) ? `${fromDate ? fmtDate(fromDate) : 'Start'} – ${toDate ? fmtDate(toDate) : 'Today'}` : 'All Time';
  const html = `<div class="rep-doc">
    ${reportHeaderHtml('Customer Supply & Payment Ledger', periodLabel)}
    <div class="rep-kpi-row">
      <div class="rep-kpi"><small>Total Delivered</small><strong>${fmtNum(c.totalLbs, 1)} lb</strong></div>
      <div class="rep-kpi"><small>Total Billed</small><strong>${fmtTk(c.totalBilled)}</strong></div>
      <div class="rep-kpi"><small>Cash Collected</small><strong>${fmtTk(c.totalPaid)}</strong></div>
      <div class="rep-kpi"><small>Closing Due</small><strong>${fmtTk(c.closingDue)}</strong></div>
    </div>
    <div class="rep-section-title">Raw Yarn Beam Receipts (${c.totalCartons} Cartons / ${c.totalBeams} Beams)</div>
    ${c.beams.length ? `<table class="rep-table">
      <thead><tr><th>Date</th><th class="num">Cartons</th><th class="num">Beams/Ctn</th><th class="num">Total Beams</th><th>Note</th></tr></thead>
      <tbody>${c.beams.map((b) => `<tr><td>${fmtDate(b.date)}</td><td class="num">${b.cartons}</td><td class="num">${b.beamsPerCarton}</td><td class="num">${b.totalBeams}</td><td>${esc(b.yarnType || b.notes || '—')}</td></tr>`).join('')}</tbody>
    </table>` : '<p class="rep-footnote">No raw beam cartons recorded in this period.</p>'}
    <div class="rep-section-title">Weekly Production Bills &amp; Hand-Cash Payments (Opening Due: ${fmtTk(c.openingDue)})</div>
    <table class="rep-table">
      <thead><tr><th>Date</th><th>Particulars</th><th class="num">Bill (+)</th><th class="num">Cash Paid (-)</th><th class="num">Balance Due</th></tr></thead>
      <tbody>
        ${c.rows.map((r) => {
          const isD = r.type === 'delivery';
          const desc = isD ? `Processed yarn: ${fmtNum(r.data.lbs, 1)} lb × ৳${r.data.rate}/lb${r.data.notebookRef ? ` [Ref: ${r.data.notebookRef}]` : ''}` : `Hand cash received${r.data.notes ? ` (${r.data.notes})` : ''}`;
          return `<tr>
            <td>${fmtDate(r.date)}</td>
            <td>${esc(desc)}</td>
            <td class="num">${isD ? fmtTk(r.data.billAmount) : '—'}</td>
            <td class="num">${!isD ? fmtTk(r.data.amount) : '—'}</td>
            <td class="num"><strong>${fmtTk(r.runningDue)}</strong></td>
          </tr>`;
        }).join('') || '<tr><td colspan="5">No transactions in this period.</td></tr>'}
      </tbody>
      <tfoot>
        <tr><td colspan="2">Period Totals (Avg Rate: ৳${fmtNum(c.avgRate, 2)}/lb)</td><td class="num">${fmtTk(c.totalBilled)}</td><td class="num">${fmtTk(c.totalPaid)}</td><td class="num">${fmtTk(c.closingDue)}</td></tr>
      </tfoot>
    </table>
    ${reportSignatureHtml('Customer Acknowledgment Signature')}
  </div>`;
  triggerPrint(html, false);
}

function printFullBusinessSummaryPdf(presetKey) {
  const p = presetToDates(presetKey);
  const r = computePnL(p.from, p.to);
  const b = state.business;
  const html = `<div class="rep-doc">
    ${reportHeaderHtml('Business Income & Expense Summary (P&L)', p.label)}
    <div class="rep-info-grid">
      <div><strong>Period:</strong> ${r.fromDate ? fmtDate(r.fromDate) : 'Inception'} to ${r.toDate ? fmtDate(r.toDate) : fmtDate(todayIso())}</div>
      <div><strong>Nature:</strong> Job-work yarn twisting (processing charge only)</div>
      <div><strong>Issuing Authority:</strong> ${esc(b.issuingAuthority)}</div>
      <div><strong>License No. / TIN:</strong> ${esc(b.licenseNo)} / ${esc(b.tin)}</div>
    </div>
    <p class="rep-footnote"><strong>Historical Background:</strong> ${esc(b.historyNote)}</p>

    <div class="rep-section-title">A. Gross Processing Income</div>
    <table class="rep-table">
      <thead><tr><th>Item</th><th class="num">Volume / Info</th><th class="num">Amount (৳)</th></tr></thead>
      <tbody>
        <tr><td>Yarn-Twisting Processing Billed (Accrual Basis)</td><td class="num">${fmtNum(r.lbsDelivered, 1)} lb @ avg ৳${fmtNum(r.avgRate, 2)}/lb</td><td class="num"><strong>${fmtTk(r.grossBilled)}</strong></td></tr>
        <tr><td>Cash Actually Collected from Customer (Cash Basis)</td><td class="num">${r.cartonsIn} raw cartons (${r.beamsIn} beams) in</td><td class="num">${fmtTk(r.cashCollected)}</td></tr>
      </tbody>
    </table>

    <div class="rep-section-title">B. Direct Workers' Wages &amp; Delivery Labour (Accrued)</div>
    <table class="rep-table">
      <thead><tr><th>Stage / Machine Group</th><th class="num">Amount (৳)</th></tr></thead>
      <tbody>
        <tr><td>Main Twisting Machines (Main 1 &amp; Main 2)</td><td class="num">${fmtTk(r.labourMain)}</td></tr>
        <tr><td>Kun Machine (Pre-twisting winding)</td><td class="num">${fmtTk(r.labourKun)}</td></tr>
        <tr><td>Drum Machines (4 machines / 2 groups)</td><td class="num">${fmtTk(r.labourDrum)}</td></tr>
        <tr><td>Delivery Driver (Weekly delivery bill)</td><td class="num">${fmtTk(r.labourDriver)}</td></tr>
        ${r.labourOther ? `<tr><td>Other Machine / Labour</td><td class="num">${fmtTk(r.labourOther)}</td></tr>` : ''}
        ${r.labourBonus ? `<tr><td>Worker Bonuses / Allowances</td><td class="num">${fmtTk(r.labourBonus)}</td></tr>` : ''}
      </tbody>
      <tfoot><tr><td>Total Direct Labour (${fmtNum(r.lbsProduced, 1)} lb produced${r.closedCount ? `, ${r.closedCount} closed cycle(s)` : ''})</td><td class="num">${fmtTk(r.totalLabourAccrued)}</td></tr></tfoot>
    </table>

    <div class="rep-section-title">C. Mill Operating Expenses (Industrial Meter Only)</div>
    <table class="rep-table">
      <thead><tr><th>Expense Head</th><th class="num">Amount (৳)</th></tr></thead>
      <tbody>
        <tr><td>Industrial Electricity (Mill Connection)</td><td class="num">${fmtTk(r.indElec)}</td></tr>
        <tr><td>Machinery Maintenance &amp; Repair Costs</td><td class="num">${fmtTk(r.maint)}</td></tr>
        <tr><td>Extra Transport / Fuel</td><td class="num">${fmtTk(r.transport)}</td></tr>
        <tr><td>Miscellaneous Factory Operating Expenses</td><td class="num">${fmtTk(r.misc)}</td></tr>
      </tbody>
      <tfoot><tr><td>Total Operating Expenses</td><td class="num">${fmtTk(r.totalOpExp)}</td></tr></tfoot>
    </table>

    <div class="rep-summary-box" style="width:68%;">
      <div class="rep-summary-row"><span>Total Processing Costs (B + C)</span><span>${fmtTk(r.totalAllMillCosts)}</span></div>
      <div class="rep-summary-row total"><span>Net Operating Surplus (Accrual: A − B − C)</span><span>${fmtTk(r.accrualNetProfit)}</span></div>
      <div class="rep-summary-row bal"><span>Net Cash Flow (Collected − Paid Out)</span><span>${fmtTk(r.cashNetFlow)}</span></div>
      <div class="rep-summary-row"><span>Cash Paid to Workers in Period</span><span>${fmtTk(r.labourCashOut)}</span></div>
      <div class="rep-summary-row"><span>Customer Closing Receivable Due</span><span>${fmtTk(r.customerClosingDue)}</span></div>
    </div>

    <div class="rep-footnote">
      <strong>Electricity Meter Separation Note:</strong> Separate industrial (registered under late father's name, mother's mobile) and residential (registered under proprietor's name) electricity meters are maintained. Residential electricity logged for reference during this period (<strong>${fmtTk(r.resElecExcluded)}</strong>) is <strong>strictly excluded</strong> from mill operating expenses and Net Operating Surplus above.
    </div>
    ${reportSignatureHtml('Accountant / Reviewer Signature')}
  </div>`;
  triggerPrint(html, false);
}

/* ---------- MORE: SETTINGS & SIGNATURE ---------- */
let sigCtx = null, sigDrawing = false, sigDirty = false;
function initSignaturePad() {
  const canvas = $('sigCanvas');
  if (!canvas) return;
  sigCtx = canvas.getContext('2d');
  sigCtx.lineWidth = 2.6;
  sigCtx.lineCap = 'round';
  sigCtx.lineJoin = 'round';
  sigCtx.strokeStyle = '#0a3642';

  const getPos = (e) => {
    const r = canvas.getBoundingClientRect();
    const pt = e.touches ? e.touches[0] : e;
    return {
      x: (pt.clientX - r.left) * (canvas.width / r.width),
      y: (pt.clientY - r.top) * (canvas.height / r.height)
    };
  };
  const start = (e) => {
    e.preventDefault();
    sigDrawing = true;
    sigDirty = true;
    const p = getPos(e);
    sigCtx.beginPath();
    sigCtx.moveTo(p.x, p.y);
  };
  const move = (e) => {
    if (!sigDrawing) return;
    e.preventDefault();
    const p = getPos(e);
    sigCtx.lineTo(p.x, p.y);
    sigCtx.stroke();
  };
  const end = () => { sigDrawing = false; };

  canvas.addEventListener('mousedown', start);
  canvas.addEventListener('mousemove', move);
  window.addEventListener('mouseup', end);
  canvas.addEventListener('touchstart', start, { passive: false });
  canvas.addEventListener('touchmove', move, { passive: false });
  canvas.addEventListener('touchend', end);
}

function renderSettingsTab() {
  const b = state.business;
  $('bizName').value = b.name || '';
  $('bizProp').value = b.proprietor || '';
  $('bizPhone').value = b.phone || '';
  $('bizAddr').value = b.address || '';
  $('bizLicNo').value = b.licenseNo || '';
  $('bizTin').value = b.tin || '';
  $('bizFiscal').value = b.fiscalYear || '';
  $('bizValidTill').value = b.licenseValidTill || '';
  $('bizEmail').value = b.email || '';
  $('bizBeamsPerCarton').value = b.beamsPerCarton || 4;
  $('bizCustOpenDue').value = b.customerOpeningDue || 0;
  $('bizHistory').value = b.historyNote || '';

  if (b.signatureDataUrl) {
    $('sigPreviewWrap').hidden = false;
    $('sigPreviewImg').src = b.signatureDataUrl;
  } else {
    $('sigPreviewWrap').hidden = true;
  }

  $('secRecEmail').value = state.auth.recoveryEmail || '';
  $('secAutoLock').value = String(state.auth.autoLockMinutes || 0);
  $('secNewPw').value = '';
  $('secCurPw').value = '';
  $('emailMethod').value = state.auth.emailMethod || 'gas';
  $('gasFields').hidden = $('emailMethod').value !== 'gas';
  $('emailjsFields').hidden = $('emailMethod').value !== 'emailjs';
  $('gasUrl').value = state.auth.gasUrl || '';
  $('ejService').value = state.auth.emailjsServiceId || '';
  $('ejTemplate').value = state.auth.emailjsTemplateId || '';
  $('ejPubKey').value = state.auth.emailjsPublicKey || '';
}

/* ---------- MORE: BACKUP & GOOGLE DRIVE SYNC ---------- */
function renderBackupTab() {
  $('driveClientId').value = state.auth.driveClientId || '';
  $('lastLocalBackupTxt').textContent = state.auth.lastBackupAt
    ? `Last local backup: ${new Date(state.auth.lastBackupAt).toLocaleString()}`
    : 'Last local backup: Never';
  $('driveStatusTxt').textContent = state.auth.lastDriveBackupAt
    ? `Last Drive sync: ${new Date(state.auth.lastDriveBackupAt).toLocaleString()}`
    : (driveAccessToken ? 'Status: Connected (ready to backup)' : 'Status: Not connected');
}

function downloadFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 400);
}

async function shareOrDownloadBackup() {
  const json = JSON.stringify({ ...state, exportedAt: new Date().toISOString() }, null, 2);
  const filename = `M_S_Nazmul_Twisting_Mills_Backup_${todayIso()}.json`;
  state.auth.lastBackupAt = new Date().toISOString();
  saveState();
  renderBackupTab();

  try {
    const file = new File([json], filename, { type: 'application/json' });
    if (navigator.canShare && navigator.canShare({ files: [file] })) {
      await navigator.share({
        title: 'Nazmul Twisting Mills Backup',
        text: 'Select Save to Drive to store this backup in Google Drive.',
        files: [file]
      });
      toast('Backup shared!');
      return;
    }
  } catch (e) {
    if (e && e.name === 'AbortError') return;
  }
  downloadFile(filename, json, 'application/json');
  toast('Backup JSON downloaded! Upload it to Google Drive.');
}

function restoreFromJsonText(text) {
  try {
    const parsed = JSON.parse(text);
    if (!parsed || !parsed.business || !Array.isArray(parsed.machines)) {
      toast('Invalid backup file format.');
      return;
    }
    const cCount = (parsed.cycles || []).length;
    const dCount = (parsed.customer?.deliveries || []).length;
    const eCount = (parsed.expenses || []).length;
    if (!confirm(`Restore backup containing:\n• ${cCount} payroll cycle(s)\n• ${dCount} customer bill(s)\n• ${eCount} expense(s)\n\nThis replaces current local data.`)) return;
    localStorage.setItem(STORAGE_KEY, JSON.stringify(parsed));
    state = loadState();
    recomputeAll();
    renderAll();
    renderBackupTab();
    toast('Backup restored successfully!');
  } catch (e) {
    toast('Could not parse backup file.');
  }
}

function loadGsiScript() {
  return new Promise((resolve, reject) => {
    if (window.google && google.accounts && google.accounts.oauth2) return resolve();
    const s = document.createElement('script');
    s.src = 'https://accounts.google.com/gsi/client';
    s.async = true;
    s.defer = true;
    s.onload = () => resolve();
    s.onerror = () => reject(new Error('Could not load Google Sign-In (check internet connection).'));
    document.head.appendChild(s);
  });
}

async function connectGoogleDrive() {
  const clientId = (state.auth.driveClientId || $('driveClientId').value.trim());
  if (!clientId) {
    toast('Paste and save your Google OAuth Client ID first.');
    return;
  }
  state.auth.driveClientId = clientId;
  saveState();
  try {
    await loadGsiScript();
    const tokenClient = google.accounts.oauth2.initTokenClient({
      client_id: clientId,
      scope: 'https://www.googleapis.com/auth/drive.file',
      callback: (resp) => {
        if (resp.error) { toast('Google Sign-In failed: ' + resp.error); return; }
        driveAccessToken = resp.access_token;
        $('driveStatusTxt').textContent = 'Status: Connected to Google Drive ✓';
        toast('Google Drive connected!');
      }
    });
    tokenClient.requestAccessToken({ prompt: 'consent' });
  } catch (e) {
    toast(e.message);
  }
}

async function findDriveBackupFile() {
  const q = encodeURIComponent(`name='${DRIVE_BACKUP_FILENAME}' and trashed=false`);
  const res = await fetch(`https://www.googleapis.com/drive/v3/files?q=${q}&fields=files(id,name,modifiedTime)`, {
    headers: { Authorization: `Bearer ${driveAccessToken}` }
  });
  if (!res.ok) throw new Error('Drive search failed (' + res.status + ')');
  const data = await res.json();
  return data.files && data.files[0] ? data.files[0] : null;
}

async function backupToGoogleDrive() {
  if (!driveAccessToken) {
    toast('Tap "Sign in w/ Google" first.');
    return;
  }
  try {
    toast('Uploading backup to Google Drive...');
    const existing = await findDriveBackupFile();
    const json = JSON.stringify({ ...state, exportedAt: new Date().toISOString() }, null, 2);
    const meta = { name: DRIVE_BACKUP_FILENAME, mimeType: 'application/json' };
    const boundary = 'ntm_boundary_' + Date.now();
    const body = `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(meta)}\r\n--${boundary}\r\nContent-Type: application/json\r\n\r\n${json}\r\n--${boundary}--`;
    const url = existing
      ? `https://www.googleapis.com/upload/drive/v3/files/${existing.id}?uploadType=multipart`
      : `https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart`;
    const res = await fetch(url, {
      method: existing ? 'PATCH' : 'POST',
      headers: {
        Authorization: `Bearer ${driveAccessToken}`,
        'Content-Type': `multipart/related; boundary=${boundary}`
      },
      body
    });
    if (!res.ok) throw new Error('Upload failed (' + res.status + ')');
    state.auth.lastDriveBackupAt = new Date().toISOString();
    state.auth.lastBackupAt = state.auth.lastDriveBackupAt;
    saveState();
    renderBackupTab();
    toast('Google Drive backup updated!');
  } catch (e) {
    toast(e.message);
  }
}

async function restoreFromGoogleDrive() {
  if (!driveAccessToken) { toast('Tap "Sign in w/ Google" first.'); return; }
  try {
    const existing = await findDriveBackupFile();
    if (!existing) { toast('No backup file found in Drive yet.'); return; }
    const res = await fetch(`https://www.googleapis.com/drive/v3/files/${existing.id}?alt=media`, {
      headers: { Authorization: `Bearer ${driveAccessToken}` }
    });
    if (!res.ok) throw new Error('Download failed (' + res.status + ')');
    const txt = await res.text();
    restoreFromJsonText(txt);
  } catch (e) {
    toast(e.message);
  }
}

/* ---------- CSV EXPORTS (Accountant Ready) ---------- */
function exportCustomerCsv() {
  const c = computeCustomerLedger();
  const rows = [['Date', 'Type', 'Lbs', 'Rate_BDT', 'Bill_BDT', 'Cash_Paid_BDT', 'Running_Due_BDT', 'Ref', 'Notes']];
  c.rows.forEach((r) => {
    if (r.type === 'delivery') {
      rows.push([r.date, 'Delivery Bill', r.data.lbs, r.data.rate, r.data.billAmount, '', r.runningDue, r.data.notebookRef || '', r.data.notes || '']);
    } else {
      rows.push([r.date, 'Cash Payment', '', '', '', r.data.amount, r.runningDue, '', r.data.notes || '']);
    }
  });
  downloadFile(`NTM_Customer_Ledger_${todayIso()}.csv`, rows.map((r) => r.map(csvEsc).join(',')).join('\n'), 'text/csv;charset=utf-8');
  toast('Customer CSV exported!');
}

function exportPayrollCsv() {
  const rows = [['Cycle', 'From', 'To', 'PayDate', 'Status', 'Worker', 'Machines', 'GrossWork_BDT', 'Bonus_BDT', 'PrevBal_BDT', 'Advances_BDT', 'NetPayable_BDT', 'CashPaid_BDT', 'ClosingBal_BDT']];
  sortedCyclesAsc().forEach((cy) => {
    const snap = computedCache.cycles[cy.id];
    if (!snap) return;
    Object.values(snap.workers).forEach((w) => {
      rows.push([cy.code, cy.fromDate, cy.toDate, cy.payDate, cy.status, w.name, w.lines.map((l) => l.rateType === 'manual_amount' ? `${l.machineName}:${l.earned} BDT (manual)` : `${l.machineName}:${l.qty}`).join('; '), w.grossWork, w.bonus, w.prevBalance, w.advancesTotal, w.netPayable, w.hasPaidEntry ? w.cashPaid : '', w.closingBalance]);
    });
  });
  downloadFile(`NTM_Workers_Payroll_${todayIso()}.csv`, rows.map((r) => r.map(csvEsc).join(',')).join('\n'), 'text/csv;charset=utf-8');
  toast('Payroll CSV exported!');
}

function exportExpensesCsv() {
  const rows = [['Date', 'Category', 'Included_In_Mill_PnL', 'SubType', 'Machine', 'Amount_BDT', 'RefNo', 'Notes']];
  [...state.expenses].sort((a, b) => (a.date || '').localeCompare(b.date || '')).forEach((e) => {
    const mName = e.machineId ? (getMachine(e.machineId)?.shortName || '') : 'General';
    const inc = e.category === 'electricity_residential' ? 'NO (Residential)' : 'YES';
    rows.push([e.date, EXP_LABELS[e.category] || e.category, inc, e.subType || '', mName, e.amount, e.refNo || '', e.notes || '']);
  });
  downloadFile(`NTM_Expenses_${todayIso()}.csv`, rows.map((r) => r.map(csvEsc).join(',')).join('\n'), 'text/csv;charset=utf-8');
  toast('Expenses CSV exported!');
}

/* ---------- Email OTP Password Reset ---------- */
async function sendEmailOtp() {
  const to = state.auth.recoveryEmail || state.business.email;
  const msgEl = $('resetMsg');
  msgEl.hidden = false;
  msgEl.className = 'err-msg';

  const otp = String(Math.floor(100000 + Math.random() * 900000));
  const hash = await sha256Hex('OTP:' + otp);

  if (state.auth.emailMethod === 'gas' && state.auth.gasUrl) {
    try {
      msgEl.className = 'err-msg ok-msg';
      msgEl.textContent = `Sending OTP to ${to}...`;
      const res = await fetch(state.auth.gasUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain;charset=utf-8' },
        body: JSON.stringify({ to, otp, business: state.business.name })
      });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      pendingOtp = { hash, expiresAt: Date.now() + 10 * 60000 };
      $('otpVerifyBox').hidden = false;
      msgEl.textContent = `OTP sent to ${to}. Check inbox/spam (valid 10 min).`;
    } catch (e) {
      msgEl.className = 'err-msg';
      msgEl.textContent = 'Could not send email (' + e.message + '). Check internet or use Recovery Key tab.';
    }
  } else if (state.auth.emailMethod === 'emailjs' && state.auth.emailjsServiceId && state.auth.emailjsTemplateId && state.auth.emailjsPublicKey) {
    try {
      msgEl.className = 'err-msg ok-msg';
      msgEl.textContent = `Sending OTP via EmailJS to ${to}...`;
      const res = await fetch('https://api.emailjs.com/api/v1.0/email/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          service_id: state.auth.emailjsServiceId,
          template_id: state.auth.emailjsTemplateId,
          user_id: state.auth.emailjsPublicKey,
          template_params: { to_email: to, otp, business_name: state.business.name }
        })
      });
      if (!res.ok) throw new Error('EmailJS HTTP ' + res.status);
      pendingOtp = { hash, expiresAt: Date.now() + 10 * 60000 };
      $('otpVerifyBox').hidden = false;
      msgEl.textContent = `OTP sent to ${to}. Check inbox/spam.`;
    } catch (e) {
      msgEl.className = 'err-msg';
      msgEl.textContent = 'EmailJS error (' + e.message + '). Use Recovery Key tab.';
    }
  } else {
    msgEl.className = 'err-msg';
    msgEl.textContent = 'Email OTP provider is not set up yet (configure Google Apps Script or EmailJS inside Settings → Security). Please use the Recovery Key tab right now.';
  }
}

/* ---------- EVENT WIRING ---------- */
function wireEvents() {
  // Show/hide password toggles
  document.querySelectorAll('[data-toggle-pw]').forEach((btn) => {
    btn.onclick = () => {
      const inp = $(btn.dataset.togglePw);
      inp.type = inp.type === 'password' ? 'text' : 'password';
      btn.textContent = inp.type === 'password' ? 'Show' : 'Hide';
    };
  });

  // Setup submit
  $('copySetupKeyBtn').onclick = () => {
    navigator.clipboard?.writeText(pendingSetupKey).then(() => toast('Recovery Key copied!')).catch(() => toast('Copy key manually: ' + pendingSetupKey));
  };
  $('setupSubmitBtn').onclick = async () => {
    const email = $('setupEmail').value.trim();
    const p1 = $('setupPass').value;
    const p2 = $('setupPass2').value;
    const err = $('setupError');
    err.hidden = true;
    if (!email || !email.includes('@')) { err.textContent = 'Enter a valid recovery email.'; err.hidden = false; return; }
    if (p1.length < 4) { err.textContent = 'Password must be at least 4 characters.'; err.hidden = false; return; }
    if (p1 !== p2) { err.textContent = 'Passwords do not match.'; err.hidden = false; return; }
    if (!$('setupKeySaved').checked) { err.textContent = 'Please save your Offline Recovery Key and tick the checkbox.'; err.hidden = false; return; }
    const salt = makeSalt();
    state.auth.salt = salt;
    state.auth.passwordHash = await sha256Hex(salt + ':' + p1);
    state.auth.recoveryEmail = email;
    state.auth.recoveryKeyHash = await sha256Hex('RK:' + pendingSetupKey.trim().toUpperCase());
    saveState();
    enterApp();
    toast('Welcome! Set your proprietor signature in Settings anytime.');
  };

  // Login submit
  const doLogin = async () => {
    const ok = await verifyPassword($('loginPass').value);
    if (!ok) {
      $('loginError').textContent = 'Incorrect password.';
      $('loginError').hidden = false;
      return;
    }
    enterApp();
  };
  $('loginSubmitBtn').onclick = doLogin;
  $('loginPass').onkeydown = (e) => { if (e.key === 'Enter') doLogin(); };

  // Forgot password modal
  $('openResetBtn').onclick = () => {
    const em = state.auth.recoveryEmail || state.business.email || '';
    $('resetEmailInfo').textContent = `Send a 6-digit OTP to ${em.replace(/(.{2}).+(@.+)/, '$1***$2')}`;
    $('resetMsg').hidden = true;
    $('otpVerifyBox').hidden = true;
    $('resetModal').hidden = false;
  };
  $('resetCloseBtn').onclick = () => { $('resetModal').hidden = true; };
  document.querySelectorAll('[data-rtab]').forEach((b) => {
    b.onclick = () => {
      document.querySelectorAll('[data-rtab]').forEach((x) => x.classList.toggle('active', x === b));
      $('resetEmailPane').hidden = b.dataset.rtab !== 'email';
      $('resetKeyPane').hidden = b.dataset.rtab !== 'key';
      $('resetMsg').hidden = true;
    };
  });
  $('sendOtpBtn').onclick = sendEmailOtp;
  $('verifyOtpBtn').onclick = async () => {
    const code = $('otpInput').value.trim();
    const npw = $('otpNewPw').value;
    const msgEl = $('resetMsg');
    msgEl.hidden = false; msgEl.className = 'err-msg';
    if (!pendingOtp || Date.now() > pendingOtp.expiresAt) { msgEl.textContent = 'OTP expired. Send a new one.'; return; }
    if ((await sha256Hex('OTP:' + code)) !== pendingOtp.hash) { msgEl.textContent = 'Invalid 6-digit OTP.'; return; }
    if (npw.length < 4) { msgEl.textContent = 'New password must be at least 4 characters.'; return; }
    const salt = makeSalt();
    state.auth.salt = salt;
    state.auth.passwordHash = await sha256Hex(salt + ':' + npw);
    pendingOtp = null;
    saveState();
    $('resetModal').hidden = true;
    toast('Password reset! Log in with your new password.');
  };
  $('verifyRkBtn').onclick = async () => {
    const rk = $('rkInput').value.trim().toUpperCase();
    const npw = $('rkNewPw').value;
    const msgEl = $('resetMsg');
    msgEl.hidden = false; msgEl.className = 'err-msg';
    if ((await sha256Hex('RK:' + rk)) !== state.auth.recoveryKeyHash) { msgEl.textContent = 'Invalid Recovery Key.'; return; }
    if (npw.length < 4) { msgEl.textContent = 'New password must be at least 4 characters.'; return; }
    const salt = makeSalt();
    const newKey = generateRecoveryKey();
    state.auth.salt = salt;
    state.auth.passwordHash = await sha256Hex(salt + ':' + npw);
    state.auth.recoveryKeyHash = await sha256Hex('RK:' + newKey);
    saveState();
    $('resetModal').hidden = true;
    alert(`Password reset! Save your NEW Recovery Key:\n\n${newKey}`);
  };

  // PDF Auth Gate modal
  $('pdfAuthCloseBtn').onclick = $('pdfAuthCancelBtn').onclick = () => {
    $('pdfAuthModal').hidden = true;
    pendingPdfFn = null;
  };
  const confirmPdf = async () => {
    const ok = await verifyPassword($('pdfPwInput').value);
    if (!ok) {
      $('pdfPwErr').textContent = 'Wrong password — PDF export blocked.';
      $('pdfPwErr').hidden = false;
      return;
    }
    const fn = pendingPdfFn;
    pendingPdfFn = null;
    $('pdfAuthModal').hidden = true;
    if (fn) setTimeout(fn, 100);
  };
  $('pdfAuthConfirmBtn').onclick = confirmPdf;
  $('pdfPwInput').onkeydown = (e) => { if (e.key === 'Enter') confirmPdf(); };

  // Generic modal close
  $('modalCloseBtn').onclick = closeModal;
  $('modalBackdrop').onclick = (e) => { if (e.target === $('modalBackdrop')) closeModal(); };

  // Header actions
  $('lockNowBtn').onclick = lockApp;
  $('backupDotBtn').onclick = () => { switchTab('more'); openMorePane('backup'); };
  $('quickBackupGoBtn').onclick = () => { switchTab('more'); openMorePane('backup'); };

  // Nav tabs
  document.querySelectorAll('[data-nav]').forEach((b) => {
    b.onclick = () => switchTab(b.dataset.nav);
  });
  document.querySelectorAll('[data-open-more]').forEach((b) => {
    b.onclick = () => { switchTab('more'); openMorePane(b.dataset.openMore); };
  });
  document.querySelectorAll('[data-more-pane]').forEach((b) => {
    b.onclick = () => openMorePane(b.dataset.morePane);
  });
  document.querySelectorAll('[data-more-back]').forEach((b) => {
    b.onclick = () => openMorePane(null);
  });

  // Dashboard quick actions
  $('qaNewCycle').onclick = createNewCycle;
  $('qaAdvance').onclick = () => openAdvanceModal(null, null);
  $('qaCustomer').onclick = () => openDeliveryModal();
  $('qaExpense').onclick = openExpenseModal;

  // Payroll editor controls
  $('newCycleBtn').onclick = createNewCycle;
  $('backToCyclesBtn').onclick = () => { activeCycleId = null; renderCycleList(); };
  $('autoFillRosterBtn').onclick = () => { const cy = getCycle(activeCycleId); if (cy) autoFillRoster(cy); };

  const syncCycleMeta = () => {
    const cy = getCycle(activeCycleId);
    if (!cy) return;
    cy.code = $('cyCode').value.trim() || cy.code;
    cy.status = $('cyStatus').value;
    cy.fromDate = $('cyFrom').value;
    cy.toDate = $('cyTo').value;
    cy.payDate = $('cyPayDate').value;
    cy.closedReason = $('cyClosedReason').value.trim();
    cy.notes = $('cyNotes').value.trim();
    cy.main1Lbs = round2($('cyMain1Lbs').value || 0);
    cy.main2Lbs = round2($('cyMain2Lbs').value || 0);
    saveState();
  };
  ['cyCode', 'cyFrom', 'cyTo', 'cyPayDate', 'cyClosedReason', 'cyNotes'].forEach((id) => {
    $(id).onchange = () => { syncCycleMeta(); renderCycleEditor(activeCycleId); };
  });
  $('cyStatus').onchange = () => { syncCycleMeta(); renderCycleEditor(activeCycleId); };
  ['cyMain1Lbs', 'cyMain2Lbs'].forEach((id) => {
    $(id).oninput = () => {
      syncCycleMeta();
      const cy = getCycle(activeCycleId);
      if (cy) { updateCycleTotalsHeader(cy); renderMachineAllocCards(cy); renderWorkerSettlementCards(cy); }
    };
  });
  $('cySaveBtn').onclick = () => { syncCycleMeta(); toast('Cycle saved!'); renderCycleEditor(activeCycleId); };
  $('cyWeeklyPdfBtn').onclick = () => {
    const cy = getCycle(activeCycleId);
    if (cy) requirePdfPassword(`Export All-Workers Weekly Bill PDF for ${cy.code}?`, () => printWeeklyAllWorkersPdf(cy.id));
  };
  $('cyToCustomerBtn').onclick = () => {
    const cy = getCycle(activeCycleId);
    if (!cy) return;
    const tot = round2((Number(cy.main1Lbs) || 0) + (Number(cy.main2Lbs) || 0));
    openDeliveryModal({ date: cy.toDate || todayIso(), lbs: tot, cycleId: cy.id, notes: `From cycle ${cy.code}` });
  };
  $('cyDeleteBtn').onclick = () => {
    const cy = getCycle(activeCycleId);
    if (!cy || !confirm(`Delete cycle ${cy.code}?`)) return;
    state.cycles = state.cycles.filter((x) => x.id !== cy.id);
    activeCycleId = null;
    saveState();
    renderCycleList();
    renderDashboard();
    toast('Cycle deleted.');
  };

  // Customer tab
  document.querySelectorAll('[data-ctab]').forEach((b) => {
    b.onclick = () => { custTab = b.dataset.ctab; renderCustomerView(); };
  });
  $('custQuickEntryBtn').onclick = $('addDeliveryBtn').onclick = () => openDeliveryModal();
  $('addPaymentBtn').onclick = openPaymentModal;
  $('addBeamBtn').onclick = openBeamModal;
  $('custPdfBtn').onclick = () => requirePdfPassword('Export Customer Ledger PDF?', () => printCustomerLedgerPdf('', ''));

  // Expenses tab
  $('addExpenseBtn').onclick = openExpenseModal;
  document.querySelectorAll('#expFilterChips .filter-chip').forEach((c) => {
    c.onclick = () => { expFilter = c.dataset.ef; renderExpensesView(); };
  });

  // Workers & Machines
  $('addWorkerBtn').onclick = () => openWorkerModal(null);
  $('addMachineBtn').onclick = () => openMachineModal(null);
  $('saveRateGlobalsBtn').onclick = () => {
    state.business.unitDivisor = Math.max(1, Number($('setUnitDivisor').value) || 10);
    state.business.defaultCustomerRate = Math.max(0, Number($('setDefCustRate').value) || 23);
    saveState();
    renderMachinesConfig();
    toast('Defaults updated!');
  };

  // Reports tab
  $('repIndCycle').onchange = refreshIndWorkerOpts;
  $('btnExportIndPdf').onclick = () => {
    const cId = $('repIndCycle').value, wId = $('repIndWorker').value;
    if (!cId || !wId) { toast('Select a cycle and worker.'); return; }
    requirePdfPassword('Export Individual Worker Bill PDF?', () => printIndividualWorkerBill(cId, wId));
  };
  $('btnExportWeekPdf').onclick = () => {
    const cId = $('repWeekCycle').value;
    if (!cId) { toast('Select a cycle.'); return; }
    requirePdfPassword('Export Weekly All-Workers Sheet PDF?', () => printWeeklyAllWorkersPdf(cId));
  };
  $('btnExportCustPdf').onclick = () => requirePdfPassword('Export Customer Ledger PDF?', () => printCustomerLedgerPdf($('repCustFrom').value, $('repCustTo').value));
  $('btnExportCustCsv').onclick = exportCustomerCsv;
  $('repPnlPreset').onchange = updatePnlPreview;
  $('repPnlFrom').onchange = $('repPnlTo').onchange = updatePnlPreview;
  $('btnExportPnlPdf').onclick = () => requirePdfPassword('Export Full Business Summary (P&L) PDF?', () => printFullBusinessSummaryPdf($('repPnlPreset').value));

  // Signature pad
  initSignaturePad();
  $('sigClearBtn').onclick = () => {
    if (sigCtx) sigCtx.clearRect(0, 0, $('sigCanvas').width, $('sigCanvas').height);
    sigDirty = false;
  };
  $('sigSaveBtn').onclick = () => {
    if (!sigDirty) { toast('Draw your signature first (or upload image).'); return; }
    state.business.signatureDataUrl = $('sigCanvas').toDataURL('image/png');
    saveState();
    renderSettingsTab();
    toast('Signature saved!');
  };
  $('sigUploadInput').onchange = (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      state.business.signatureDataUrl = reader.result;
      saveState();
      renderSettingsTab();
      toast('Signature image saved!');
    };
    reader.readAsDataURL(file);
    e.target.value = '';
  };
  $('sigRemoveBtn').onclick = () => {
    state.business.signatureDataUrl = '';
    saveState();
    renderSettingsTab();
  };

  // Business profile save
  $('saveBizBtn').onclick = () => {
    const b = state.business;
    b.name = $('bizName').value.trim() || b.name;
    b.proprietor = $('bizProp').value.trim();
    b.phone = $('bizPhone').value.trim();
    b.address = $('bizAddr').value.trim();
    b.licenseNo = $('bizLicNo').value.trim();
    b.tin = $('bizTin').value.trim();
    b.fiscalYear = $('bizFiscal').value.trim();
    b.licenseValidTill = $('bizValidTill').value.trim();
    b.email = $('bizEmail').value.trim();
    b.beamsPerCarton = Math.max(1, Number($('bizBeamsPerCarton').value) || 4);
    b.customerOpeningDue = round2($('bizCustOpenDue').value || 0);
    b.historyNote = $('bizHistory').value.trim();
    saveState();
    renderAll();
    toast('Business profile saved!');
  };

  // Security save
  $('saveSecBtn').onclick = async () => {
    const em = $('secRecEmail').value.trim();
    if (!em.includes('@')) { toast('Enter valid recovery email.'); return; }
    state.auth.recoveryEmail = em;
    state.auth.autoLockMinutes = Number($('secAutoLock').value) || 0;
    const npw = $('secNewPw').value;
    if (npw) {
      if (npw.length < 4) { toast('New password min 4 chars.'); return; }
      const ok = await verifyPassword($('secCurPw').value);
      if (!ok) { toast('Enter correct Current Password to change it.'); return; }
      const salt = makeSalt();
      state.auth.salt = salt;
      state.auth.passwordHash = await sha256Hex(salt + ':' + npw);
      $('secNewPw').value = '';
      $('secCurPw').value = '';
    }
    saveState();
    toast('Security settings updated!');
  };
  $('regenKeyBtn').onclick = async () => {
    const cur = prompt('Enter current password to issue a new Recovery Key:');
    if (!cur || !(await verifyPassword(cur))) { toast('Incorrect password.'); return; }
    const newKey = generateRecoveryKey();
    state.auth.recoveryKeyHash = await sha256Hex('RK:' + newKey);
    saveState();
    alert(`Save your NEW Offline Recovery Key safely:\n\n${newKey}`);
  };
  $('emailMethod').onchange = () => {
    $('gasFields').hidden = $('emailMethod').value !== 'gas';
    $('emailjsFields').hidden = $('emailMethod').value !== 'emailjs';
  };
  $('saveEmailCfgBtn').onclick = () => {
    state.auth.emailMethod = $('emailMethod').value;
    state.auth.gasUrl = $('gasUrl').value.trim();
    state.auth.emailjsServiceId = $('ejService').value.trim();
    state.auth.emailjsTemplateId = $('ejTemplate').value.trim();
    state.auth.emailjsPublicKey = $('ejPubKey').value.trim();
    saveState();
    toast('Email reset config saved!');
  };

  // Backup & Drive
  $('shareBackupBtn').onclick = shareOrDownloadBackup;
  $('restoreJsonInput').onchange = (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const r = new FileReader();
    r.onload = () => restoreFromJsonText(r.result);
    r.readAsText(file);
    e.target.value = '';
  };
  $('driveSaveCfgBtn').onclick = () => {
    state.auth.driveClientId = $('driveClientId').value.trim();
    saveState();
    toast('Google Client ID saved!');
  };
  $('driveConnectBtn').onclick = connectGoogleDrive;
  $('driveBackupNowBtn').onclick = backupToGoogleDrive;
  $('driveRestoreBtn').onclick = restoreFromGoogleDrive;

  $('csvPayrollBtn').onclick = exportPayrollCsv;
  $('csvCustBtn').onclick = exportCustomerCsv;
  $('csvExpBtn').onclick = exportExpensesCsv;

  $('factoryResetBtn').onclick = async () => {
    const cur = prompt('Type RESET to erase ALL records on this phone (backup first!):');
    if (cur !== 'RESET') return;
    localStorage.removeItem(STORAGE_KEY);
    state = defaultState();
    activeCycleId = null;
    unlocked = false;
    showAuthScreen();
    toast('App reset complete.');
  };

  // Idle auto-lock tracker
  ['touchstart', 'click', 'keydown'].forEach((ev) => {
    window.addEventListener(ev, () => { lastActivityTs = Date.now(); }, { passive: true });
  });
  setInterval(() => {
    const mins = Number(state.auth.autoLockMinutes) || 0;
    if (unlocked && mins > 0 && (Date.now() - lastActivityTs) > mins * 60000) {
      lockApp();
      toast('Locked due to inactivity.');
    }
  }, 15000);

  // PWA install prompt
  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    deferredInstallPrompt = e;
    $('installBtn').hidden = false;
  });
  $('installBtn').onclick = async () => {
    if (!deferredInstallPrompt) return;
    deferredInstallPrompt.prompt();
    await deferredInstallPrompt.userChoice;
    deferredInstallPrompt = null;
    $('installBtn').hidden = true;
  };
}

/* ---------- INIT ---------- */
document.addEventListener('DOMContentLoaded', () => {
  recomputeAll();
  wireEvents();
  showAuthScreen();
  if ('serviceWorker' in navigator && location.protocol.startsWith('http')) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }
});
