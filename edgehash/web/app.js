/* EdgeHash ring console — vanilla JS, no build step. */
'use strict';

/* ----------------------------- tiny helpers ----------------------------- */
const $ = (id) => document.getElementById(id);
const NODE_COLORS = { 'node-1': '#4f8cff', 'node-2': '#22c55e', 'node-3': '#f59e0b' };
const NODE_LABELS = { 'node-1': 'node-1（首节点）', 'node-2': 'node-2', 'node-3': 'node-3（第三节点）' };

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}
function encPid(pid) { return encodeURIComponent(pid); }
function fmtBytes(n) {
  if (n == null) return '-';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(2)} MiB`;
}
function shortSha(s) { return s ? `${s.slice(0, 10)}…${s.slice(-6)}` : '-'; }
function fmtTime(iso) {
  if (!iso) return '-';
  try {
    const d = new Date(iso);
    return isNaN(d) ? iso : d.toLocaleTimeString('zh-CN', { hour12: false });
  } catch { return iso; }
}
function uuid() {
  if (window.crypto && typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  return `web-${Date.now().toString(16)}-${Math.random().toString(16).slice(2, 10)}`;
}
let toastTimer = null;
function toast(message, kind = '') {
  const el = $('toast');
  el.textContent = message;
  el.className = `toast ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 4200);
}

/* ----------------------- SHA-256 (pure JS fallback) ---------------------- */
async function sha256Hex(buffer) {
  if (window.crypto && window.crypto.subtle && window.isSecureContext) {
    try {
      const digest = await crypto.subtle.digest('SHA-256', buffer);
      return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
    } catch (_) { /* fall through */ }
  }
  return sha256Js(new Uint8Array(buffer));
}

function sha256Js(bytes) {
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
  const H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
              0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const len = bytes.length;
  const bitLen = len * 8;
  const padLen = len % 64 < 56 ? 56 - (len % 64) : 120 - (len % 64);
  const buf = new Uint8Array(len + padLen + 8);
  buf.set(bytes);
  buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(buf.length - 4, bitLen >>> 0, false);
  dv.setUint32(buf.length - 8, Math.floor(bitLen / 0x100000000), false);
  const w = new Uint32Array(64);
  const h = Uint32Array.from(H0);
  const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
  for (let off = 0; off < buf.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      const s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3);
      const s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
  }
  return Array.from(h).map((x) => x.toString(16).padStart(8, '0')).join('');
}

/* ------------------------------- API ------------------------------------ */
async function api(path, options = {}) {
  const res = await fetch(path, options);
  const ct = res.headers.get('content-type') || '';
  let data = null;
  if (ct.includes('application/json')) {
    try { data = await res.json(); } catch (_) { data = null; }
  } else {
    data = await res.text();
  }
  return { status: res.status, ok: res.ok, data, headers: res.headers };
}

/* ------------------------------ state ----------------------------------- */
let ringData = null;
let packagesCache = [];
let selectedBytes = null;
let selectedSha = null;
let lastSpec = null;
let busy = false;

/* ----------------------------- ring render ------------------------------ */
const SVG_NS = 'http://www.w3.org/2000/svg';
function svgEl(name, attrs = {}) {
  const el = document.createElementNS(SVG_NS, name);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  return el;
}

function renderRing(rep) {
  ringData = rep;
  $('ring-epoch').textContent = rep.epoch;
  const svg = $('ring-svg');
  svg.innerHTML = '';
  const cx = 200, cy = 200, R_DOT = 148, R_RING = 170;
  svg.appendChild(svgEl('circle', { cx, cy, r: R_RING, fill: 'none', stroke: '#273455', 'stroke-width': 1.5 }));
  svg.appendChild(svgEl('circle', { cx, cy, r: R_DOT, fill: 'none', stroke: '#1c294a', 'stroke-width': 1 }));

  // virtual-node ticks
  for (const t of rep.geometry.vnodes) {
    const ang = t.pos * Math.PI * 2 - Math.PI / 2;
    const c = NODE_COLORS[t.node] || '#6b789c';
    const x1 = cx + 156 * Math.cos(ang), y1 = cy + 156 * Math.sin(ang);
    const x2 = cx + 164 * Math.cos(ang), y2 = cy + 164 * Math.sin(ang);
    svg.appendChild(svgEl('line', { x1, y1, x2, y2, stroke: c, 'stroke-width': 1, opacity: 0.35 }));
  }
  // shard dots
  for (const s of rep.geometry.shards) {
    const ang = s.pos * Math.PI * 2 - Math.PI / 2;
    const x = cx + R_DOT * Math.cos(ang), y = cy + R_DOT * Math.sin(ang);
    const dot = svgEl('circle', {
      cx: x.toFixed(2), cy: y.toFixed(2), r: 2.6,
      fill: NODE_COLORS[s.owner] || '#6b789c', opacity: 0.92,
    });
    const title = svgEl('title');
    title.textContent = `分片 ${s.shard} → ${s.owner}`;
    dot.appendChild(title);
    svg.appendChild(dot);
  }
  const center = svgEl('text', { x: cx, y: cy - 6, 'text-anchor': 'middle', fill: '#e6ecf8', 'font-size': 22, 'font-weight': 800, 'font-family': 'monospace' });
  center.textContent = rep.members.length;
  const center2 = svgEl('text', { x: cx, y: cy + 14, 'text-anchor': 'middle', fill: '#9aa7c7', 'font-size': 11 });
  center2.textContent = '活动节点';
  const center3 = svgEl('text', { x: cx, y: cy + 32, 'text-anchor': 'middle', fill: '#6b789c', 'font-size': 10, 'font-family': 'monospace' });
  center3.textContent = `epoch ${rep.epoch} · ${rep.geometry.shard_count} shards`;
  svg.appendChild(center); svg.appendChild(center2); svg.appendChild(center3);

  // legend
  $('ring-legend').innerHTML = rep.nodes.map((n) => `
    <div class="legend-item">
      <span class="legend-dot" style="background:${NODE_COLORS[n.id] || '#6b789c'}"></span>
      <span><b>${esc(n.id)}</b> · ${esc(roleText(n.role))} · ${n.owned_shards} 分片</span>
    </div>`).join('');

  const totalBytes = rep.nodes.reduce((a, n) => a + (n.bytes_live || 0), 0);
  const totalLive = rep.nodes.reduce((a, n) => a + (n.live_packages || 0), 0);
  $('ring-stats').innerHTML = `
    <span class="stat-chip">环成员 <b>${rep.members.join(' / ')}</b></span>
    <span class="stat-chip">存活包 <b>${totalLive}</b></span>
    <span class="stat-chip">存活字节 <b>${fmtBytes(totalBytes)}</b></span>
    <span class="stat-chip">分片数 <b>${rep.geometry.shard_count}</b></span>`;

  renderNodes(rep.nodes);
  renderEvents(rep.events);
  updateSteps(rep);
  updateHealthPill(rep);
}

function roleText(role) {
  return ({ active: '活动', standby: '待命未入环', drained: '已摘流', unknown: '未知' })[role] || role;
}

function updateHealthPill(rep) {
  const pill = $('gw-pill');
  const allUp = rep.nodes.filter((n) => rep.members.includes(n.id)).every((n) => n.reachable);
  pill.className = `pill ${allUp ? 'pill-ok' : 'pill-warn'}`;
  pill.innerHTML = `<span class="health-dot ${allUp ? 'up' : 'down'}"></span>网关正常 · 成员 ${esc(rep.members.join(','))}`;
}

/* ----------------------------- nodes render ----------------------------- */
function renderNodes(nodes) {
  $('node-grid').innerHTML = nodes.map((n) => {
    const color = NODE_COLORS[n.id] || '#6b789c';
    const healthCls = n.reachable ? 'up' : 'down';
    const badgeCls = n.role === 'active' ? 'active' : n.role === 'drained' ? 'drained' : 'standby';
    const rtt = n.rtt_ms_avg != null ? `${n.rtt_ms_avg} ms` : (n.rtt_ms_probe != null ? `${n.rtt_ms_probe} ms` : '—');
    let actions = '';
    if (n.id === 'node-3' && n.role !== 'active') {
      actions += `<button class="btn btn-primary btn-sm" data-action="scale" data-node="${n.id}">扩容并入</button>`;
    }
    if (n.id === 'node-1' && n.role === 'active') {
      actions += `<button class="btn btn-warn btn-sm" data-action="drain" data-node="${n.id}">摘流下线</button>`;
    }
    actions += `<button class="btn btn-ghost btn-sm" data-action="probe" data-node="${n.id}">探测</button>`;
    return `
    <div class="node-card ${n.role}" style="--node-color:${color}">
      <div class="node-title">
        <span class="node-id"><span class="health-dot ${healthCls}"></span>${esc(n.id)}</span>
        <span class="badge ${badgeCls}">${roleText(n.role)}</span>
      </div>
      <div class="node-metrics">
        <span class="k">归属分片</span><span class="v">${n.owned_shards}</span>
        <span class="k">存活包</span><span class="v">${n.live_packages}</span>
        <span class="k">已删墓碑</span><span class="v">${n.deleted_packages}</span>
        <span class="k">请求记录</span><span class="v">${n.request_records}</span>
        <span class="k">存活字节</span><span class="v">${fmtBytes(n.bytes_live)}</span>
        <span class="k">平均耗时</span><span class="v">${rtt}</span>
      </div>
      <div class="node-url">${esc(n.url)}</div>
      ${n.error ? `<div class="violation-box" style="margin-top:8px">${esc(n.error)}</div>` : ''}
      <div class="node-actions">${actions}</div>
    </div>`;
  }).join('');

  $('node-grid').querySelectorAll('button[data-action]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const action = btn.dataset.action;
      const node = btn.dataset.node;
      if (action === 'scale') runClusterAction('scale-out', node, btn);
      else if (action === 'drain') runClusterAction('drain', node, btn);
      else probeNode(node);
    });
  });
}

async function probeNode(nodeId) {
  try {
    await api('/api/cluster/probe', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ node_id: nodeId }),
    });
    await refreshRing();
  } catch (e) { toast(`探测失败：${e}`, 'err'); }
}

/* ------------------------------ steps UI -------------------------------- */
function setStepState(id, text, cls) {
  const el = $(id);
  el.textContent = text;
  el.className = `step-state ${cls || ''}`;
  const li = el.closest('.step');
  li.classList.remove('done', 'active');
  if (cls === 'ok') li.classList.add('done');
}
function updateSteps(rep) {
  const members = rep.members;
  const n1Up = rep.nodes.find((n) => n.id === 'node-1');
  const n2Up = rep.nodes.find((n) => n.id === 'node-2');
  if (n1Up && n2Up && n1Up.reachable && n2Up.reachable) {
    setStepState('step-1-state', 'node-1/2 在线', 'ok');
  } else {
    setStepState('step-1-state', '等待节点…', 'err');
  }
  if (members.includes('node-3')) {
    setStepState('step-2-state', 'node-3 已入环 ✓', 'ok');
    $('step-2').classList.add('done');
  } else {
    setStepState('step-2-state', '待执行');
  }
  const n1 = rep.nodes.find((n) => n.id === 'node-1');
  if (!members.includes('node-1')) {
    setStepState('step-3-state', n1 && n1.reachable ? '已摘流（容器仍在）✓' : '已摘流 ✓', 'ok');
    $('step-3').classList.add('done');
  } else {
    setStepState('step-3-state', '待执行');
  }
}

/* --------------------------- cluster actions ----------------------------- */
function showOpResult(kind, html) {
  const box = $('op-result');
  box.classList.remove('hidden', 'ok', 'err');
  box.classList.add(kind === 'ok' ? 'ok' : kind === 'err' ? 'err' : '');
  box.innerHTML = html;
}

function renderRebalanceResult(res) {
  const data = res.data || {};
  const rb = data.rebalance;
  if (!rb) {
    showOpResult(res.ok ? 'ok' : 'err',
      `<h3>${res.status} ${esc(data.error?.code || '')}</h3><pre>${esc(JSON.stringify(data, null, 2))}</pre>`);
    return;
  }
  const ok = rb.ok && res.ok;
  const rows = (rb.results || []).map((r) => `
    <tr>
      <td>${r.shard}</td><td>${esc(r.from)}</td><td>${esc(r.to)}</td>
      <td>${esc(r.status)}</td><td>${r.live_packages ?? '-'}</td>
      <td>${r.deleted_packages ?? '-'}</td><td>${r.request_records ?? '-'}</td>
      <td>${fmtBytes(r.live_bytes)}</td>
      <td>${r.error ? esc(r.error) : ''}</td>
    </tr>`).join('');
  const rollbackNote = data.error ? `<p><b>回退说明：</b>${esc(data.error.message)}</p>` : '';
  showOpResult(ok ? 'ok' : 'err', `
    <h3>${ok ? '✅ 重平衡完成' : '⚠️ 重平衡未完全成功（已安全回退/保留）'}
      · ${esc(rb.action)} · ${esc(rb.node_id)} · 迁移分片 ${rb.changed_shards ?? 0}
      · 成员 ${esc((rb.members_after || []).join(' → '))}</h3>
    ${rollbackNote}
    <details open><summary>分片迁移明细（${(rb.results || []).length}）</summary>
    <table><thead><tr><th>分片</th><th>源</th><th>目标</th><th>状态</th>
      <th>存活包</th><th>墓碑</th><th>请求记录</th><th>字节</th><th>错误</th></tr></thead>
    <tbody>${rows}</tbody></table></details>`);
}

async function runClusterAction(action, nodeId, btn) {
  if (busy) return;
  busy = true;
  const oldText = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = '执行中…'; }
  const stepId = action === 'scale-out' ? 'step-2' : 'step-3';
  $(stepId).classList.add('active');
  showOpResult('', `<h3>正在执行 ${action} → ${nodeId} …</h3>
    <p>逐分片 栅栏→导出→导入校验→切换→清理；压测写请求在网关侧排队等待切换，不会失败。</p>`);
  try {
    const path = action === 'scale-out' ? '/api/cluster/scale-out' : '/api/cluster/drain';
    const res = await api(path, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ node_id: nodeId }),
    });
    renderRebalanceResult(res);
    if (res.ok && res.data?.rebalance?.ok) {
      toast(`${action} 完成：迁移 ${res.data.rebalance.changed_shards} 个分片`, 'ok');
    } else {
      const code = res.data?.error?.code || 'ERROR';
      toast(`${action} 未成功：${code}（环保持一致，可重试）`, 'err');
    }
    await Promise.all([refreshRing(), loadPackages()]);
  } catch (e) {
    showOpResult('err', `<h3>请求异常</h3><pre>${esc(String(e))}</pre>`);
    toast(`操作异常：${e}`, 'err');
  } finally {
    busy = false;
    if (btn) { btn.disabled = false; btn.textContent = oldText; }
  }
}

/* ----------------------------- packages --------------------------------- */
async function loadPackages() {
  const prefix = $('pkg-filter').value.trim();
  const status = $('pkg-status-filter').value;
  const qs = new URLSearchParams({ limit: '2000' });
  if (prefix) qs.set('prefix', prefix);
  if (status && status !== 'all') qs.set('status', status);
  try {
    const res = await api(`/api/packages?${qs.toString()}`);
    if (res.ok && res.data?.ok) {
      packagesCache = res.data.packages || [];
      renderPackageTable();
    }
  } catch (e) { /* keep old table */ }
}

function renderPackageTable() {
  const tbody = $('pkg-tbody');
  if (!packagesCache.length) {
    tbody.innerHTML = `<tr><td colspan="9" style="text-align:center;color:var(--text-faint);padding:18px">暂无包</td></tr>`;
    return;
  }
  tbody.innerHTML = packagesCache.map((p) => `
    <tr data-pid="${esc(p.id)}">
      <td class="mono">${esc(p.id)}</td>
      <td><span class="status-tag ${p.status === 'live' ? 'status-live' : 'status-deleted'}">${p.status === 'live' ? '存活' : '已删'}</span></td>
      <td class="mono">v${p.version}</td>
      <td class="sha-cell" title="${esc(p.sha256 || '')}">${shortSha(p.sha256)}</td>
      <td class="mono">${fmtBytes(p.size)}</td>
      <td class="mono">${p.shard ?? '-'}</td>
      <td><span style="color:${NODE_COLORS[p.node_id] || '#9aa7c7'}">●</span> ${esc(p.node_id || '-')}</td>
      <td class="mono" style="font-size:11px">${fmtTime(p.updated_at)}</td>
      <td><div class="row-actions">
        <button class="btn btn-ghost btn-sm" data-act="select">编辑</button>
        <button class="btn btn-ghost btn-sm" data-act="download">下载</button>
        <button class="btn btn-danger btn-sm" data-act="delete">删除</button>
      </div></td>
    </tr>`).join('');

  tbody.querySelectorAll('tr[data-pid]').forEach((tr) => {
    const pid = tr.dataset.pid;
    tr.querySelector('[data-act=select]').addEventListener('click', () => selectPackage(pid));
    tr.querySelector('[data-act=download]').addEventListener('click', () => downloadPackage(pid));
    tr.querySelector('[data-act=delete]').addEventListener('click', () => {
      selectPackage(pid);
      const p = packagesCache.find((x) => x.id === pid);
      if (p && p.status === 'live') $('f-expected').value = p.version;
      doDelete(pid);
    });
    tr.addEventListener('click', (e) => {
      if (e.target.closest('button')) return;
      selectPackage(pid);
    });
  });
}

function selectPackage(pid) {
  const p = packagesCache.find((x) => x.id === pid);
  $('f-pid').value = pid;
  if (p) {
    $('f-expected').value = p.status === 'live' ? p.version : 0;
    if (p.status === 'deleted') {
      setReceipt({ ok: true, package_id: pid, status: 'deleted-tombstone', version: p.version,
        note: '该包已删除（墓碑保留末版号）；预期版号填 0 可删后重建，新版号 = 末版 + 1' }, 'ok');
    }
  }
  document.querySelectorAll('#pkg-tbody tr').forEach((tr) =>
    tr.classList.toggle('row-selected', tr.dataset.pid === pid));
}

async function downloadPackage(pid) {
  try {
    const res = await fetch(`/api/packages/${encPid(pid)}/blob`);
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      toast(`下载失败：${data.error?.code || res.status}`, 'err');
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = pid;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
    toast(`已下载 ${pid}（${fmtBytes(blob.size)}）`, 'ok');
  } catch (e) { toast(`下载异常：${e}`, 'err'); }
}

function setReceipt(obj, kind) {
  const box = $('receipt-box');
  box.textContent = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
  box.className = `receipt ${kind || ''}`;;
}

async function onFileChosen(file) {
  if (!file) return;
  const buf = await file.arrayBuffer();
  selectedBytes = new Uint8Array(buf);
  selectedSha = await sha256Hex(buf);
  $('digest-box').innerHTML =
    `文件 <b>${esc(file.name)}</b> · ${fmtBytes(file.size)}<br>` +
    `<span class="ok">SHA-256 ${selectedSha}</span>`;
}

function makeSamplePayload() {
  const size = 2048 + Math.floor(Math.random() * 2048);
  const bytes = new Uint8Array(size);
  const enc = new TextEncoder();
  const head = enc.encode(`EDGE-WEB-SAMPLE|${Date.now()}|${size}|`);
  bytes.set(head, 0);
  let seed = (Date.now() & 0xffffffff) || 1;
  for (let i = head.length; i < size; i++) {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    bytes[i] = seed & 0xff;
  }
  const file = new File([bytes], `sample-${Date.now()}.bin`, { type: 'application/octet-stream' });
  const dt = new DataTransfer();
  dt.items.add(file);
  $('f-file').files = dt.files;
  onFileChosen(file);
}

async function doPut() {
  if (busy) return;
  const pid = $('f-pid').value.trim();
  const expected = parseInt($('f-expected').value || '0', 10);
  const reqId = $('f-reqid').value.trim() || uuid();
  if (!pid) return toast('请填写包 ID', 'err');
  if (!selectedBytes) return toast('请选择二进制文件，或点击「生成示例二进制」', 'err');
  busy = true;
  setReceipt('写入中…', '');
  const headers = {
    'X-Request-Id': reqId,
    'X-Expected-Version': String(expected),
    'X-Sha256': selectedSha,
    'Content-Type': 'application/octet-stream',
  };
  const t0 = performance.now();
  try {
    const res = await api(`/api/packages/${encPid(pid)}`, {
      method: 'PUT', headers, body: selectedBytes,
    });
    const ms = Math.round(performance.now() - t0);
    lastSpec = { method: 'PUT', pid, reqId, expected, sha: selectedSha, body: selectedBytes };
    if (res.ok && res.data?.ok) {
      setReceipt(`HTTP ${res.status} · ${ms} ms\n` + JSON.stringify(res.data, null, 2), 'ok');
      toast(`写入成功：${pid} → v${res.data.version}（${res.data.action}）@ ${res.data.node_id}`, 'ok');
      $('f-reqid').value = uuid();
      $('f-expected').value = res.data.version;
      await Promise.all([loadPackages(), refreshRing()]);
    } else {
      setReceipt(`HTTP ${res.status}\n` + JSON.stringify(res.data, null, 2), 'err');
      const err = res.data?.error || {};
      toast(`写入被拒：${err.code || res.status} ${err.message || ''}`, 'err');
      if (err.current_version != null) $('f-expected').value = err.current_version;
    }
  } catch (e) {
    setReceipt(String(e), 'err');
    toast(`请求异常：${e}`, 'err');
  } finally { busy = false; }
}

async function doDelete(pidArg) {
  if (busy) return;
  const pid = pidArg || $('f-pid').value.trim();
  const expected = parseInt($('f-expected').value || '0', 10);
  const reqId = $('f-reqid').value.trim() || uuid();
  if (!pid) return toast('请填写包 ID', 'err');
  if (!Number.isFinite(expected) || expected <= 0) {
    return toast('删除需要当前存活版号（>0）；可在列表点「编辑」自动填充', 'err');
  }
  if (!window.confirm(`确认条件删除包 ${pid} 的 v${expected}？\n（删除后保留墓碑，可用预期版号 0 重建，版号续增）`)) return;
  busy = true;
  setReceipt('删除中…', '');
  const headers = { 'X-Request-Id': reqId, 'X-Expected-Version': String(expected) };
  try {
    const res = await api(`/api/packages/${encPid(pid)}`, { method: 'DELETE', headers });
    lastSpec = { method: 'DELETE', pid, reqId, expected, sha: null, body: null };
    if (res.ok && res.data?.ok) {
      setReceipt(`HTTP ${res.status}\n` + JSON.stringify(res.data, null, 2), 'ok');
      toast(`已删除 ${pid}（墓碑保留 v${res.data.version}）`, 'ok');
      $('f-reqid').value = uuid();
      $('f-expected').value = 0;
      await Promise.all([loadPackages(), refreshRing()]);
    } else {
      setReceipt(`HTTP ${res.status}\n` + JSON.stringify(res.data, null, 2), 'err');
      const err = res.data?.error || {};
      toast(`删除被拒：${err.code || res.status}`, 'err');
      if (err.current_version != null) $('f-expected').value = err.current_version;
      loadPackages();
    }
  } catch (e) {
    setReceipt(String(e), 'err');
  } finally { busy = false; }
}

async function replayLast() {
  if (!lastSpec) return toast('还没有本页面发出的请求可重提', 'err');
  const headers = { 'X-Request-Id': lastSpec.reqId, 'X-Expected-Version': String(lastSpec.expected) };
  if (lastSpec.method === 'PUT') {
    headers['X-Sha256'] = lastSpec.sha;
    headers['Content-Type'] = 'application/octet-stream';
  }
  setReceipt(`同号同参重提 ${lastSpec.reqId} …`, '');
  try {
    const res = await api(`/api/packages/${encPid(lastSpec.pid)}`, {
      method: lastSpec.method, headers,
      body: lastSpec.method === 'PUT' ? lastSpec.body : undefined,
    });
    setReceipt(`HTTP ${res.status}\n` + JSON.stringify(res.data, null, 2),
      res.ok ? 'ok' : 'err');
    if (res.ok && res.data?.idempotent_replay) toast('幂等重放：返回原始回执 ✓', 'ok');
    else if (res.ok) toast('重提成功（注意：服务端未标记 replay）', 'warn');
    else toast(`重提失败：${res.data?.error?.code || res.status}`, 'err');
  } catch (e) { setReceipt(String(e), 'err'); }
}

async function fillCurrentVersion() {
  const pid = $('f-pid').value.trim();
  if (!pid) return toast('先填写包 ID', 'err');
  try {
    const res = await api(`/api/packages/${encPid(pid)}`);
    if (res.ok && res.data?.package) {
      const p = res.data.package;
      $('f-expected').value = p.status === 'live' ? p.version : 0;
      toast(`${pid} 当前 ${p.status} v${p.version} @ ${res.data.owner_node}`, 'ok');
    } else toast(`查询失败：${res.data?.error?.code || res.status}`, 'err');
  } catch (e) { toast(String(e), 'err'); }
}

/* ------------------------------ load panel ------------------------------ */
async function refreshLoadStatus() {
  const box = $('load-status');
  try {
    const res = await api('/api/loadgen/status');
    if (!res.ok || !res.data?.ok) throw new Error(`HTTP ${res.status}`);
    const s = res.data;
    const c = s.counters || {};
    const metric = (label, value, cls = '') =>
      `<div class="metric ${cls}"><div class="label">${label}</div><div class="value">${value}</div></div>`;
    box.innerHTML = [
      metric('压测状态', s.warmup_done ? '持续中' : '预热中', s.warmup_done ? 'good' : ''),
      metric('速率 req/s', s.rate_per_sec ?? 0),
      metric('请求总数', c.requests || 0),
      metric('新建/改/重建', `${(c.success_update || 0) + (c.success_recreate || 0)}`),
      metric('成功删除', c.success_delete || 0),
      metric('版本竞争冲突', c.conflict_version || 0, (c.conflict_version || 0) ? '' : 'good'),
      metric('幂等重放成功', c.replay_ok || 0, 'good'),
      metric('读验通过', c.read_ok || 0, 'good'),
      metric('读验异常', c.read_bad || 0, (c.read_bad || 0) ? 'bad' : 'good'),
      metric('基础设施耗尽', c.infra_exhausted || 0, (c.infra_exhausted || 0) ? 'bad' : 'good'),
      metric('违规数', s.violation_count || 0, (s.violation_count || 0) ? 'bad' : 'good'),
      metric('运行时长', `${s.elapsed_seconds || 0}s`),
    ].join('');
    const vbox = $('load-violations');
    if (s.violations?.length) {
      vbox.classList.remove('hidden');
      vbox.textContent = s.violations.slice(-12).map((v) => `• ${v}`).join('\n');
    } else {
      vbox.classList.add('hidden');
    }
  } catch (e) {
    box.innerHTML = `<div class="metric bad"><div class="label">压测端</div><div class="value" style="font-size:13px">不可达（${esc(String(e.message || e))}）<br>请启动 loadgen 容器</div></div>`;
  }
}

async function loadReceipts() {
  const box = $('load-receipts-box');
  box.classList.toggle('hidden');
  if (box.classList.contains('hidden')) return;
  const res = await api('/api/loadgen/receipts?limit=160');
  const events = res.data?.events || [];
  $('receipts-tbody').innerHTML = events.map((e) => `
    <tr>
      <td class="mono">${fmtTime(e.ts)}</td>
      <td>${esc(e.op)}</td>
      <td class="mono">${esc(e.pid || '')}</td>
      <td class="sha-cell" title="${esc(e.req_id || '')}">${shortSha(e.req_id || '')}</td>
      <td><span class="${e.outcome === 'ok' || e.outcome?.startsWith('verify') || e.outcome === 'deleted_absent' || e.outcome === 'replay_original' ? 'consistent-yes' : 'consistent-no'}">${esc(e.outcome || e.code || e.status)}</span></td>
      <td class="mono">${e.version ?? ''}</td>
      <td>${esc(e.owner || '')}</td>
      <td class="mono">${e.latency_ms ?? ''}</td>
    </tr>`).join('') || `<tr><td colspan="8" style="text-align:center;color:var(--text-faint)">暂无回执</td></tr>`;
}

async function loadSelfCheck() {
  const box = $('load-verify-box');
  box.classList.remove('hidden', 'err', 'ok');
  box.textContent = '压测自检执行中：锚点旧请求重放 + 全量二进制 SHA 审计 + 版号连续性检查…';
  try {
    const res = await api('/api/loadgen/verify', { method: 'POST' });
    const rep = res.data || {};
    const lines = (rep.checks || []).map((c) =>
      `${c.ok ? 'PASS' : 'FAIL'}  ${c.name}  — ${typeof c.detail === 'string' ? c.detail : JSON.stringify(c.detail)}`);
    box.className = `receipt ${rep.ok ? 'ok' : 'err'}`;
    box.textContent = lines.join('\n') + `\n\n--- 完整报告 ---\n` + JSON.stringify(rep, null, 2);
    toast(rep.ok ? '压测自检全部通过 ✓' : '压测自检发现问题，请查看报告', rep.ok ? 'ok' : 'err');
    if (rep.ok) setStepState('step-4-state', '自检通过 ✓', 'ok');
    await runReconcile(true);
  } catch (e) {
    box.className = 'receipt err';
    box.textContent = `自检请求异常：${e}`;
  }
}

/* ---------------------------- reconcile --------------------------------- */
async function runReconcile(silent) {
  const summaryEl = $('reconcile-summary');
  if (!silent) summaryEl.textContent = '对账中…';
  try {
    const res = await api('/api/reconcile');
    const rep = res.data || {};
    const s = rep.summary || {};
    $('reconcile-time').textContent = `生成于 ${rep.generated_at || ''}`;
    const card = (label, value, good) =>
      `<div class="recon-card ${good === true ? 'good' : good === false ? 'bad' : ''}">
         <div class="label">${label}</div><div class="value">${value}</div></div>`;
    summaryEl.innerHTML = [
      card('对账结论', rep.ok ? '一致 ✓' : '不一致 ✗', rep.ok),
      card('包记录行', s.package_rows ?? 0),
      card('存活包', s.live_packages ?? 0, true),
      card('删除墓碑', s.deleted_tombstones ?? 0),
      card('归属不一致', s.mismatch_packages ?? 0, (s.mismatch_packages || 0) === 0),
      card('唯一副本', s.unique_ownership_copy ? '是' : '否', s.unique_ownership_copy),
      card('压测观测数', s.loadgen_observations ?? 0),
      card('压测违规', s.loadgen_violations ?? 0, (s.loadgen_violations || 0) === 0),
      card('并发版本滞后', s.version_skew_packages ?? 0),
      card('活动节点非空子集', s.each_active_node_nonempty ? '满足' : '不满足', s.each_active_node_nonempty),
    ].join('') + `<div class="recon-card"><div class="label">各活动节点存活包</div>
      <div class="value" style="font-size:14px">${esc(JSON.stringify(s.active_node_live_counts || {}))}</div></div>`;

    const rows = rep.rows || [];
    $('recon-tbody').innerHTML = rows.map((r) => `
      <tr class="${r.consistent ? '' : 'row-bad'}">
        <td class="mono">${esc(r.package_id)}</td>
        <td class="mono">${r.shard}</td>
        <td><span style="color:${NODE_COLORS[r.expected_owner] || '#9aa7c7'}">●</span> ${esc(r.expected_owner)}</td>
        <td>${(r.holder_nodes || []).map((n) => `<span style="color:${NODE_COLORS[n] || '#9aa7c7'}">●</span>${esc(n)}`).join('<br>') || '—'}</td>
        <td>${r.loadgen_owner ? `<span style="color:${NODE_COLORS[r.loadgen_owner] || '#9aa7c7'}">●</span> ${esc(r.loadgen_owner)}<br><span class="sha-cell">v${r.loadgen_version ?? '?'}</span>` : '<span class="hint">无观测</span>'}</td>
        <td class="mono">v${r.version ?? '?'}</td>
        <td class="sha-cell" title="${esc(r.sha256 || '')}">${shortSha(r.sha256)}</td>
        <td><span class="status-tag ${r.status === 'live' ? 'status-live' : 'status-deleted'}">${r.status === 'live' ? '存活' : '已删'}</span></td>
        <td class="${r.consistent ? 'consistent-yes' : 'consistent-no'}">${r.consistent ? (r.version_skew ? '✓ 归属一致（版本随并发前进）' : '✓ 一致') : '✗ ' + esc((r.issues || []).join(','))}</td>
      </tr>`).join('') || `<tr><td colspan="9" style="text-align:center;color:var(--text-faint)">无数据</td></tr>`;
    if (!silent) toast(rep.ok ? '对账完成：副本归属与压测回执一致' : '对账发现不一致，见红色行', rep.ok ? 'ok' : 'err');
    if (rep.ok) setStepState('step-4-state', '对账一致 ✓', 'ok');
    return rep;
  } catch (e) {
    summaryEl.innerHTML = `<div class="recon-card bad"><div class="label">对账失败</div><div class="value" style="font-size:13px">${esc(String(e))}</div></div>`;
    toast(`对账异常：${e}`, 'err');
  }
}

function renderEvents(events) {
  const log = $('event-log');
  if (!events) return;
  log.innerHTML = events.map((e) => `
    <div class="event-line kind-${esc(e.kind)}">
      <span class="t">${fmtTime(e.at)}</span>
      <span class="k">${esc(e.kind)}</span>
      <span class="m">${esc(e.message)}${e.changed_shards != null ? `（${e.changed_shards} 分片）` : ''}${e.node ? ` [${esc(e.node)}]` : ''}</span>
    </div>`).join('');
}

async function refreshEvents() {
  const res = await api('/api/events?limit=80');
  if (res.ok) renderEvents(res.data.events || []);
}

async function refreshRing() {
  try {
    const res = await api('/api/ring');
    if (res.ok && res.data?.ok) renderRing(res.data);
    else { $('gw-pill').className = 'pill pill-bad'; $('gw-pill').textContent = '网关异常'; }
  } catch (_) {
    $('gw-pill').className = 'pill pill-bad';
    $('gw-pill').textContent = '网关不可达';
  }
}

async function refreshHealth() {
  try {
    const res = await api('/api/health');
    if (res.ok) {
      const p = $('gw-pill');
      p.className = 'pill pill-ok';
      p.innerHTML = `网关正常 · 纪元 ${res.data.epoch} · 成员 ${esc((res.data.members || []).join(','))}`;
    }
  } catch (_) { /* ring refresh handles it */ }
}

/* ------------------------------ FDT panel ------------------------------- */
let fdtPackages = [];
let fdtSelectedBlob = null;

function fdtShort(value, n = 24) {
  return value == null ? '-' : (String(value).length > n ? `${String(value).slice(0, n)}…` : String(value));
}

function renderFdtPackages() {
  const tbody = $('fdt-tbody');
  tbody.innerHTML = fdtPackages.map((p) => {
    const header = p.header || {};
    const valid = header.valid === true;
    const state = p.status === 'live' ? '存活' : '已删';
    return `<tr data-fdt-pid="${esc(p.package_id)}">
      <td class="mono">${esc(p.package_id)}</td>
      <td><span class="status-tag ${p.kind === 'dtb' ? 'status-live' : 'status-deleted'}">${esc(p.kind)}</span></td>
      <td>${state}</td>
      <td class="mono">v${p.version ?? '-'}</td>
      <td class="mono">${fmtBytes(p.size)}</td>
      <td class="${valid ? 'consistent-yes' : 'consistent-no'}">${p.status !== 'live' ? '—' : (valid ? '✓ 头通过' : '✗ ' + esc(header.code || '坏包'))}</td>
      <td><button class="btn btn-ghost btn-sm" data-fdt-detail="1">详情</button></td>
    </tr>`;
  }).join('') || `<tr><td colspan="7" style="text-align:center;color:var(--text-faint)">暂无 FDT 包；点击右上「载入示例包」</td></tr>`;
  tbody.querySelectorAll('tr[data-fdt-pid]').forEach((tr) => {
    tr.querySelector('[data-fdt-detail]').addEventListener('click', (e) => {
      e.stopPropagation();
      loadFdtDetail(tr.dataset.fdtPid);
    });
    tr.addEventListener('click', () => loadFdtDetail(tr.dataset.fdtPid));
  });
}

function renderFdtSelectors() {
  const baseSel = $('fdt-base-select');
  const ovSel = $('fdt-overlay-select');
  const live = fdtPackages.filter((p) => p.status === 'live');
  const bases = live.filter((p) => p.kind === 'dtb');
  const overlays = live.filter((p) => p.kind === 'dtbo');
  baseSel.innerHTML = bases.map((p) =>
    `<option value="${esc(p.package_id)}" data-version="${p.version}">${esc(p.package_id)} @ v${p.version}</option>`).join('')
    || `<option value="">（暂无存活 .dtb）</option>`;
  ovSel.innerHTML = overlays.map((p) =>
    `<option value="${esc(p.package_id)}">${esc(p.package_id)} @ v${p.version}</option>`).join('')
    || `<option value="">（暂无存活 .dtbo）</option>`;
}

function fdtTreeHtml(node, depth = 0) {
  const pad = '  '.repeat(depth);
  const props = (node.properties || []).map((p) => {
    const cls = p.name === 'phandle' || p.name === 'linux,phandle' ? 'phandle' : 'prop-val';
    return `${pad}  <span class="prop-name">${esc(p.name)}</span> = <span class="${cls}">${esc(p.display ?? p.value_hex)}</span> <span class="hint">[${p.length}B]</span>`;
  }).join('\n');
  const kids = (node.children || []).map((c) => fdtTreeHtml(c, depth + 1)).join('\n');
  return `${pad}<span class="node-name">${esc(node.name)}</span>\n${props}${kids ? '\n' + kids : ''}`;
}

async function loadFdtDetail(pid) {
  $('fdt-detail-title').textContent = pid;
  $('fdt-detail').textContent = '解析中…';
  try {
    const res = await api(`/api/fdt/packages/${encPid(pid)}`);
    const d = res.data || {};
    if (!res.ok) {
      $('fdt-detail').innerHTML = `<div class="fdt-reject">${esc(JSON.stringify(d, null, 2))}</div>`;
      return;
    }
    if (!d.parsed) {
      const rej = d.rejection || d.header || d;
      $('fdt-detail').innerHTML = `<div class="fdt-reject"><b>拒收：${esc(rej.code || rej.reason || 'INVALID')}</b>
        ${rej.offset != null ? ` @ 偏移 ${rej.offset}` : ''}<br>${esc(rej.message || d.reason || '')}</div>`;
      return;
    }
    const s = d.summary || {};
    const view = d.view || {};
    const reserve = (s.reserve || []).map(([a, sz]) =>
      `<span class="fdt-chip"><b>0x${Number(a).toString(16)}</b> + 0x${Number(sz).toString(16)}</span>`).join('') || '<span class="hint">（无保留内存）</span>';
    const symbols = Object.entries(s.symbols || {}).map(([k, v]) =>
      `<span class="fdt-chip"><b>${esc(k)}</b> → ${esc(v)}</span>`).join('') || '<span class="hint">（无符号表）</span>';
    $('fdt-detail').innerHTML = `
      <div class="fdt-symbols"><b>保留内存：</b>${reserve}</div>
      <div class="fdt-symbols"><b>符号：</b>${symbols}</div>
      <div class="hint">节点 ${s.node_count} · 属性 ${s.property_count} · 深度 ${s.max_depth} · 字符串表 ${s.string_table_bytes}B · 总长 ${s.source_size}B</div>
      <div class="fdt-tree">${fdtTreeHtml(view.tree || {name: '/', properties: [], children: []})}</div>`;
  } catch (e) {
    $('fdt-detail').textContent = `详情加载失败：${e}`;
  }
}

async function loadFdtRequests() {
  try {
    const res = await api('/api/fdt/requests?limit=40');
    const rows = res.data?.requests || [];
    $('fdt-requests-tbody').innerHTML = rows.map((r) => {
      const err = r.error || {};
      const params = r.params || {};
      const summary = params.op === 'fdt-build'
        ? `${params.base_package_id}@v${params.base_version} + ${(params.overlays || []).map((o) => o.package_id).join(', ')} → ${params.output_package_id}`
        : `${params.package_id || ''} expected=${params.expected_version}`;
      return `<tr class="${r.status === 'ok' ? '' : 'row-bad'}">
        <td class="mono">${esc(fdtShort(r.request_id, 22))}</td>
        <td>${r.status === 'ok' ? '✓ 通过' : '✗ 拒收'}</td>
        <td class="mono">${esc(err.code || err.reason || '-')}</td>
        <td class="mono">${err.offset != null ? err.offset : '-'}</td>
        <td class="sha-cell">${esc(summary)}</td>
        <td class="mono">${fmtTime(r.at)}</td>
      </tr>`;
    }).join('') || `<tr><td colspan="6" style="text-align:center;color:var(--text-faint)">暂无请求记录</td></tr>`;
  } catch (_) { /* keep */ }
}

async function loadFdt() {
  try {
    const res = await api('/api/fdt/packages');
    if (res.ok && res.data?.ok) {
      fdtPackages = res.data.packages || [];
      renderFdtPackages();
      renderFdtSelectors();
    }
  } catch (_) { /* keep */ }
  await loadFdtRequests();
}

async function onFdtFile(file) {
  if (!file) return;
  fdtSelectedBlob = new Uint8Array(await file.arrayBuffer());
  $('fdt-receipt').textContent = `已选择 ${file.name} · ${fmtBytes(file.size)}；点击「检疫并写入」。`;
}

async function doFdtPut() {
  if (!fdtSelectedBlob) return toast('请选择 .dtb/.dtbo 文件', 'err');
  const pid = $('fdt-pid').value.trim();
  if (!pid) return toast('请填写包 ID（以 .dtb 或 .dtbo 结尾）', 'err');
  const expected = parseInt($('fdt-expected').value || '0', 10);
  const reqId = $('fdt-reqid').value.trim() || uuid();
  const sha = await sha256Hex(fdtSelectedBlob.buffer);
  const headers = { 'X-Request-Id': reqId, 'X-Expected-Version': String(expected),
    'X-Sha256': sha, 'Content-Type': 'application/octet-stream' };
  try {
    const res = await api(`/api/packages/${encPid(pid)}`, {
      method: 'PUT', headers, body: fdtSelectedBlob });
    $('fdt-receipt').className = `receipt ${res.ok ? 'ok' : 'err'}`;
    $('fdt-receipt').textContent = `HTTP ${res.status}\n` + JSON.stringify(res.data, null, 2);
    if (res.ok && res.data?.ok) {
      toast(`检疫通过并写入 ${pid} → v${res.data.version}`, 'ok');
      $('fdt-reqid').value = uuid();
      $('fdt-expected').value = res.data.version;
      await loadFdt();
    } else {
      const err = res.data?.error || {};
      toast(`检疫拒收：${err.code || res.status}${err.offset != null ? ' @ ' + err.offset : ''}`, 'err');
      await loadFdtRequests();
    }
  } catch (e) {
    $('fdt-receipt').className = 'receipt err';
    $('fdt-receipt').textContent = String(e);
  }
}

async function doFdtBuild() {
  const base = $('fdt-base-select').value;
  if (!base) return toast('请选择存活 .dtb 基底', 'err');
  const baseVersion = parseInt($('fdt-base-version').value || '0', 10);
  const overlays = Array.from($('fdt-overlay-select').selectedOptions)
    .map((o) => o.value).filter(Boolean);
  if (!overlays.length) return toast('请选择至少一个 .dtbo 覆盖包', 'err');
  const outPid = $('fdt-out-pid').value.trim();
  const reqId = $('fdt-build-reqid').value.trim() || uuid();
  const payload = {
    request_id: reqId,
    base_package_id: base,
    base_version: baseVersion,
    overlays,
    output_expected_version: parseInt($('fdt-out-expected').value || '0', 10),
  };
  if (outPid) payload.output_package_id = outPid;
  try {
    const res = await api('/api/fdt/build', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    $('fdt-build-receipt').className = `receipt ${res.ok ? 'ok' : 'err'}`;
    $('fdt-build-receipt').textContent = `HTTP ${res.status}\n` + JSON.stringify(res.data, null, 2);
    if (res.ok) {
      toast(`建包成功：${res.data.package_id} v${res.data.version}`, 'ok');
      $('fdt-build-reqid').value = uuid();
      await loadFdt();
      loadFdtDetail(res.data.package_id);
    } else {
      const err = res.data?.error || {};
      toast(`建包被拒：${err.code || res.status}`, 'err');
      await loadFdtRequests();
    }
  } catch (e) {
    $('fdt-build-receipt').className = 'receipt err';
    $('fdt-build-receipt').textContent = String(e);
  }
}

async function seedFdtSamples() {
  try {
    const res = await api('/api/fdt/seed', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ request_id: `seed-${uuid()}` }),
    });
    const n = res.data?.installed?.length || 0;
    toast(res.ok ? `已载入 ${n} 个示例包` : '示例载入部分失败', res.ok ? 'ok' : 'warn');
    await loadFdt();
  } catch (e) { toast(`载入示例失败：${e}`, 'err'); }
}

function initFdt() {
  $('fdt-reqid').value = uuid();
  $('fdt-build-reqid').value = uuid();
  $('btn-fdt-refresh').addEventListener('click', loadFdt);
  $('btn-fdt-seed').addEventListener('click', seedFdtSamples);
  $('fdt-file').addEventListener('change', (e) => onFdtFile(e.target.files[0]));
  $('btn-fdt-put').addEventListener('click', doFdtPut);
  $('btn-fdt-build').addEventListener('click', doFdtBuild);
  $('fdt-base-select').addEventListener('change', () => {
    const opt = $('fdt-base-select').selectedOptions[0];
    if (opt?.dataset.version) $('fdt-base-version').value = opt.dataset.version;
    const pid = $('fdt-base-select').value;
    $('fdt-out-pid').value = '';
    $('fdt-out-expected').value = 0;
    if (pid) loadFdtDetail(pid);
  });
  $('fdt-overlay-select').addEventListener('dblclick', () => {});
  loadFdt();
}

/* ------------------------------ wiring ---------------------------------- */
function init() {
  $('f-reqid').value = uuid();
  $('clock');
  setInterval(() => { $('clock').textContent = new Date().toLocaleTimeString('zh-CN', { hour12: false }); }, 1000);

  $('btn-refresh-all').addEventListener('click', async () => {
    await Promise.all([refreshHealth(), refreshRing(), loadPackages(), refreshLoadStatus()]);
    toast('已刷新', 'ok');
  });
  $('btn-scale-out').addEventListener('click', (e) => runClusterAction('scale-out', 'node-3', e.currentTarget));
  $('btn-drain-node1').addEventListener('click', (e) => {
    if (window.confirm('确认摘流下线 node-1？将把 node-1 的全部分片迁移到 node-2/node-3 并清空其副本。')) {
      runClusterAction('drain', 'node-1', e.currentTarget);
    }
  });
  $('btn-final-verify').addEventListener('click', async () => {
    await loadSelfCheck();
  });
  $('btn-pkg-refresh').addEventListener('click', loadPackages);
  $('pkg-filter').addEventListener('input', () => { /* debounce-ish */ clearTimeout(init._ft); init._ft = setTimeout(loadPackages, 350); });
  $('pkg-status-filter').addEventListener('change', loadPackages);
  $('f-file').addEventListener('change', (e) => onFileChosen(e.target.files[0]));
  $('btn-sample-payload').addEventListener('click', makeSamplePayload);
  $('btn-put').addEventListener('click', doPut);
  $('btn-delete').addEventListener('click', () => doDelete());
  $('btn-replay-last').addEventListener('click', replayLast);
  $('btn-fill-version').addEventListener('click', fillCurrentVersion);
  $('btn-clear-form').addEventListener('click', () => {
    $('f-pid').value = ''; $('f-expected').value = '0'; $('f-reqid').value = uuid();
    $('f-file').value = ''; selectedBytes = null; selectedSha = null;
    $('digest-box').textContent = '未选择文件';
    setReceipt('回执将显示在这里。', '');
  });
  $('btn-load-refresh').addEventListener('click', refreshLoadStatus);
  $('btn-load-receipts').addEventListener('click', loadReceipts);
  $('btn-load-verify').addEventListener('click', loadSelfCheck);
  $('btn-reconcile').addEventListener('click', () => runReconcile(false));
  $('btn-events-refresh').addEventListener('click', refreshEvents);

  // periodic refresh
  setInterval(() => { if ($('auto-refresh').checked) { refreshRing(); refreshLoadStatus(); } }, 4000);
  setInterval(() => { if ($('auto-refresh').checked) loadPackages(); }, 7000);

  // initial load
  refreshHealth();
  refreshRing();
  loadPackages();
  refreshLoadStatus();
  initFdt();
}

document.addEventListener('DOMContentLoaded', init);
