/* 共享组件：面板、按钮、表单、状态、终端输出、弹层、文件选择、设备清单 */

import { api, h, clear, mount, fmt, store, statusTone, escapeHtml, reportUrl } from './core.js';
import { icon } from './icons.js';

/* ── 面板 ───────────────────────────────────────────────────────── */
export function panel({ title, sub, actions, body, cls = '', tight = false, headExtra } = {}) {
  const bodyEl = h('div', { class: `panel-body${tight ? ' tight' : ''}` }, body);
  const head = title
    ? h('div', { class: 'panel-head' },
        h('h3', null, title),
        sub ? h('span', { class: 'sub' }, sub) : null,
        h('span', { class: 'spacer' }),
        headExtra || null,
        actions ? h('div', { class: 'row tight' }, actions) : null)
    : null;
  const el = h('section', { class: `panel ${cls}` }, head, bodyEl);
  return { el, body: bodyEl, head };
}

/* ── 按钮 ───────────────────────────────────────────────────────── */
export function btn({ label, iconName, variant = '', size = '', onClick, disabled, title, type = 'button', block } = {}) {
  const cls = ['btn', variant, size, block ? 'block' : ''].filter(Boolean).join(' ');
  const el = h('button', { class: cls, type, disabled, title, onClick },
    iconName ? icon(iconName) : null, label ? h('span', null, label) : null);
  return el;
}

/* ── 表单 ───────────────────────────────────────────────────────── */
export function field({ label, hint, required, control, span }) {
  return h('label', { class: `field${span ? ' span-2' : ''}` },
    label ? h('span', { class: 'field-label' }, label, required ? h('span', { class: 'req' }, '*') : null) : null,
    control,
    hint ? h('span', { class: 'field-hint' }, hint) : null);
}

export function input({ value = '', placeholder = '', mono = false, type = 'text', onInput, onEnter, ...rest } = {}) {
  const el = h('input', {
    class: `input${mono ? ' mono' : ''}`, type, value, placeholder, ...rest,
    onInput: onInput ? (e) => onInput(e.target.value, e) : null,
  });
  if (onEnter) {
    el.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        onEnter(el.value, e);
      }
    });
  }
  return el;
}

export function select({ options = [], value, onChange, ...rest } = {}) {
  const el = h('select', { class: 'select', ...rest },
    options.map((o) => h('option', { value: o.value, selected: String(o.value) === String(value) }, o.label)));
  if (onChange) el.addEventListener('change', () => onChange(el.value));
  return el;
}

export function textarea({ value = '', placeholder = '', mono = true, rows = 6, onInput, ...rest } = {}) {
  const el = h('textarea', { class: `textarea${mono ? ' mono' : ''}`, placeholder, rows, ...rest });
  el.value = value;
  if (onInput) el.addEventListener('input', () => onInput(el.value));
  return el;
}

export function switchBox({ label, hint, checked = false, onChange } = {}) {
  const el = h('button', { class: 'switch', type: 'button', role: 'switch', 'aria-checked': String(!!checked) },
    h('span', { class: 'track' }), h('span', null, label), hint ? h('small', null, hint) : null);
  let state = !!checked;
  const set = (v) => {
    state = !!v;
    el.setAttribute('aria-checked', String(state));
  };
  el.addEventListener('click', () => {
    set(!state);
    onChange?.(state);
  });
  return { el, get: () => state, set };
}

export function checkBox({ label, checked = false, onChange } = {}) {
  const box = h('span', { class: 'box' }, icon('check'));
  const el = h('button', { class: 'check', type: 'button', role: 'checkbox', 'aria-checked': String(!!checked) },
    box, h('span', null, label));
  let state = !!checked;
  const set = (v) => {
    state = !!v;
    el.setAttribute('aria-checked', String(state));
  };
  el.addEventListener('click', () => {
    set(!state);
    onChange?.(state);
  });
  return { el, get: () => state, set };
}

export function segmented({ options = [], value, onChange } = {}) {
  const buttons = options.map((o) =>
    h('button', { type: 'button', class: String(o.value) === String(value) ? 'on' : '', 'data-v': o.value }, o.label));
  const el = h('div', { class: 'seg', role: 'tablist' }, buttons);
  let current = value;
  const set = (v) => {
    current = v;
    for (const b of buttons) b.classList.toggle('on', b.dataset.v === String(v));
  };
  for (const b of buttons) {
    b.addEventListener('click', () => {
      set(b.dataset.v);
      onChange?.(b.dataset.v);
    });
  }
  return { el, get: () => current, set };
}

/* ── 状态 ───────────────────────────────────────────────────────── */
export function pill(text, tone = 'idle') {
  return h('span', { class: `pill ${tone}` }, h('span', { class: 'dot' }), text);
}

export function statusPill(status, label) {
  return pill(label || statusText(status), statusTone(status));
}

export function statusText(status) {
  const s = String(status || '').toLowerCase();
  return {
    ok: '正常', warning: '有告警', failed: '失败', unreachable: '不可达',
    running: '运行中', queued: '排队中', skipped: '跳过', starting: '启动中',
    done: '完成', stopped: '已停止',
  }[s] || status;
}

export function badge(text, tone = '') {
  return h('span', { class: `badge ${tone}` }, text);
}

export function tag(text) {
  return h('span', { class: 'tag' }, text);
}

export function bar() {
  const fill = h('i');
  const el = h('div', { class: 'bar' }, fill);
  return {
    el,
    set(value, total) {
      const pct = total ? Math.min(100, (value / total) * 100) : 0;
      fill.style.width = `${pct}%`;
    },
    running(on) {
      el.classList.toggle('run', !!on);
    },
  };
}

export function progressRow({ label = '', value = 0, total = 0 } = {}) {
  const b = bar();
  const left = h('span', null, label);
  const right = h('span', { class: 'num' }, total ? `${value} / ${total}` : '');
  const el = h('div', { class: 'progress-row' }, h('div', { class: 'meta' }, left, right), b.el);
  b.set(value, total);
  return {
    el,
    set(v, t, text) {
      b.set(v, t);
      right.textContent = t ? `${v} / ${t}` : '';
      if (text !== undefined) left.textContent = text;
    },
    running(on) {
      b.running(on);
    },
  };
}

export function ringGauge(size = 56, stroke = 5) {
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('width', size);
  svg.setAttribute('height', size);
  svg.innerHTML = `
    <circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="rgba(148,179,219,.14)" stroke-width="${stroke}"/>
    <circle class="arc" cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="#5eead4" stroke-width="${stroke}"
      stroke-linecap="round" stroke-dasharray="${c}" stroke-dashoffset="${c}"/>`;
  const arc = svg.querySelector('.arc');
  const val = h('span', { class: 'val' }, '0%');
  const el = h('div', { class: 'ring-gauge', style: { width: `${size}px`, height: `${size}px` } }, svg, val);
  return {
    el,
    set(pct) {
      const p = Math.max(0, Math.min(100, pct));
      arc.setAttribute('stroke-dashoffset', String(c * (1 - p / 100)));
      val.textContent = `${Math.round(p)}%`;
    },
  };
}

export function empty({ iconName = 'info', title, hint, action } = {}) {
  return h('div', { class: 'empty' },
    h('div', { class: 'ico' }, icon(iconName)),
    title ? h('h4', null, title) : null,
    hint ? h('p', null, hint) : null,
    action || null);
}

export function kv(pairs) {
  const dl = h('dl', { class: 'kv' });
  for (const [k, v] of pairs) {
    if (v === undefined || v === null || v === '') continue;
    dl.append(h('dt', null, k), h('dd', null, v));
  }
  return dl;
}

export function listItem({ iconName = 'file', name, meta, right, onClick }) {
  return h('div', { class: 'list-item', onClick, style: onClick ? { cursor: 'pointer' } : null },
    h('div', { class: 'ico' }, icon(iconName)),
    h('div', { class: 'main' },
      h('div', { class: 'name', title: name }, name),
      meta ? h('div', { class: 'meta' }, meta) : null),
    right || null);
}

/* ── 终端输出 ───────────────────────────────────────────────────── */
export function term(text, { flagged = [], cls = '' } = {}) {
  const pre = h('pre', { class: `term ${cls}` });
  const map = new Map();
  for (const [line, sev] of flagged) map.set(String(line).trim(), sev);
  const lines = String(text ?? '').split('\n');
  lines.forEach((line, i) => {
    const sev = map.get(line.trim());
    pre.append(sev ? h('span', { class: `hl-${sev}` }, line) : document.createTextNode(line));
    if (i < lines.length - 1) pre.append('\n');
  });
  return pre;
}

export function alertLine(a) {
  const crit = String(a.severity || '').toLowerCase() === 'critical';
  return h('div', { class: `alert-line${crit ? ' critical' : ''}` },
    icon(crit ? 'alert' : 'zap', 14),
    h('span', null,
      h('b', null, a.metric || '异常'),
      ` ${a.value}${a.unit || ''}（阈值 ${a.threshold}${a.unit || ''}）— ${a.desc || ''}`));
}

export function sectionCard({ index, title, cmd, text, alerts = [], flagged = [], open = false, right } = {}) {
  const chev = icon('chevron');
  chev.classList.add('chev');
  const card = h('div', { class: `section-card${open ? ' open' : ''}` },
    h('div', { class: 'section-head', onClick: () => card.classList.toggle('open') },
      h('span', { class: 'idx' }, String(index ?? '·')),
      h('span', { class: 'title' }, title),
      cmd ? h('span', { class: 'cmdline' }, cmd) : h('span', { class: 'cmdline' }),
      right || null,
      chev),
    h('div', { class: 'section-body' }, alerts.map(alertLine), term(text, { flagged })));
  return card;
}

/* ── 提示条 ─────────────────────────────────────────────────────── */
export function toast(message, level = 'info', ms = 3800) {
  const host = document.getElementById('toasts');
  if (!host) return;
  const iconName = { ok: 'check', warn: 'alert', bad: 'alert', info: 'info' }[level] || 'info';
  const el = h('div', { class: `toast ${level}` }, icon(iconName, 16), h('span', null, message));
  host.append(el);
  setTimeout(() => {
    el.classList.add('out');
    setTimeout(() => el.remove(), 260);
  }, ms);
}

/* ── 弹层 ───────────────────────────────────────────────────────── */
export function modal({ title, body, actions = [], wide = false, onClose } = {}) {
  const close = () => {
    document.removeEventListener('keydown', onKey);
    backdrop.remove();
    onClose?.();
  };
  const onKey = (e) => {
    if (e.key === 'Escape') close();
  };
  const card = h('div', { class: `modal${wide ? ' wide' : ''}`, role: 'dialog', 'aria-modal': 'true' },
    h('div', { class: 'modal-head' },
      h('h3', null, title),
      h('span', { class: 'spacer', style: { marginLeft: 'auto' } }),
      btn({ iconName: 'x', variant: 'ghost', size: 'sm', onClick: close, title: '关闭' })),
    h('div', { class: 'modal-body' }, body),
    actions.length ? h('div', { class: 'modal-foot' }, actions) : null);
  const backdrop = h('div', { class: 'modal-backdrop', onClick: (e) => { if (e.target === backdrop) close(); } }, card);
  document.body.append(backdrop);
  document.addEventListener('keydown', onKey);
  return { el: card, close };
}

export function confirmDialog({ title = '确认', message, ok = '确定', cancel = '取消', danger = false } = {}) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => {
      if (done) return;
      done = true;
      resolve(v);
    };
    const m = modal({
      title,
      body: h('div', { class: 'dim', style: { whiteSpace: 'pre-wrap' } }, message),
      actions: [
        btn({ label: cancel, variant: 'ghost', onClick: () => { finish(false); m.close(); } }),
        btn({ label: ok, variant: danger ? 'danger' : 'primary', onClick: () => { finish(true); m.close(); } }),
      ],
      onClose: () => finish(false),
    });
  });
}

/* ── 设备清单（批量巡检 / 备份 / 测试 / 环路共用）─────────────────────
   清单由服务端解析（txt / xlsx，坏行忽略并回报数量），
   前端只提交清单路径；设备条目不在浏览器里回显（契约 §3.1 / 交接书 §2.3）。 */
export function devicePathSource({
  onChange,
  hint = '设备清单路径（txt / xlsx）：由服务端解析，坏行自动忽略并回报数量',
} = {}) {
  const pathBox = input({
    value: '',
    mono: true,
    placeholder: '例如 devices.txt 或 devices.xlsx 的完整路径',
    onInput: (v) => onChange?.(v),
    onEnter: (v) => onChange?.(v),
  });
  const el = h('div', { class: 'col' },
    h('div', { class: 'row' },
      h('div', { style: { flex: '1 1 280px', minWidth: '0' } }, pathBox)),
    h('div', { class: 'row', style: { justifyContent: 'space-between' } },
      h('span', { class: 'field-hint' }, hint)));
  return {
    el,
    get path() { return pathBox.value.trim(); },
    params() {
      const path = pathBox.value.trim();
      return path ? { devices: { path } } : {};
    },
  };
}

/* ── 其它 ───────────────────────────────────────────────────────── */
export function copyText(text) {
  navigator.clipboard?.writeText(text).then(
    () => toast('已复制到剪贴板', 'ok'),
    () => toast('复制失败', 'bad'));
}

/* 报告：文件名一律来自服务端，前端不拼路径（契约 §2.2） */
export function downloadReport(name) {
  const a = document.createElement('a');
  a.href = reportUrl(name);
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  toast(`正在下载 ${name}`, 'info', 1800);
}

/* 预览文本类报告（html / csv）；xlsx 等二进制走下载 */
export function viewTextFile({ name, title }) {
  fetch(reportUrl(name), { credentials: 'same-origin' })
    .then(async (res) => {
      if (!res.ok) throw new Error(`读取报告失败（HTTP ${res.status}）`);
      const text = await res.text();
      const m = modal({
        title: title || name,
        wide: true,
        body: term(text, { cls: 'max-h-520' }),
        actions: [btn({ label: '关闭', variant: 'ghost', onClick: () => m.close() })],
      });
    })
    .catch((err) => toast(err.message, 'bad'));
}

export { fmt, escapeHtml };
