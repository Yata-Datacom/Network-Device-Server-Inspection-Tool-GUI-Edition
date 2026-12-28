/* 应用外壳：导航、顶栏、状态栏、路由、命令面板、令牌门 */

import { api, h, mount, clear, store, jobRegistry, fmt, signIn, signOut, onUnauthorized } from './core.js';
import { icon, brandMark } from './icons.js';
import { btn, toast } from './ui.js';

import * as dashboard from './views/dashboard.js';
import * as single from './views/single.js';
import * as batch from './views/batch.js';
import * as backup from './views/backup.js';
import * as testing from './views/testing.js';
import * as traffic from './views/traffic.js';
import * as security from './views/security.js';
import * as probes from './views/probes.js';
import * as ring from './views/ring.js';
import * as profiles from './views/profiles.js';

const NAV = [
  { key: 'dashboard', label: '总览', icon: 'overview', group: '指挥舱', title: '总览', sub: '设备、报告与快速入口' },
  { key: 'single', label: '单机巡检', icon: 'single', group: '巡检', title: '单机巡检', sub: '连接单台设备，执行可编辑命令集' },
  { key: 'batch', label: '批量巡检', icon: 'batch', group: '巡检', title: '批量巡检', sub: '并行巡检多台设备，异常自动标红' },
  { key: 'backup', label: '配置备份', icon: 'backup', group: '巡检', title: '配置备份', sub: '批量备份 running-config / current-configuration' },
  { key: 'testing', label: '测试中心', icon: 'testing', group: '诊断', title: '测试中心', sub: '连通性测试 · 配置基线' },
  { key: 'traffic', label: '流量测试', icon: 'traffic', group: '诊断', title: '流量测试', sub: 'UDP / TCP / TCP-SYN / ICMP 压测与接收端' },
  { key: 'security', label: '安全核查', icon: 'security', group: '诊断', title: '安全核查', sub: '只读核查 DHCP Snooping / DAI / DNS / 隔离 / 端口安全' },
  { key: 'probes', label: '主动探测', icon: 'probes', group: '诊断', title: '主动探测', sub: 'ICMP / DNS / DHCP / ARP / VLAN 故障定位' },
  { key: 'ring', label: '环路告警', icon: 'ring', group: '诊断', title: '环路告警', sub: '两轮采样差分 · 故障视图 · 光衰 / 温度 / 电源' },
  { key: 'profiles', label: '连接档案', icon: 'profiles', group: '配置', title: '连接档案', sub: '常用连接、命令预设与凭据' },
];

const VIEWS = { dashboard, single, batch, backup, testing, traffic, security, probes, ring, profiles };

const els = {
  rail: document.getElementById('rail'),
  topbar: document.getElementById('topbar'),
  stage: document.getElementById('stage'),
  statusbar: document.getElementById('statusbar'),
};

let current = null;
let leaveHandlers = [];
let statusText = '就绪 · 选择工作区开始';
let calm = localStorage.getItem('studio-calm') === 'true';
if (calm) document.body.dataset.calm = 'true';

/* ── 路由 ───────────────────────────────────────────────────────── */
export function navigate(key, opts = {}) {
  const item = NAV.find((n) => n.key === key);
  if (!item) return;
  if (current === key && !opts.force) {
    els.stage.focus();
    return;
  }
  for (const fn of leaveHandlers.splice(0)) {
    try { fn(); } catch { /* 忽略清理异常 */ }
  }
  current = key;
  location.hash = key;
  renderRail();
  renderTopbar();

  const inner = h('div', { class: 'stage-inner view-enter' });
  mount(els.stage, inner);
  els.stage.scrollTop = 0;

  const ctx = {
    navigate,
    toast,
    store,
    api,
    onLeave(fn) { leaveHandlers.push(fn); },
    setStatus(text) { setStatus(text); },
    refresh: async () => { await store.refresh(); },
  };
  try {
    const result = VIEWS[key].render(inner, ctx);
    if (result && typeof result.catch === 'function') {
      result.catch((err) => {
        console.error(err);
        mount(inner, h('div', { class: 'panel' },
          h('div', { class: 'panel-body' },
            h('div', { class: 'alert-line critical' }, icon('alert', 14), h('span', null, `页面加载失败：${err.message}`)))));
      });
    }
  } catch (err) {
    console.error(err);
    mount(inner, h('div', { class: 'panel' },
      h('div', { class: 'panel-body' },
        h('div', { class: 'alert-line critical' }, icon('alert', 14), h('span', null, `页面加载失败：${err.message}`)))));
  }
}

function setStatus(text) {
  statusText = text;
  renderStatusbar();
}

/* ── 左侧导航 ───────────────────────────────────────────────────── */
function renderRail() {
  const nodes = [
    h('div', { class: 'brand', title: 'NET INSPECT' }, brandMark()),
    h('div', { class: 'brand-name' }, 'NET INSPECT'),
  ];
  let group = '';
  for (const item of NAV) {
    if (item.group !== group) {
      group = item.group;
      nodes.push(h('div', { class: 'rail-group' }, group));
    }
    nodes.push(h('button', {
      class: `nav-item${item.key === current ? ' active' : ''}`,
      type: 'button',
      title: `${item.title} — ${item.sub}`,
      'aria-current': item.key === current ? 'page' : null,
      onClick: () => navigate(item.key),
    }, icon(item.icon), h('span', null, item.label)));
  }
  nodes.push(h('div', { class: 'rail-foot' }, `v${store.meta?.studio_version || '0'}`));
  mount(els.rail, nodes);
}

/* ── 顶栏 ───────────────────────────────────────────────────────── */
/* 每个工作区的拉丁铭文，像教堂里的题铭 */
const LATIN = {
  dashboard: 'COMMAND DECK',
  single: 'SOLITARY DESK',
  batch: 'CONCLAVE',
  backup: 'CONFIG ARCHIVE',
  testing: 'TEST CHAPEL',
  traffic: 'TIDE OF PACKETS',
  security: 'VIGIL',
  probes: 'LANTERN PROBES',
  ring: 'LOOP ORACLE',
  profiles: 'RELIQUARY',
};

function renderTopbar() {
  const item = NAV.find((n) => n.key === current) || NAV[0];
  document.body.dataset.view = item.key;
  const counts = store.state?.counts || {};
  const running = jobRegistry.running();
  const chips = [
    h('span', { class: 'chip', title: '连接档案' }, '档案', h('b', null, String(counts.profiles ?? 0))),
    h('span', { class: 'chip', title: '报告目录' }, '报告', h('b', null, String(counts.reports ?? 0))),
    h('span', { class: 'chip', title: '命令预设' }, '预设', h('b', null, String(counts.presets ?? 0))),
    h('button', {
      class: `chip chip-btn${calm ? ' on' : ''}`,
      type: 'button',
      title: '柔光模式：收敛背景与发光，长时间盯屏更舒适',
      onClick: toggleCalm,
    }, icon(calm ? 'moon' : 'sun', 14), calm ? '柔光已开' : '柔光'),
  ];
  if (running.length) {
    chips.push(h('button', {
      class: 'chip chip-btn live',
      type: 'button',
      title: '停止全部运行中的任务',
      onClick: () => jobRegistry.stopAll(),
    }, icon('stop', 13), `停止全部（${running.length}）`));
  }
  mount(els.topbar,
    h('div', { class: 'crumb' },
      h('span', { class: 'crumb-eyebrow' }, item.group, ' · ', LATIN[item.key] || ''),
      h('span', { class: 'crumb-title' }, item.title, h('small', null, item.sub))),
    h('div', { class: 'cmd', onClick: openPalette, role: 'button', tabindex: '0' },
      icon('search'), h('span', null, '搜索工作区或命令'), h('kbd', null, 'Ctrl K')),
    h('div', { class: 'top-chips' }, chips));
}

function toggleCalm() {
  const next = document.body.dataset.calm !== 'true';
  calm = next;
  document.body.dataset.calm = next ? 'true' : 'false';
  localStorage.setItem('studio-calm', String(next));
  renderTopbar();
  toast(next ? '柔光模式已开启' : '柔光模式已关闭', 'info', 1800);
}

/* ── 状态栏 ─────────────────────────────────────────────────────── */
function renderStatusbar() {
  const running = jobRegistry.running();
  const left = running.length
    ? [h('span', { class: 'dot-live' }), h('span', { class: 'status-text' },
        `${running.length} 个任务运行中 · ${running.map((j) => j.title).join('、')}`)]
    : [icon('check', 13), h('span', { class: 'status-text' }, statusText)];
  mount(els.statusbar,
    h('div', { class: 'status-left' }, left),
    h('div', { class: 'status-right' },
      h('span', null, h('kbd', null, 'Ctrl K'), ' 命令面板'),
      h('span', null, h('kbd', null, 'Ctrl 1–9'), ' 切换工作区'),
      running.length
        ? h('button', { class: 'chip chip-btn live', type: 'button', onClick: () => jobRegistry.stopAll() },
            icon('stop', 12), '停止全部')
        : null,
      h('span', { class: 'muted' }, `netinspectd ${store.meta?.engine_version || ''}`)));
}

jobRegistry.subscribe(() => {
  renderTopbar();
  renderStatusbar();
});

/* ── 命令面板 ───────────────────────────────────────────────────── */
function paletteItems() {
  const items = NAV.map((n, i) => ({
    group: '工作区',
    label: `${n.title} — ${n.sub}`,
    icon: n.icon,
    hint: i < 9 ? `Ctrl ${i + 1}` : 'Ctrl 0',
    run: () => navigate(n.key),
  }));
  items.push(
    { group: '操作', label: '停止全部运行中的任务', icon: 'stop', run: () => jobRegistry.stopAll() },
    { group: '操作', label: '切换柔光模式', icon: 'moon', run: toggleCalm },
    { group: '操作', label: '刷新状态', icon: 'refresh', run: () => store.refresh() },
    { group: '操作', label: '退出登录（清除会话）', icon: 'x', run: async () => { await signOut(); location.reload(); } },
  );
  return items;
}

function openPalette() {
  if (document.querySelector('.palette-backdrop')) return;
  const items = paletteItems();
  let filtered = items;
  let index = 0;
  const listEl = h('div', { class: 'palette-list' });
  const inputEl = h('input', { placeholder: '输入工作区或命令名称…', autocomplete: 'off' });

  const render = () => {
    clear(listEl);
    if (!filtered.length) {
      listEl.append(h('div', { class: 'palette-empty' }, '没有匹配的结果'));
      return;
    }
    let group = '';
    filtered.forEach((it, i) => {
      if (it.group !== group) {
        group = it.group;
        listEl.append(h('div', { class: 'palette-group' }, group));
      }
      listEl.append(h('button', {
        class: `palette-item${i === index ? ' on' : ''}`,
        type: 'button',
        onClick: () => { close(); it.run(); },
        onMouseenter: () => { index = i; mark(); },
      }, icon(it.icon), h('span', null, it.label), it.hint ? h('span', { class: 'k' }, it.hint) : null));
    });
  };
  const mark = () => {
    [...listEl.querySelectorAll('.palette-item')].forEach((el, i) => el.classList.toggle('on', i === index));
  };
  const filter = (q) => {
    const text = q.trim().toLowerCase();
    filtered = text ? items.filter((it) => it.label.toLowerCase().includes(text) || it.group.includes(text)) : items;
    index = 0;
    render();
  };

  const onKey = (e) => {
    if (e.key === 'Escape') { e.preventDefault(); close(); return; }
    if (e.key === 'ArrowDown') { e.preventDefault(); index = Math.min(filtered.length - 1, index + 1); mark(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); index = Math.max(0, index - 1); mark(); }
    else if (e.key === 'Enter') {
      e.preventDefault();
      const it = filtered[index];
      if (it) { close(); it.run(); }
    }
  };
  const backdrop = h('div', { class: 'palette-backdrop', onClick: (e) => { if (e.target === backdrop) close(); } },
    h('div', { class: 'palette' },
      h('div', { class: 'palette-input' }, icon('search'), inputEl),
      listEl));
  function close() {
    document.removeEventListener('keydown', onKey, true);
    backdrop.remove();
  }
  inputEl.addEventListener('input', () => filter(inputEl.value));
  document.addEventListener('keydown', onKey, true);
  document.body.append(backdrop);
  render();
  inputEl.focus();
}

/* ── 令牌门（契约 §8：令牌只用来换 cookie，不进存储、不进 URL） ── */
let gateOpen = false;

function showGate(message = '') {
  if (gateOpen) return;
  gateOpen = true;
  const inputEl = h('input', {
    type: 'password',
    class: 'input mono',
    placeholder: 'netinspectd 访问令牌',
    autocomplete: 'off',
  });
  const hint = h('div', { class: 'field-hint' },
    message || '令牌由 netinspectd 启动时打印（或写入 token 文件）。输入后换取 HttpOnly 会话 cookie，令牌不会留在浏览器里。');
  const submit = async () => {
    const token = inputEl.value.trim();
    if (!token) return;
    try {
      await signIn(token);
      inputEl.value = '';
      gateOpen = false;
      backdrop.remove();
      await boot();
    } catch (err) {
      hint.textContent = `${err.message}。请重新输入令牌。`;
      inputEl.value = '';
      inputEl.focus();
    }
  };
  inputEl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); submit(); }
  });
  const backdrop = h('div', { class: 'modal-backdrop', onClick: (e) => { if (e.target === backdrop) backdrop.remove(); } },
    h('div', { class: 'modal', style: { width: 'min(460px, 100%)' } },
      h('div', { class: 'modal-head' },
        h('h3', null, '访问令牌'),
        h('span', { class: 'spacer', style: { marginLeft: 'auto' } }),
        btn({ iconName: 'x', variant: 'ghost', size: 'sm', onClick: () => { gateOpen = false; backdrop.remove(); }, title: '关闭' })),
      h('div', { class: 'modal-body' },
        h('div', { class: 'field' },
          h('span', { class: 'field-label' }, 'netinspectd token'),
          inputEl,
          hint)),
      h('div', { class: 'modal-foot' },
        btn({ label: '进入工作台', variant: 'primary', onClick: submit }))));
  document.body.append(backdrop);
  inputEl.focus();
}

onUnauthorized(() => showGate('会话已失效，请重新输入访问令牌。'));

/* ── 快捷键 ─────────────────────────────────────────────────────── */
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    openPalette();
    return;
  }
  if ((e.ctrlKey || e.metaKey) && /^[0-9]$/.test(e.key)) {
    const idx = e.key === '0' ? 9 : Number(e.key) - 1;
    if (NAV[idx]) {
      e.preventDefault();
      navigate(NAV[idx].key);
    }
  }
});

window.addEventListener('hashchange', () => {
  const key = location.hash.replace('#', '');
  if (key && key !== current && VIEWS[key]) navigate(key);
});

store.subscribe(() => {
  renderTopbar();
  renderStatusbar();
});

/* ── 启动 ───────────────────────────────────────────────────────── */
async function boot() {
  renderRail();
  renderTopbar();
  renderStatusbar();
  try {
    await store.load();
  } catch (err) {
    if (String(err.message).includes('令牌')) {
      showGate();
      return;
    }
    mount(els.stage, h('div', { class: 'stage-inner' },
      h('div', { class: 'panel' },
        h('div', { class: 'panel-body' },
          h('div', { class: 'empty' },
            h('div', { class: 'ico' }, icon('alert')),
            h('h4', null, '无法连接本地服务'),
            h('p', null, `${err.message}。请确认 netinspectd 正在运行，并从它给出的地址打开本页面。`))))));
    return;
  }
  renderRail();
  renderTopbar();
  renderStatusbar();
  const key = location.hash.replace('#', '');
  navigate(VIEWS[key] ? key : 'dashboard');
}

boot();
