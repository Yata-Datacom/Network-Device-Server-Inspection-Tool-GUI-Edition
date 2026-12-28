/* 安全核查：只读查询设备配置，给出合规结论与修复建议（netinspectd security_check） */

import { h, mount, clear, store, JobRun } from '../core.js';
import { icon } from '../icons.js';
import {
  panel, btn, field, input, select, checkBox, statusPill, badge, progressRow, empty, toast, term,
} from '../ui.js';

/* 核查项 = v5 SECURITY_ORDER（服务端按此顺序遍历；未知项会被服务端拒绝） */
const ITEMS = [
  { key: 'dhcp_snooping', label: 'DHCP Snooping（防私接路由器抢答）' },
  { key: 'dai', label: 'DAI ARP 攻击防护（防 ARP 欺骗）' },
  { key: 'dns', label: 'DNS 防重定向（DHCP 池 DNS 下发）' },
  { key: 'vlan_isolate', label: '跨 VLAN 访问控制（端口隔离 / ACL）' },
  { key: 'port_security', label: '端口安全（MAC 学习限制）' },
];

export async function render(root, ctx) {
  const state = { job: null, disposed: false, checks: new Map(), devices: new Map() };
  ctx.onLeave(() => { state.disposed = true; });

  const profiles = store.state?.profiles || [];
  const devtypes = (store.meta?.devtypes || []).filter((d) => d.key !== 'linux');

  const profileSel = select({
    options: [{ value: '', label: '手动填写' }, ...profiles.map((p) => ({ value: p.name, label: `${p.name} · ${p.host}` }))],
    value: '',
    onChange: (name) => {
      const p = profiles.find((x) => x.name === name);
      if (!p) return;
      hostBox.value = p.host;
      portBox.value = String(p.port || 22);
      userBox.value = p.user;
      pwdBox.value = '';
      pwdBox.placeholder = '档案不回显口令，请手动填写';
      devSel.value = p.devtype === 'linux' ? 'huawei' : p.devtype;
    },
  });
  const hostBox = input({ placeholder: '192.168.1.1', mono: true });
  const portBox = input({ value: '22', mono: true });
  const userBox = input({ placeholder: 'admin' });
  const pwdBox = input({ type: 'password', placeholder: '设备登录口令' });
  const devSel = select({ options: devtypes.map((d) => ({ value: d.key, label: d.zh })), value: 'huawei' });

  const checkGrid = h('div', { class: 'grid grid-2' });
  for (const item of ITEMS) {
    const cb = checkBox({ label: item.label, checked: true });
    state.checks.set(item.key, cb);
    checkGrid.append(cb.el);
  }

  const startBtn = btn({ label: '开始核查', iconName: 'play', variant: 'primary', onClick: start });
  const stopBtn = btn({ label: '停止', iconName: 'stop', variant: 'danger', disabled: true, onClick: () => state.job?.stop() });
  const progress = progressRow({ label: '待命', value: 0, total: 0 });
  const statusEl = h('span', { class: 'dim truncate' }, '只读查询，不发起任何攻击');
  const statsEl = h('div', { class: 'stat-row' });
  const devicesEl = h('div', { class: 'list scroll-y max-h-220' });
  const resultsEl = h('div', { class: 'col', style: { gap: '10px' } });
  const logEl = h('div', { class: 'col', style: { gap: '2px' } });

  const formPanel = panel({
    title: '核查对象',
    sub: '只读查询设备配置 · 服务端逐台下发 display/show 查询',
    body: h('div', { class: 'col', style: { gap: '14px' } },
      h('div', { class: 'form-grid' },
        field({ label: '连接档案', control: profileSel, span: true, hint: '档案只提供主机/端口/用户名，口令不回显' }),
        field({ label: 'IP 地址', required: true, control: hostBox }),
        field({ label: '端口', control: portBox }),
        field({ label: '用户名', required: true, control: userBox }),
        field({ label: '密码', required: true, control: pwdBox }),
        field({ label: '设备类型', control: devSel, span: true })),
      h('hr', { class: 'hr' }),
      h('div', { class: 'field-label' }, '核查项'),
      checkGrid,
      h('div', { class: 'row' }, startBtn, stopBtn)),
  });
  const resultPanel = panel({
    title: '核查结论',
    sub: '证据 + 修复建议',
    body: h('div', { class: 'col', style: { gap: '12px' } }, progress.el, statusEl, statsEl, devicesEl, logEl, resultsEl),
  });

  mount(root, h('div', { class: 'split' }, formPanel.el, resultPanel.el));
  mount(resultsEl, empty({ iconName: 'security', title: '还没有核查结论', hint: '选择设备与核查项后开始；每项会给出生效证据与修复建议' }));
  mount(devicesEl, empty({ iconName: 'plug', title: '还没有设备', hint: '开始核查后，每台设备一行' }));
  renderStats({});

  function renderStats(tally) {
    const items = [['合规', tally.ok || 0, 'ok'], ['需关注', tally.warn || 0, 'warn'], ['不合规', tally.fail || 0, 'bad'], ['无法判断', tally.na || 0, '']];
    mount(statsEl, items.map(([label, value, tone]) =>
      h('div', { class: `stat ${tone}` }, h('span', { class: 'label' }, label), h('span', { class: 'value' }, String(value)))));
  }

  function renderDevices() {
    const rows = [...state.devices.values()];
    if (!rows.length) {
      mount(devicesEl, empty({ iconName: 'plug', title: '还没有设备', hint: '开始核查后，每台设备一行' }));
      return;
    }
    mount(devicesEl, rows.map((d) =>
      h('div', { class: 'list-item' },
        h('div', { class: 'ico' }, icon('plug')),
        h('div', { class: 'main' },
          h('div', { class: 'name mono' }, d.host),
          h('div', { class: 'meta' }, d.detail || d.devtype || '')),
        statusPill(d.status || '', d.status || ''))));
  }

  function addCheck(ev) {
    resultsEl.querySelector('.empty')?.remove();
    const card = h('div', { class: 'section-card open' },
      h('div', { class: 'section-head', onClick: () => card.classList.toggle('open') },
        h('span', { class: 'idx' }, icon('security', 12)),
        h('span', { class: 'title' }, ev.label || ev.key || ''),
        h('span', { class: 'cmdline' }, ev.host ? `${ev.host}` : ''),
        statusPill(ev.status, { ok: '合规', warn: '需关注', fail: '不合规', na: '无法判断' }[ev.status] || ev.status),
        icon('chevron', 14)),
      h('div', { class: 'section-body' },
        h('div', { class: 'col', style: { gap: '10px' } },
          term((ev.detail || []).join('\n'), { cls: 'sm' }),
          ev.advice ? h('div', { class: `alert-line${ev.status === 'fail' ? ' critical' : ''}` },
            icon(ev.status === 'ok' ? 'check' : 'alert', 14),
            h('span', { style: { whiteSpace: 'pre-wrap' } }, ev.advice)) : null)));
    resultsEl.append(card);
  }

  function setRunning(on) {
    startBtn.disabled = on;
    stopBtn.disabled = !on;
    progress.running(on);
  }

  async function start() {
    const host = hostBox.value.trim();
    const user = userBox.value.trim();
    const password = pwdBox.value;
    if (!host || !user) {
      toast('请填写 IP 地址和用户名', 'warn');
      return;
    }
    if (!password) {
      toast('请填写设备登录口令（档案不回显口令）', 'warn');
      return;
    }
    const items = [...state.checks.entries()].filter(([, cb]) => cb.get()).map(([k]) => k);
    if (!items.length) {
      toast('至少勾选一个核查项', 'warn');
      return;
    }
    clear(logEl);
    clear(resultsEl);
    state.devices = new Map();
    renderStats({});
    renderDevices();
    progress.set(0, 0, '准备中');
    statusEl.textContent = '正在启动…';
    setRunning(true);

    const params = {
      devices: [{
        host,
        devtype: devSel.value,
        user,
        password,
        port: Number(portBox.value) || 22,
      }],
      items,
      port: Number(portBox.value) || 22,
    };

    const tally = {};
    const job = new JobRun('security_check', params, {
      onEvent(ev) {
        if (state.disposed) return;
        if (ev.type === 'status') statusEl.textContent = ev.text;
        else if (ev.type === 'log') logEl.append(h('div', { class: `logline ${ev.level || 'info'}` }, ev.text));
        else if (ev.type === 'progress') progress.set(ev.done, ev.total, ev.label);
        else if (ev.type === 'check') {
          tally[ev.status] = (tally[ev.status] || 0) + 1;
          addCheck(ev);
          renderStats(tally);
        } else if (ev.type === 'device') {
          state.devices.set(ev.host, { host: ev.host, status: ev.status, detail: ev.detail });
          renderDevices();
        } else if (ev.type === 'summary') renderStats(ev);
        else if (ev.type === 'done') statusEl.textContent = ev.message || '';
      },
      onDone(snap) {
        if (state.disposed) return;
        setRunning(false);
        if (snap.status === 'failed') {
          statusEl.textContent = `失败：${snap.error || ''}`;
          toast(snap.error || '核查失败', 'bad');
        } else if (snap.status === 'cancelled') {
          toast('核查已取消（已完成部分保留）', 'warn');
        } else {
          toast('安全核查完成', 'ok');
        }
      },
      onError(err) { toast(err.message, 'bad'); },
    });
    state.job = job;
    try {
      await job.start();
    } catch (err) {
      setRunning(false);
      statusEl.textContent = err.message;
      toast(err.message, 'bad');
    }
  }

  ctx.setStatus('安全核查 · 就绪');
}
