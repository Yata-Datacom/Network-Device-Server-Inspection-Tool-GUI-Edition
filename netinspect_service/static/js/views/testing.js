/* 测试中心：连通性测试 / 配置基线 */

import { h, mount, clear, JobRun, fmt } from '../core.js';
import { icon } from '../icons.js';
import {
  panel, btn, switchBox, segmented, statusPill, badge, progressRow, empty, toast,
  devicePathSource, downloadReport,
} from '../ui.js';

export async function render(root, ctx) {
  const state = { job: null, disposed: false, mode: 'conn', rows: new Map() };
  ctx.onLeave(() => { state.disposed = true; });

  const modeSeg = segmented({
    options: [{ value: 'conn', label: '连通性测试' }, { value: 'baseline', label: '配置基线' }],
    value: 'conn',
    onChange: (v) => { state.mode = v; syncMode(); },
  });
  const smoke = switchBox({ label: 'SSH 登录后跑一条冒烟命令', hint: 'display version / uname -a', checked: true });
  const save = switchBox({ label: '检查后把当前配置存为新基线', hint: 'baselines/' });
  const startBtn = btn({ label: '开始测试', iconName: 'play', variant: 'primary', onClick: start });
  const stopBtn = btn({ label: '停止', iconName: 'stop', variant: 'danger', disabled: true, onClick: () => state.job?.stop() });
  const exportBtn = btn({ label: '导出 CSV', iconName: 'download', size: 'sm', disabled: true, onClick: exportCsv });
  const progress = progressRow({ label: '待命', value: 0, total: 0 });
  const statusEl = h('span', { class: 'dim truncate' }, '填写设备清单路径后开始');
  const tableEl = h('div', { class: 'col' });
  const logEl = h('div', { class: 'col', style: { gap: '2px' } });

  const src = devicePathSource({ onChange: () => { startBtn.disabled = !src.path; } });

  const srcPanel = panel({
    title: '测试对象',
    sub: 'ICMP / TCP 22 / SSH 登录 · 配置基线比对',
    body: h('div', { class: 'col', style: { gap: '14px' } },
      h('div', { class: 'row', style: { justifyContent: 'space-between' } }, modeSeg.el, h('div', { class: 'row' }, startBtn, stopBtn)),
      src.el,
      h('hr', { class: 'hr' }),
      h('div', { class: 'row', style: { gap: '18px' } }, smoke.el, save.el)),
  });
  const resultPanel = panel({
    title: '测试结果',
    actions: [exportBtn],
    body: h('div', { class: 'col', style: { gap: '12px' } }, progress.el, statusEl, logEl, tableEl),
  });

  mount(root, srcPanel.el, resultPanel.el);
  startBtn.disabled = true;
  syncMode();
  mount(tableEl, empty({ iconName: 'testing', title: '还没有测试结果', hint: '逐台测试：Ping → TCP 22 → SSH 登录，或比对配置基线' }));

  function syncMode() {
    smoke.el.style.display = state.mode === 'conn' ? '' : 'none';
    save.el.style.display = state.mode === 'baseline' ? '' : 'none';
    startBtn.querySelector('span').textContent = state.mode === 'conn' ? '开始测试' : '检查基线';
    exportBtn.style.display = state.mode === 'conn' ? '' : 'none';
    exportBtn.title = '连通性测试仅支持 CSV 导出（服务端限制）';
  }

  function connTable() {
    const rows = [...state.rows.values()];
    return h('div', { class: 'table-wrap scroll-y max-h-520' },
      h('table', { class: 'tbl' },
        h('thead', null, h('tr', null,
          ['IP / 主机', '类型', 'Ping', 'TCP 22', 'SSH 登录', '耗时', '结果', '证据 / 错误'].map((t) => h('th', null, t)))),
        h('tbody', null, rows.map((r) => h('tr', null,
          h('td', { class: 'mono' }, r.host),
          h('td', null, badge(r.type || '—')),
          h('td', null, r.ping === '不通' ? badge('不通', 'bad') : badge(r.ping || '—', 'ok')),
          h('td', null, r.tcp === '通' ? badge('通', 'ok') : badge('不通', 'bad')),
          h('td', null, r.ssh === '成功' ? badge('成功', 'ok') : r.ssh === '失败' ? badge('失败', 'bad') : badge(r.ssh || '未测', 'idle')),
          h('td', { class: 'num dim' }, r.ms || '—'),
          h('td', null, statusPill(r.result || '', r.result || '')),
          h('td', { class: 'muted', style: { maxWidth: '340px' } }, r.detail || ''))))));
  }

  function baseTable() {
    const rows = [...state.rows.values()];
    return h('div', { class: 'table-wrap scroll-y max-h-520' },
      h('table', { class: 'tbl' },
        h('thead', null, h('tr', null,
          ['IP / 主机', '类型', '状态', '+新增', '-删除', '基线时间', '详情'].map((t) => h('th', null, t)))),
        h('tbody', null, rows.map((r) => h('tr', null,
          h('td', { class: 'mono' }, r.host),
          h('td', null, badge(r.type || '—')),
          h('td', null, statusPill(r.status || '', r.status || '')),
          h('td', { class: 'num' }, r.added === '' || r.added === undefined ? '—' : `+${r.added}`),
          h('td', { class: 'num' }, r.deleted === '' || r.deleted === undefined ? '—' : `-${r.deleted}`),
          h('td', { class: 'dim' }, r.baseline || '—'),
          h('td', { class: 'muted' }, r.detail || ''))))));
  }

  function setRunning(on) {
    startBtn.disabled = on || !src.path;
    stopBtn.disabled = !on;
    progress.running(on);
  }

  function absorb(rows) {
    for (const r of rows || []) {
      if (!r || !r.host) continue;
      state.rows.set(r.host, r);
    }
    mount(tableEl, state.mode === 'conn' ? connTable() : baseTable());
  }

  async function start() {
    const path = src.path;
    if (!path) {
      toast('请填写设备清单路径', 'warn');
      return;
    }
    state.rows = new Map();
    clear(logEl);
    mount(tableEl);
    exportBtn.disabled = true;
    progress.set(0, 0, '准备中');
    statusEl.textContent = '正在启动…';
    setRunning(true);

    const params = { devices: { path } };
    if (state.mode === 'conn') params.smoke = smoke.get();
    else params.save = save.get();

    const job = new JobRun(state.mode === 'conn' ? 'connectivity' : 'baseline', params, {
      onEvent(ev) {
        if (state.disposed) return;
        if (ev.type === 'progress') progress.set(ev.done, ev.total, ev.label);
        else if (ev.type === 'log') logEl.append(h('div', { class: `logline ${ev.level || 'info'}` }, ev.text));
        else if (ev.type === 'conn' || ev.type === 'base') absorb(ev.rows);
        else if (ev.type === 'done') statusEl.textContent = ev.message || '';
      },
      onDone(snap) {
        if (state.disposed) return;
        setRunning(false);
        if (snap.status === 'failed') {
          statusEl.textContent = `失败：${snap.error || ''}`;
          toast(snap.error || '测试失败', 'bad');
        } else if (snap.status === 'cancelled') {
          toast('已取消（已完成的部分保留）', 'warn');
        } else {
          toast(state.mode === 'conn' ? '连通性测试完成' : '配置基线检查完成', 'ok');
          exportBtn.disabled = state.mode !== 'conn' || !state.rows.size;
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

  async function exportCsv() {
    if (!state.job) return;
    try {
      const res = await state.job.export('csv');
      toast(`已导出 ${res.name}`, 'ok');
      downloadReport(res.name);
      ctx.refresh();
    } catch (err) { toast(err.message, 'bad'); }
  }

  ctx.setStatus('测试中心 · 就绪');
}
