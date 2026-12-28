/* 批量巡检：设备清单 + 运行矩阵 + 结果明细 */

import { h, mount, clear, store, JobRun, fmt } from '../core.js';
import { icon } from '../icons.js';
import {
  panel, btn, select, statusPill, badge, pill, progressRow, sectionCard,
  empty, toast, devicePathSource, downloadReport,
} from '../ui.js';

let active = null;

export async function render(root, ctx) {
  const state = { job: null, disposed: false, tiles: new Map(), cards: new Map() };
  ctx.onLeave(() => { state.disposed = true; active = null; });

  const workers = select({
    options: [1, 2, 3, 4, 5, 6, 8, 10].map((n) => ({ value: n, label: `${n} 并发` })),
    value: 3,
  });

  const startBtn = btn({ label: '开始巡检', iconName: 'play', variant: 'primary', onClick: () => start() });
  const stopBtn = btn({ label: '停止', iconName: 'stop', variant: 'danger', disabled: true, onClick: () => state.job?.stop() });
  const exportBtns = ['html', 'csv', 'xlsx'].map((f) =>
    btn({ label: f.toUpperCase(), iconName: 'download', size: 'sm', disabled: true, onClick: () => exportAs(f) }));

  const stats = h('div', { class: 'stat-row' });
  const progress = progressRow({ label: '待命', value: 0, total: 0 });
  const statusEl = h('span', { class: 'dim truncate' }, '加载设备清单后开始');
  const tilesEl = h('div', { class: 'tiles' });
  const resultsEl = h('div', { class: 'col', style: { gap: '0' } });
  const logEl = h('div', { class: 'col', style: { gap: '2px' } });

  const src = devicePathSource({ onChange: () => { startBtn.disabled = !src.path; } });

  const srcPanel = panel({
    title: '设备清单',
    sub: '凭据留在本机服务，不进浏览器',
    body: h('div', { class: 'col', style: { gap: '14px' } },
      src.el,
      h('hr', { class: 'hr' }),
      h('div', { class: 'row', style: { justifyContent: 'space-between' } },
        h('span', { class: 'field-hint' }, '清单由服务端解析（txt / xlsx），异常检测始终开启'),
        h('div', { class: 'row' }, workers, startBtn, stopBtn))),
  });
  const runPanel = panel({
    title: '运行矩阵',
    sub: '点击设备查看明细',
    actions: exportBtns,
    body: h('div', { class: 'col', style: { gap: '12px' } }, stats, progress.el, h('div', { class: 'row' }, statusEl), tilesEl, logEl),
  });
  const resultPanel = panel({
    title: '结果明细',
    sub: '异常与标红行自动展开',
    body: resultsEl,
  });

  mount(root, srcPanel.el, runPanel.el, resultPanel.el);
  mount(resultsEl, empty({ iconName: 'batch', title: '还没有巡检结果', hint: '填好设备清单路径后点「开始巡检」，每台设备的结果会出现在这里' }));
  startBtn.disabled = true;
  renderStats({});

  active = { src, start };

  function renderStats(counts) {
    const items = [
      ['设备', counts.total || 0, ''],
      ['正常', counts.ok || 0, 'ok'],
      ['有告警', counts.warning || 0, 'warn'],
      ['失败', counts.failed || 0, 'bad'],
      ['不可达', counts.unreachable || 0, 'bad'],
    ];
    mount(stats, items.map(([label, value, tone]) =>
      h('div', { class: `stat ${tone}` }, h('span', { class: 'label' }, label), h('span', { class: 'value' }, fmt.num(value)))));
  }

  /** 清单在服务端解析：设备随事件逐台出现，这里按需建格子 */
  function ensureTile(host, devtype) {
    if (!host || state.tiles.has(host)) return;
    const statusHolder = h('span', null, pill('排队中', 'idle'));
    const tile = h('button', { class: 'tile queued', type: 'button', onClick: () => focusCard(host) },
      h('span', { class: 'ip' }, host),
      h('span', { class: 'meta' }, badge(store.devtypeLabel(devtype)), statusHolder));
    tilesEl.append(tile);
    state.tiles.set(host, { tile, statusHolder, alerts: 0 });
  }

  function setTileStatus(host, status, devtype) {
    ensureTile(host, devtype);
    const t = state.tiles.get(host);
    if (!t) return;
    t.tile.className = `tile ${status}`;
    mount(t.statusHolder, statusPill(status, {
      ok: '正常', warning: '有告警', failed: '失败', unreachable: '不可达',
    }[status] || status));
  }

  function focusCard(host) {
    const card = state.cards.get(host);
    if (!card) return;
    card.classList.add('open');
    card.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }

  function addResult(ev) {
    const flagged = [];
    for (const lines of Object.values(ev.flagged_lines || {})) for (const ln of lines) flagged.push([ln, 'critical']);
    const chev = icon('chevron');
    chev.classList.add('chev');
    const body = h('div', { class: 'devcard-body' },
      ev.sections.map((s, i) => sectionCard({
        index: i + 1,
        title: s.title,
        text: s.text,
        alerts: s.alerts || [],
        flagged,
        open: i === 0 && (ev.alerts?.length || 0) > 0,
      })));
    const card = h('div', { class: `devcard${ev.status !== 'ok' ? ' open' : ''}` },
      h('div', { class: 'devcard-head', onClick: () => card.classList.toggle('open') },
        h('span', { class: 'host' }, ev.host),
        badge(store.devtypeLabel(ev.devtype)),
        statusPill(ev.status, { OK: '正常', WARNING: '有告警', FAILED: '失败', UNREACHABLE: '不可达' }[ev.status] || ev.status),
        ev.alerts?.length ? badge(`${ev.alerts.length} 项异常`, 'warn') : null,
        (ev.stats?.critical || 0) ? badge(`严重 ${ev.stats.critical}`, 'bad') : null,
        (ev.stats?.major || 0) ? badge(`重要 ${ev.stats.major}`, 'warn') : null,
        (ev.stats?.minor || 0) ? badge(`次要 ${ev.stats.minor}`, 'info') : null,
        ev.duration ? h('span', { class: 'muted' }, `${ev.duration}s`) : null,
        chev),
      body);
    const emptyEl = resultsEl.querySelector('.empty');
    if (emptyEl) emptyEl.remove();
    resultsEl.append(card);
    state.cards.set(ev.host, card);
  }

  function setRunning(on) {
    startBtn.disabled = on || !src.path;
    stopBtn.disabled = !on;
    progress.running(on);
  }

  async function start() {
    const path = src.path;
    if (!path) {
      toast('请先填设备清单路径', 'warn');
      return;
    }
    clear(logEl);
    clear(resultsEl);
    clear(tilesEl);
    state.tiles.clear();
    state.cards.clear();
    renderStats({});
    for (const b of exportBtns) b.disabled = true;
    progress.set(0, 0, '准备中');
    statusEl.textContent = '正在启动…';
    setRunning(true);

    const counts = {};
    const job = new JobRun('inspect_batch', {
      devices: { path },
      concurrency: Number(workers.value) || 3,
    }, {
      onEvent(ev) {
        if (state.disposed) return;
        if (ev.type === 'device') setTileStatus(ev.host, ev.status, ev.devtype);
        else if (ev.type === 'progress') {
          progress.set(ev.done, ev.total, ev.label);
          counts.total = ev.total || counts.total || 0;
          renderStats(counts);
        } else if (ev.type === 'result') {
          addResult(ev);
          const key = String(ev.status || '').toLowerCase();
          counts[key] = (counts[key] || 0) + 1;
          renderStats(counts);
        } else if (ev.type === 'log') {
          logEl.append(h('div', { class: `logline ${ev.level || 'info'}` }, ev.text));
        } else if (ev.type === 'summary') {
          renderStats(ev);
        } else if (ev.type === 'done') {
          statusEl.textContent = ev.message || '';
        }
      },
      onDone(snap) {
        if (state.disposed) return;
        setRunning(false);
        if (snap.status === 'failed') {
          statusEl.textContent = `失败：${snap.error || ''}`;
          toast(snap.error || '批量巡检失败', 'bad');
        } else {
          toast('批量巡检完成', 'ok');
          for (const b of exportBtns) b.disabled = false;
        }
        ctx.refresh();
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

  async function exportAs(format) {
    if (!state.job) return;
    try {
      const res = await state.job.export(format);
      toast(`已导出 ${res.name}`, 'ok');
      downloadReport(res.name);
      ctx.refresh();
    } catch (err) { toast(err.message, 'bad'); }
  }

  ctx.setStatus('批量巡检 · 就绪');
}
