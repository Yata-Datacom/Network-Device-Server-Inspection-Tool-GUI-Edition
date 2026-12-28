/* 配置备份：按设备批量保存 running-config / current-configuration */

import { h, mount, clear, JobRun, fmt } from '../core.js';
import { icon } from '../icons.js';
import {
  panel, btn, field, input, progressRow, statusPill, empty, toast, listItem, devicePathSource,
} from '../ui.js';

export async function render(root, ctx) {
  const state = { job: null, disposed: false, dir: '' };
  ctx.onLeave(() => { state.disposed = true; });

  const dirBox = input({ value: '', mono: true, placeholder: '留空则用服务端默认 backups 目录' });
  const startBtn = btn({ label: '开始备份', iconName: 'play', variant: 'primary', onClick: start });
  const stopBtn = btn({ label: '停止', iconName: 'stop', variant: 'danger', disabled: true, onClick: () => state.job?.stop() });
  const progress = progressRow({ label: '待命', value: 0, total: 0 });
  const statusEl = h('span', { class: 'dim truncate' }, '填写设备清单路径后开始');
  const logEl = h('div', { class: 'col', style: { gap: '2px' } });
  const savedEl = h('div', { class: 'list scroll-y max-h-360' });

  const src = devicePathSource({ onChange: () => { startBtn.disabled = !src.path; } });

  const srcPanel = panel({
    title: '备份对象',
    sub: '清单由服务端解析 · 按 设备类型/IP/时间.cfg 保存',
    body: h('div', { class: 'col', style: { gap: '14px' } },
      src.el,
      h('hr', { class: 'hr' }),
      h('div', { class: 'row', style: { justifyContent: 'space-between' } },
        h('div', { style: { flex: '1 1 320px', maxWidth: '520px' } },
          field({ label: '备份目录', control: dirBox, hint: '留空则写入服务端默认 backups 目录' })),
        h('div', { class: 'row' }, startBtn, stopBtn))),
  });
  const runPanel = panel({
    title: '本次备份',
    body: h('div', { class: 'col', style: { gap: '12px' } }, progress.el, statusEl, logEl, savedEl),
  });
  const historyPanel = panel({
    title: '已有备份',
    sub: state.dir ? `目录：${state.dir}` : '服务端目录',
    body: h('div', { class: 'col', style: { gap: '10px' } },
      h('div', { class: 'field-hint' },
        'netinspectd 只负责把配置写到服务端目录，暂未开放备份文件列表/下载接口；'
        + '备份路径会在上方逐条列出。'),
      h('div', { class: 'alert-line' }, icon('info', 14),
        h('span', null, '需要在文件管理器里取备份时，按上面显示的服务端路径直接访问即可。'))),
  });

  mount(root, srcPanel.el, h('div', { class: 'grid grid-2' }, runPanel.el, historyPanel.el));
  startBtn.disabled = true;
  mount(savedEl, empty({ iconName: 'backup', title: '本次还没有备份', hint: '每台设备保存后会出现在这里' }));

  function setRunning(on) {
    startBtn.disabled = on || !src.path;
    stopBtn.disabled = !on;
    progress.running(on);
  }

  function hostRow(host) {
    let row = logEl.querySelector(`[data-host="${CSS.escape(String(host))}"]`);
    if (!row) {
      row = h('div', { class: 'logline info', 'data-host': host });
      logEl.append(row);
    }
    return row;
  }

  async function start() {
    const path = src.path;
    if (!path) {
      toast('请填写设备清单路径', 'warn');
      return;
    }
    clear(logEl);
    mount(savedEl);
    progress.set(0, 0, '准备中');
    statusEl.textContent = '正在启动…';
    setRunning(true);

    const params = { devices: { path } };
    const dir = dirBox.value.trim();
    if (dir) params.output_dir = dir;

    const job = new JobRun('backup', params, {
      onEvent(ev) {
        if (state.disposed) return;
        if (ev.type === 'progress') progress.set(ev.done, ev.total, ev.label);
        else if (ev.type === 'log') logEl.append(h('div', { class: `logline ${ev.level || 'info'}` }, ev.text));
        else if (ev.type === 'backup') {
          savedEl.querySelector('.empty')?.remove();
          savedEl.append(listItem({
            iconName: 'file',
            name: ev.rel,
            meta: `${ev.host} · ${fmt.bytes(ev.chars)} · ${ev.path}`,
            right: statusPill('ok', '已保存'),
          }));
          const row = hostRow(ev.host);
          row.className = 'logline ok';
          row.textContent = `${ev.host} · 已保存`;
        } else if (ev.type === 'device') {
          const row = hostRow(ev.host);
          const label = { queued: '排队中', running: '备份中', ok: '已保存', failed: '失败', skipped: '已跳过' }[ev.status] || ev.status;
          const tone = { ok: 'ok', failed: 'error', skipped: 'warn' }[ev.status] || 'info';
          row.className = `logline ${tone}`;
          row.textContent = `${ev.host} · ${label}${ev.detail ? ' · ' + ev.detail : ''}`;
        } else if (ev.type === 'backup-summary') {
          statusEl.textContent = `备份结束 · 成功 ${ev.saved} · 跳过 ${ev.skipped}`;
          if (ev.dir) {
            state.dir = ev.dir;
            const sub = historyPanel.head.querySelector('.sub');
            if (sub) sub.textContent = `目录：${ev.dir}`;
          }
        } else if (ev.type === 'done') {
          statusEl.textContent = ev.message || statusEl.textContent;
        }
      },
      onDone(snap) {
        if (state.disposed) return;
        setRunning(false);
        if (snap.status === 'failed') {
          statusEl.textContent = `失败：${snap.error || ''}`;
          toast(snap.error || '备份失败', 'bad');
        } else if (snap.status === 'cancelled') {
          toast('备份已取消（已完成的部分保留）', 'warn');
        } else {
          toast('配置备份完成', 'ok');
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

  ctx.setStatus('配置备份 · 就绪');
}
