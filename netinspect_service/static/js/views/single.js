/* 单机巡检：左边连接与命令，右边实时输出 */

import { h, mount, clear, store, JobRun } from '../core.js';
import { icon } from '../icons.js';
import {
  panel, btn, field, input, select, textarea, statusPill, badge, pill,
  progressRow, sectionCard, empty, toast, modal, downloadReport,
} from '../ui.js';

function toText(cmds) {
  if (Array.isArray(cmds)) return cmds.map((c, i) => `命令${i + 1}::${c}`).join('\n');
  return Object.entries(cmds || {}).map(([t, c]) => `${t}::${c}`).join('\n');
}

/** 模板命令集：{title: cmd} 或 [cmd, ...]；没有该厂商就返回 null */
function cmdsOf(tpl, dev) {
  const raw = tpl?.commands?.[dev] || tpl?.commands?.[String(dev || '').toLowerCase()];
  return raw || null;
}

function parseText(text) {
  const out = {};
  for (const line of String(text || '').split('\n')) {
    const s = line.trim();
    if (!s || s.startsWith('#') || !s.includes('::')) continue;
    const [title, cmd] = s.split('::');
    if (title.trim() && cmd.trim()) out[title.trim()] = cmd.trim();
  }
  return out;
}

export async function render(root, ctx) {
  const meta = store.meta;
  const state = { job: null, disposed: false, cmdMap: {}, result: null };
  ctx.onLeave(() => { state.disposed = true; });

  const profiles = store.state?.profiles || [];
  const presets = store.state?.presets || [];
  const devtypes = meta.devtypes;
  // 内置方案库由服务端提供（GET /api/templates），store 里没有这一份
  let templates = {};
  try {
    const res = await ctx.api.get('/api/templates');
    templates = res.templates || {};
  } catch {
    templates = {};
  }

  /* ── 表单 ── */
  const profileSel = select({
    options: [{ value: '', label: '手动填写' }, ...profiles.map((p) => ({ value: p.name, label: `${p.name} · ${p.host}` }))],
    value: '',
    onChange: onProfile,
  });
  const hostBox = input({ placeholder: '192.168.1.1', mono: true });
  const userBox = input({ placeholder: 'admin' });
  const pwdBox = input({ type: 'password', placeholder: '留空则用档案里的密码' });
  const devSel = select({
    options: devtypes.map((d) => ({ value: d.key, label: d.zh })),
    value: 'huawei',
    onChange: () => loadDefaults(),
  });
  const tplSel = select({ options: [{ value: '', label: '内置方案…' }], value: '', onChange: loadTemplate });
  const presetSel = select({
    options: [{ value: '', label: '我的预设…' }, ...presets.map((p) => ({ value: p.name, label: p.name }))],
    value: '',
    onChange: loadPreset,
  });
  const cmdBox = textarea({ rows: 15, placeholder: '标题::命令\n每行一条，# 开头为注释', onInput: updateCount });
  const countEl = h('span', { class: 'muted' }, '');

  function updateCount() {
    state.cmdMap = parseText(cmdBox.value);
    countEl.textContent = `${Object.keys(state.cmdMap).length} 条命令`;
  }
  function syncTemplates() {
    const cur = tplSel.value;
    tplSel.replaceChildren(h('option', { value: '' }, '内置方案…'));
    for (const [name, tpl] of Object.entries(templates)) {
      if (cmdsOf(tpl, devSel.value)) tplSel.append(h('option', { value: name }, name));
    }
    tplSel.value = cmdsOf(templates[cur], devSel.value) ? cur : '';
  }
  function loadDefaults() {
    // 服务端不提供按厂商的默认命令集：优先用内置方案，否则留空由用户自己写
    const dev = devSel.value;
    syncTemplates();
    const first = Object.entries(templates).find(([, tpl]) => cmdsOf(tpl, dev));
    cmdBox.value = first ? toText(cmdsOf(first[1], dev)) : '';
    updateCount();
  }
  function loadTemplate(name) {
    if (!name) return;
    const cmds = cmdsOf(templates[name], devSel.value);
    if (!cmds) {
      toast(`「${name}」没有 ${store.devtypeLabel(devSel.value)} 的命令`, 'warn');
    } else {
      cmdBox.value = toText(cmds);
      updateCount();
      toast(`已载入方案「${name}」`, 'ok', 2000);
    }
    tplSel.value = '';
  }
  function loadPreset(name) {
    if (!name) return;
    const preset = presets.find((p) => p.name === name);
    if (preset) {
      devSel.value = preset.devtype;
      cmdBox.value = toText(preset.cmds);
      updateCount();
      toast(`已载入预设「${name}」`, 'ok', 2000);
    }
    presetSel.value = '';
  }
  function onProfile(name) {
    const p = profiles.find((x) => x.name === name);
    if (!p) return;
    hostBox.value = p.host;
    userBox.value = p.user;
    devSel.value = p.devtype;
    pwdBox.value = '';
    pwdBox.placeholder = '已使用档案保存的密码';
    loadDefaults();
  }
  function savePreset() {
    const nameBox = input({ placeholder: '预设名称', value: '' });
    const m = modal({
      title: '保存为命令预设',
      body: field({ label: '名称', required: true, control: nameBox, hint: '同名预设会被覆盖；预设会按当前设备类型保存' }),
      actions: [
        btn({ label: '取消', variant: 'ghost', onClick: () => m.close() }),
        btn({ label: '保存', variant: 'primary', onClick: async () => {
          try {
            await ctx.api.post('/api/presets', { name: nameBox.value, devtype: devSel.value, cmds: parseText(cmdBox.value) });
            await ctx.refresh();
            toast('预设已保存', 'ok');
            m.close();
          } catch (err) { toast(err.message, 'bad'); }
        } }),
      ],
    });
    nameBox.focus();
  }

  /* ── 输出 ── */
  const startBtn = btn({ label: '开始巡检', iconName: 'play', variant: 'primary', onClick: start });
  const stopBtn = btn({ label: '停止', iconName: 'stop', variant: 'danger', disabled: true, onClick: () => state.job?.stop() });
  const exportBtns = ['html', 'csv', 'xlsx'].map((f) =>
    btn({ label: f.toUpperCase(), iconName: 'download', size: 'sm', disabled: true, onClick: () => exportAs(f) }));
  const progress = progressRow({ label: '待命', value: 0, total: 0 });
  const statusEl = h('span', { class: 'dim truncate' }, '填写连接信息后开始');
  const summaryEl = h('div', { class: 'row tight' });
  const logEl = h('div', { class: 'col', style: { gap: '2px' } });
  const sectionsEl = h('div', { class: 'col', style: { gap: '0' } });

  const formPanel = panel({
    title: '连接与命令',
    sub: '密码只在本机服务内使用',
    body: h('div', { class: 'col', style: { gap: '14px' } },
      h('div', { class: 'form-grid' },
        field({ label: '连接档案', control: profileSel, span: true, hint: '选档案会自动填入主机与凭据' }),
        field({ label: 'IP 地址', required: true, control: hostBox }),
        field({ label: 'SSH 端口', control: h('span', { class: 'field-hint' }, '22（服务端固定）') }),
        field({ label: '用户名', required: true, control: userBox }),
        field({ label: '密码', required: true, control: pwdBox, hint: '档案里的密码不会回显，需要手动填写' }),
        field({ label: '设备类型', control: devSel, span: true })),
      h('div', { class: 'field-hint' }, '服务端巡检固定带异常检测；紧凑输出 / Ping 预检 / 简短巡检目前仅桌面版支持'),
      h('hr', { class: 'hr' }),
      h('div', { class: 'row' },
        h('div', { style: { flex: '1 1 140px', minWidth: '0' } }, tplSel),
        h('div', { style: { flex: '1 1 140px', minWidth: '0' } }, presetSel),
        btn({ label: '恢复默认', iconName: 'refresh', size: 'sm', onClick: loadDefaults }),
        btn({ label: '存为预设', iconName: 'save', size: 'sm', onClick: savePreset })),
      cmdBox,
      h('div', { class: 'row', style: { justifyContent: 'space-between' } },
        countEl,
        h('span', { class: 'field-hint' }, '格式：标题::命令'))),
  });

  const outPanel = panel({
    title: '实时输出',
    sub: '每条命令一张卡片',
    actions: [startBtn, stopBtn, ...exportBtns],
    body: h('div', { class: 'col', style: { gap: '12px' } },
      progress.el,
      h('div', { class: 'row', style: { justifyContent: 'space-between' } }, statusEl, summaryEl),
      logEl,
      sectionsEl),
  });

  mount(root, h('div', { class: 'split' }, formPanel.el, outPanel.el));
  loadDefaults();

  function appendLog(ev) {
    logEl.append(h('div', { class: `logline ${ev.level || 'info'}` }, ev.text));
  }

  function renderResult(ev) {
    const bad = (ev.alerts?.length || 0);
    clear(sectionsEl);
    mount(summaryEl,
      statusPill(ev.status, { OK: '正常', WARNING: '有告警', FAILED: '失败', UNREACHABLE: '不可达' }[ev.status] || ev.status),
      badge(`${ev.sections.length} 条命令`, 'info'),
      bad ? badge(`${bad} 项异常`, 'warn') : badge('无异常', 'ok'));
    ev.sections.forEach((s, i) => {
      sectionsEl.append(sectionCard({
        index: i + 1,
        title: s.title,
        cmd: state.cmdMap[s.title] || s.cmd || '',
        text: s.text,
        alerts: [],
        flagged: [],
        open: i === 0 || bad > 0,
        right: pill('完成', 'ok'),
      }));
    });
    if (bad) {
      const names = ev.alerts.map((a) => a.metric || a.desc || a.rule || '异常').join('；');
      sectionsEl.append(h('div', { class: 'alert-line' }, icon('alert', 14), h('span', null, `${bad} 项异常：${names}`)));
    }
    if (ev.error) {
      sectionsEl.append(h('div', { class: 'alert-line critical' }, icon('alert', 14), h('span', null, ev.error)));
    }
  }

  function setRunning(on) {
    startBtn.disabled = on;
    stopBtn.disabled = !on;
    progress.running(on);
  }

  async function start() {
    const host = hostBox.value.trim();
    const user = userBox.value.trim();
    const profile = profileSel.value;
    if (!host || !user) {
      toast('请填写 IP 地址和用户名（选档案可自动填入主机与用户）', 'warn');
      return;
    }
    if (!pwdBox.value) {
      toast('请填写密码：连接档案里的密码不会回显（契约 §8.2）', 'warn');
      return;
    }
    if (!Object.keys(state.cmdMap).length) {
      toast('命令集为空', 'warn');
      return;
    }
    clear(logEl);
    clear(sectionsEl);
    clear(summaryEl);
    state.result = null;
    for (const b of exportBtns) b.disabled = true;
    progress.set(0, 0, '准备中');
    statusEl.textContent = '正在启动…';
    setRunning(true);

    const params = {
      devices: [{
        host,
        devtype: devSel.value,
        user,
        password: pwdBox.value,
      }],
      commands: state.cmdMap,
      concurrency: 1,
      command_timeout: 30,
    };

    const job = new JobRun('inspect_single', params, {
      onEvent(ev) {
        if (state.disposed) return;
        if (ev.type === 'status') statusEl.textContent = ev.text;
        else if (ev.type === 'log') appendLog(ev);
        else if (ev.type === 'progress') progress.set(ev.done, ev.total, ev.label);
        else if (ev.type === 'result') {
          state.result = ev;
          renderResult(ev);
        } else if (ev.type === 'done') {
          statusEl.textContent = ev.message || '';
        }
      },
      onDone(snap) {
        if (state.disposed) return;
        setRunning(false);
        if (snap.status === 'failed') {
          statusEl.textContent = `失败：${snap.error || ''}`;
          toast(snap.error || '巡检失败', 'bad');
        } else {
          toast('单机巡检完成', 'ok');
          if (state.result) for (const b of exportBtns) b.disabled = false;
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

  ctx.setStatus('单机巡检 · 就绪');
}
