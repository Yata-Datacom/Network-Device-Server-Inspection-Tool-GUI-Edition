/* 环路告警：在线两轮采样 → 故障视图（优先）+ 告警明细（netinspectd ring_online） */

import { h, mount, clear, JobRun, fmt, escapeHtml } from '../core.js';
import { icon } from '../icons.js';
import {
  panel, btn, field, input, select, textarea, segmented, checkBox, statusPill, badge, tag,
  progressRow, empty, toast, devicePathSource,
} from '../ui.js';

const SEV_LABEL = { high: '高危', medium: '一般', low: '提示' };
const SEV_TONE = { high: 'bad', medium: 'warn', low: 'info' };
const KIND_LABEL = {
  loop: '环路', storm: '广播风暴', phy: '物理层', stp: '生成树',
  hw: '硬件', log: '日志告警', loop_cross: '跨设备成环', mild: '轻微',
};

/* 判据清单 = v5 ring_rules.RULE_CATALOG（服务端按引擎能力动态算可用集合，
   未知 id 会被忽略并计入 warnings；默认启用「基础项全开、D8/D9 默认关」）。 */
const RULES = [
  { id: 'D1', signal: 'MAC_FLAPPING', name: 'MAC 漂移（端口归属变化）' },
  { id: 'D2', signal: 'STP_TOPO_CHANGE', name: 'STP 拓扑变化（TC 增量）' },
  { id: 'D3', signal: 'ROOT_BRIDGE_CHANGE', name: '根桥变更' },
  { id: 'D4', signal: 'BROADCAST_STORM', name: '广播/组播风暴' },
  { id: 'D5', signal: 'INTERFACE_ERRORS', name: '接口错误计数（CRC/input errors）' },
  { id: 'D6', signal: 'LINK_FLAPPING', name: '链路震荡（up/down）' },
  { id: 'D7', signal: 'LOG_KEYWORD', name: '厂商告警关键字映射' },
  { id: 'D8', signal: 'BPDU_ANOMALY', name: 'BPDU 收发异常' },
  { id: 'D9', signal: 'CROSS_DEVICE_CONFLICT', name: '跨设备关联（MAC 全局冲突）', cross: true },
  { id: 'D10', signal: 'OPTICAL_DEGRADE', name: '光模块收发功率（光衰）' },
  { id: 'D11', signal: 'TEMPERATURE', name: '温度告警' },
  { id: 'D12', signal: 'POWER', name: '电源状态告警' },
  { id: 'D13', signal: 'MAC_MULTI_PORT', name: '同设备 MAC 多端口冲突（环路直证）' },
];

export async function render(root, ctx) {
  const state = { job: null, disposed: false, result: null, filter: 'all' };
  ctx.onLeave(() => { state.disposed = true; });

  const gapSel = select({
    options: [{ value: 0, label: '0 分钟（紧接着跑第二轮）' }, { value: 1, label: '1 分钟' },
      { value: 5, label: '5 分钟' }, { value: 10, label: '10 分钟' }, { value: 30, label: '30 分钟' }],
    value: 1,
  });
  const classSel = select({
    options: [{ value: 'aggregation', label: '汇聚层 aggregation' }, { value: 'core', label: '核心层 core' }, { value: 'access', label: '接入层 access' }],
    value: 'aggregation',
  });
  const cmdBox = textarea({ value: '', rows: 6, placeholder: '留空则由服务端按设备类型使用默认采样命令集' });

  const src = devicePathSource({ onChange: () => { startBtn.disabled = !src.path; } });

  const startBtn = btn({ label: '开始两轮采样', iconName: 'play', variant: 'primary', onClick: start });
  const stopBtn = btn({ label: '停止', iconName: 'stop', variant: 'danger', disabled: true, onClick: () => state.job?.stop() });
  const exportBtns = ['html', 'csv'].map((f) =>
    btn({ label: f.toUpperCase(), iconName: 'download', size: 'sm', disabled: true, title: '服务端暂未提供环路报告导出' }));

  const progress = progressRow({ label: '待命', value: 0, total: 0 });
  const statusEl = h('span', { class: 'dim truncate' }, '填写设备清单路径后开始');
  const statsEl = h('div', { class: 'stat-row' });
  const warnEl = h('div', { class: 'col', style: { gap: '6px' } });
  const faultEl = h('div', { class: 'col' });
  const devicesEl = h('div', { class: 'list scroll-y max-h-220' });
  const filterSeg = segmented({
    options: [{ value: 'all', label: '全部' }, { value: 'high', label: '高危' }, { value: 'medium', label: '一般' }, { value: 'low', label: '提示' }],
    value: 'all',
    onChange: (v) => { state.filter = v; renderAlerts(); },
  });
  const alertWrap = h('div', { class: 'col' });

  const configPanel = panel({
    title: '采样与判定',
    sub: '只读查询设备 · 两轮差分',
    actions: [startBtn, stopBtn],
    body: h('div', { class: 'col', style: { gap: '14px' } },
      src.el,
      h('hr', { class: 'hr' }),
      h('div', { class: 'form-grid' },
        field({ label: '两轮间隔', control: gapSel, hint: '间隔越长越能看出缓慢变化；服务端按实际耗时记录间隔' }),
        field({ label: '设备角色', control: classSel, hint: '决定阈值档' })),
      field({ label: '采样命令', control: cmdBox, hint: '每行一条；留空则使用服务端默认命令集（解析器完整支持华为）' })),
  });

  const faultPanel = panel({
    title: '故障视图',
    sub: '先看结论，再看证据',
    body: h('div', { class: 'col', style: { gap: '12px' } }, progress.el, statusEl, statsEl, warnEl, faultEl),
  });

  const alertPanel = panel({
    title: '告警明细',
    sub: '逐条证据',
    actions: [filterSeg.el],
    body: alertWrap,
  });

  const devicePanel = panel({
    title: '设备采样状态',
    sub: '两轮采样结果',
    body: devicesEl,
  });

  const ruleBoxes = new Map();
  const ruleGrid = h('div', { class: 'grid grid-3' });
  for (const r of RULES) {
    const cb = checkBox({
      label: `${r.id} · ${r.name}${r.cross ? '（跨设备）' : ''}`,
      checked: r.id !== 'D8' && r.id !== 'D9',
    });
    ruleBoxes.set(r.id, cb);
    ruleGrid.append(cb.el);
  }

  const rulePanel = panel({
    title: '检测项与导出',
    sub: 'D1~D13 · 默认基础项全开，D8/D9 默认关',
    body: h('div', { class: 'col', style: { gap: '12px' } },
      ruleGrid,
      h('div', { class: 'field-hint' },
        '勾选结果随任务参数提交给服务端；服务端按引擎实际能力过滤，未知判据 id 会被忽略并计入告警（不中断分析）。'),
      h('div', { class: 'row tight' }, exportBtns,
        h('span', { class: 'muted', style: { fontSize: '12px' } },
          '服务端当前只支持巡检类（html/csv/xlsx）与连通性（csv）报告导出，环路结果暂不支持导出。')),
      h('div', { class: 'field-hint' },
        '离线两期报告分析尚未提供服务端运行器，本工作区只保留在线两轮采样；'
        + '如需离线分析请在桌面版执行后再把结论带回。')),
  });

  mount(root, configPanel.el, faultPanel.el, alertPanel.el, devicePanel.el, rulePanel.el);
  startBtn.disabled = true;
  mount(faultEl, empty({ iconName: 'ring', title: '还没有分析结果', hint: '在线两轮采样后，这里会给出按严重度排序的故障' }));
  mount(alertWrap, empty({ iconName: 'alert', title: '还没有告警明细', hint: '需要技术细节时看这里' }));
  mount(devicesEl, empty({ iconName: 'plug', title: '还没有采样设备', hint: '开始采样后，每台设备一行' }));

  function renderStats(s) {
    const items = [
      ['故障', s.faults_total || 0, s.faults_high ? 'bad' : ''],
      ['高危故障', s.faults_high || 0, 'bad'],
      ['告警', s.total || 0, s.high ? 'warn' : ''],
      ['涉及设备', s.devices_with_alerts || 0, ''],
      ['两轮间隔', s.interval_text || '—', ''],
    ];
    mount(statsEl, items.map(([label, value, tone]) =>
      h('div', { class: `stat ${tone}` }, h('span', { class: 'label' }, label), h('span', { class: 'value' }, String(value)))));
  }

  function renderDevices(devices) {
    if (!devices || !devices.length) {
      mount(devicesEl, empty({ iconName: 'plug', title: '还没有采样设备', hint: '开始采样后，每台设备一行' }));
      return;
    }
    mount(devicesEl, devices.map((d) =>
      h('div', { class: 'list-item' },
        h('div', { class: 'ico' }, icon('plug')),
        h('div', { class: 'main' },
          h('div', { class: 'name mono' }, d.host || '—'),
          h('div', { class: 'meta' }, `${d.devtype || '—'} · ${d.device_class || ''}`)),
        statusPill(d.round1_ok && d.round2_ok ? 'ok' : d.error ? 'failed' : 'warning',
          d.round1_ok && d.round2_ok ? '两轮成功' : d.error ? '采样失败' : '部分成功'))));
  }

  function renderFaults(faults) {
    if (!faults.length) {
      mount(faultEl, empty({ iconName: 'check', title: '没有发现故障', hint: '本次分析没有命中任何判据；可以拉长两轮间隔再试' }));
      return;
    }
    mount(faultEl, faults.map((f, idx) => {
      const sev = f.severity || 'low';
      const block = (title, body) => h('div', { class: 'fault-block' }, h('h6', null, title), body);
      return h('div', { class: `fault ${sev}` },
        h('div', { class: 'fault-head' },
          badge(KIND_LABEL[f.kind] || f.kind || 'F', 'accent'),
          h('h4', null, f.title || f.kind || '故障'),
          statusPill(SEV_TONE[sev] || 'info', SEV_LABEL[sev] || sev),
          badge(`置信度 ${({ high: '高', medium: '中', low: '低' })[f.confidence] || f.confidence || '—'}`, ''),
          badge(`证据分 ${f.score ?? '—'}`, ''),
          h('span', { class: 'muted mono' }, f.device || ''),
          idx === 0 ? h('span', { class: 'fault-first' }, '先处理这个') : null),
        h('div', { class: 'fault-body' },
          h('div', { class: 'row tight' },
            Object.entries(f.counts || {}).map(([rule, n]) => badge(`${rule} × ${n}`, 'info')),
            (f.ports || []).slice(0, 8).map((p) => tag(p)),
            (f.macs || []).slice(0, 3).map((m) => tag(m)),
            (f.vlans || []).slice(0, 4).map((v) => tag(`VLAN ${v}`))),
          h('div', { class: 'fault-cols' },
            block('现象', h('ul', null, (f.symptoms || []).map((s) => h('li', null, s)))),
            block('判断', h('p', null, f.cause || '—')),
            block('怎么处理', h('ul', null, (f.steps || []).map((s) => h('li', { html: escapeHtml(s).replace(/\*\*(.+?)\*\*/g, '<b>$1</b>') })))))));
    }));
  }

  function renderAlerts() {
    const res = state.result;
    if (!res) return;
    const alerts = (res.alerts || []).filter((a) => state.filter === 'all' || a.severity === state.filter);
    if (!alerts.length) {
      mount(alertWrap, empty({ iconName: 'check', title: '没有匹配的告警', hint: state.filter === 'all' ? '本次分析没有产生告警' : '换个级别筛选试试' }));
      return;
    }
    const total = (res.summary || {}).total || alerts.length;
    mount(alertWrap,
      h('div', { class: 'table-wrap scroll-y max-h-520' },
        h('table', { class: 'tbl' },
          h('thead', null, h('tr', null, ['级别', '规则', '信号', '设备', '接口', '证据', '建议'].map((t) => h('th', null, t)))),
          h('tbody', null, alerts.map((a) => h('tr', null,
            h('td', null, statusPill(SEV_TONE[a.severity] || 'info', SEV_LABEL[a.severity] || a.severity)),
            h('td', null, badge(a.rule_id || '—', 'info')),
            h('td', { class: 'mono' }, a.signal || '—'),
            h('td', { class: 'mono' }, a.device || '—'),
            h('td', { class: 'mono' }, a.interface || '—'),
            h('td', { class: 'muted', style: { maxWidth: '380px' } }, a.evidence || ''),
            h('td', { class: 'dim', style: { maxWidth: '300px' } }, a.advice || '')))))),
      total > alerts.length
        ? h('div', { class: 'field-hint' }, `共 ${total} 条，当前筛选显示 ${alerts.length} 条`)
        : null);
  }

  function setRunning(on) {
    startBtn.disabled = on || !src.path;
    stopBtn.disabled = !on;
    progress.running(on);
  }

  async function start() {
    const path = src.path;
    if (!path) {
      toast('请填写设备清单路径', 'warn');
      return;
    }
    const params = {
      devices: { path },
      interval_minutes: Number(gapSel.value) || 0,
      device_class: classSel.value,
    };
    const cmds = cmdBox.value.split('\n').map((s) => s.trim()).filter(Boolean);
    if (cmds.length) params.commands = cmds;
    const rules = [...ruleBoxes.entries()].filter(([, cb]) => cb.get()).map(([id]) => id);
    if (rules.length) params.rules = rules;
    else toast('未勾选任何判据，将由服务端按默认集合判定', 'warn', 2600);

    state.result = null;
    clear(warnEl);
    mount(faultEl, empty({ iconName: 'ring', title: '分析中…', hint: '采样与判定可能需要几分钟' }));
    mount(alertWrap, empty({ iconName: 'alert', title: '分析中…', hint: '' }));
    renderStats({});
    for (const b of exportBtns) b.disabled = true;
    progress.set(0, 0, '准备中');
    statusEl.textContent = '正在启动…';
    setRunning(true);

    const job = new JobRun('ring_online', params, {
      onEvent(ev) {
        if (state.disposed) return;
        if (ev.type === 'status') statusEl.textContent = ev.text;
        else if (ev.type === 'progress') progress.set(ev.done, ev.total, ev.label);
        else if (ev.type === 'log') warnEl.append(h('div', { class: `logline ${ev.level || 'info'}` }, ev.text));
        else if (ev.type === 'ring') {
          state.result = ev;
          renderStats(ev.summary || {});
          for (const w of ev.warnings || []) warnEl.append(h('div', { class: 'logline warn' }, w));
          renderFaults(ev.faults || []);
          renderAlerts();
        } else if (ev.type === 'done') statusEl.textContent = ev.message || '';
      },
      onDone(snap) {
        if (state.disposed) return;
        setRunning(false);
        if (snap.status === 'failed') {
          statusEl.textContent = `失败：${snap.error || ''}`;
          toast(snap.error || '分析失败', 'bad');
        } else if (snap.status === 'cancelled') {
          toast('采样已取消', 'warn');
        } else {
          toast('环路分析完成', 'ok');
        }
        const r = snap.result || {};
        if (r.devices) renderDevices(r.devices);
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

  ctx.setStatus('环路告警 · 就绪');
}
