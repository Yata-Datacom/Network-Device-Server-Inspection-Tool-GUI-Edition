/* 流量测试：压测发生器 + 内置 TCP 接收端（netinspectd traffic_send / traffic_recv） */

import { api, h, mount, clear, JobRun, fmt } from '../core.js';
import { icon } from '../icons.js';
import {
  panel, btn, field, input, select, segmented, toast, empty, statusPill, badge,
} from '../ui.js';

const PROTOCOLS = [
  { value: 'udp', label: 'UDP' },
  { value: 'tcp', label: 'TCP' },
  { value: 'tcp-syn', label: 'TCP SYN' },
  { value: 'icmp', label: 'ICMP' },
];

export async function render(root, ctx) {
  const state = { job: null, rx: null, disposed: false, history: [] };
  ctx.onLeave(() => {
    state.disposed = true;
    cancelAnimationFrame(state.raf);
    state.job?.stop().catch(() => {});
    state.rx?.stop().catch(() => {});
  });

  const targetBox = input({ placeholder: '目标 IP，例如网关 192.168.1.1', mono: true });
  const gwSel = select({ options: [{ value: '', label: '检测到的网关…' }], value: '', onChange: (v) => { if (v) targetBox.value = v; } });
  const portBox = input({ value: '80', mono: true, placeholder: '80 或 80,443（ICMP 不需要端口）' });
  const proto = segmented({ options: PROTOCOLS, value: 'udp', onChange: () => syncProtocol() });
  const concRange = h('input', { type: 'range', class: 'range', min: 1, max: 16, value: 4 });
  const concLabel = h('span', { class: 'num dim' }, '4 线程');
  concRange.addEventListener('input', () => { concLabel.textContent = `${concRange.value} 线程`; });
  const sizeBox = input({ value: '512', mono: true });
  const rateBox = input({ value: '100', mono: true });
  const durSel = select({
    options: [{ value: 10, label: '10 秒' }, { value: 20, label: '20 秒' }, { value: 30, label: '30 秒' }, { value: 60, label: '1 分钟' }],
    value: 30,
  });
  const startBtn = btn({ label: '开始压测', iconName: 'play', variant: 'primary', onClick: start });
  const stopBtn = btn({ label: '停止', iconName: 'stop', variant: 'danger', disabled: true, onClick: () => state.job?.stop() });

  const gauges = h('div', { class: 'gauges' });
  const canvas = h('canvas', { class: 'chart' });
  const statusEl = h('span', { class: 'dim truncate' }, '填好目标后开始；ICMP 压测需要管理员权限');
  const logEl = h('div', { class: 'col', style: { gap: '2px' } });
  const rateWarn = h('div', { class: 'alert-line' }, icon('alert', 14),
    h('span', null, '速率为 0 = 不限速：会持续打满链路，请确认目标是你有权压测的设备。'));

  const rxPort = input({ value: '5001', mono: true });
  const rxDur = select({
    options: [{ value: 10, label: '10 秒' }, { value: 30, label: '30 秒' }, { value: 60, label: '1 分钟' }],
    value: 30,
  });
  const rxStart = btn({ label: '启动接收端', iconName: 'play', onClick: startReceiver });
  const rxStop = btn({ label: '停止', iconName: 'stop', variant: 'danger', disabled: true, onClick: () => state.rx?.stop() });
  const rxStatus = h('span', { class: 'dim' }, '未启动');
  const rxStats = h('div', { class: 'row tight' });

  const formPanel = panel({
    title: '流量参数',
    sub: '只对自己有权限的设备使用',
    body: h('div', { class: 'col', style: { gap: '14px' } },
      h('div', { class: 'form-grid' },
        field({ label: '目标 IP', required: true, control: targetBox, hint: '也可以点右侧检测本机网关' }),
        field({ label: '本机网关', control: h('div', { class: 'row tight' }, gwSel, btn({ label: '检测', iconName: 'refresh', size: 'sm', onClick: detectGateways })) }),
        field({ label: '端口', control: portBox, hint: '单个 / 逗号列表；ICMP 不需要端口' }),
        field({ label: '协议', control: proto.el }),
        field({ label: '并发线程', control: h('div', { class: 'row' }, concRange, concLabel), hint: '服务端允许 1–16' }),
        field({ label: '包大小（字节）', control: sizeBox, hint: '服务端允许 1–65507' }),
        field({ label: '速率（包/秒/线程）', control: rateBox, hint: '0 = 不限速' }),
        field({ label: '时长', control: durSel, hint: '服务端允许 1–60 秒' })),
      rateWarn,
      h('div', { class: 'row' }, startBtn, stopBtn)),
  });

  const livePanel = panel({
    title: '实时统计',
    body: h('div', { class: 'col', style: { gap: '14px' } }, gauges, canvas, statusEl, logEl),
  });

  const rxPanel = panel({
    title: '内置 TCP 接收端',
    sub: '配合 TCP 压测验证对端收包',
    body: h('div', { class: 'col', style: { gap: '12px' } },
      h('div', { class: 'row' },
        h('div', { style: { width: '140px' } }, rxPort),
        h('div', { style: { width: '120px' } }, rxDur),
        rxStart, rxStop),
      h('div', { class: 'row' }, statusPill('idle', '接收端'), rxStatus),
      rxStats),
  });

  mount(root, formPanel.el, livePanel.el, rxPanel.el);
  renderGauges(null);
  syncProtocol();

  function syncProtocol() {
    const isIcmp = proto.get() === 'icmp';
    portBox.disabled = isIcmp;
    if (isIcmp) portBox.value = '';
    statusEl.textContent = isIcmp
      ? 'ICMP 压测使用 raw socket，需要管理员权限；权限不足时服务端会返回明确错误'
      : '填好目标后开始';
  }

  async function detectGateways() {
    try {
      const res = await api.get('/api/system/gateways');
      const list = res.gateways || [];
      clear(gwSel);
      gwSel.append(h('option', { value: '' }, list.length ? '检测到的网关…' : '没有检测到默认网关'));
      for (const g of list) gwSel.append(h('option', { value: g.ip }, g.display || g.ip));
      if (list.length) {
        gwSel.value = list[0].ip;
        targetBox.value = list[0].ip;
        toast(`检测到 ${list.length} 个网关`, 'ok', 2000);
      } else {
        toast('没有检测到默认网关', 'warn');
      }
    } catch (err) { toast(err.message, 'bad'); }
  }

  function renderGauges(s) {
    const pps = fmt.pps(s?.pps || 0);
    const rate = fmt.rate(s?.bps || 0);
    const items = [
      ['实时包速', pps.value, pps.unit, 'run'],
      ['实时带宽', rate.value, rate.unit, 'run'],
      ['总包数', fmt.num(s?.packets || 0), '', ''],
      ['总字节', fmt.bytes(s?.bytes || 0), '', ''],
      ['耗时', fmt.hms(s?.elapsed || 0), '', ''],
    ];
    mount(gauges, items.map(([label, value, unit, tone]) =>
      h('div', { class: `gauge ${tone}` },
        h('div', { class: 'label' }, label),
        h('div', null, h('span', { class: 'value' }, value), unit ? h('span', { class: 'unit' }, unit) : null))));
  }

  /* ── 折线图 ── */
  function drawChart() {
    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const g = canvas.getContext('2d');
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    const w = rect.width;
    const hgt = rect.height;
    g.clearRect(0, 0, w, hgt);

    g.strokeStyle = 'rgba(170,205,245,0.08)';
    g.lineWidth = 1;
    for (let i = 1; i < 4; i++) {
      const y = (hgt / 4) * i;
      g.beginPath();
      g.moveTo(0, y);
      g.lineTo(w, y);
      g.stroke();
    }
    const data = state.history;
    if (data.length < 2) {
      g.fillStyle = 'rgba(176,200,232,0.8)';
      g.font = '12px "Segoe UI", sans-serif';
      g.textAlign = 'center';
      g.fillText('开始压测后，这里会画出包速与带宽曲线', w / 2, hgt / 2);
      return;
    }
    const maxPps = Math.max(1, ...data.map((d) => d.pps));
    const maxBps = Math.max(1, ...data.map((d) => d.bps));
    const series = [
      { key: 'pps', max: maxPps, color: '120,230,255' },
      { key: 'bps', max: maxBps, color: '120,180,255' },
    ];
    for (const s of series) {
      g.beginPath();
      data.forEach((d, i) => {
        const x = (i / (data.length - 1)) * w;
        const y = hgt - 8 - (d[s.key] / s.max) * (hgt - 20);
        if (i === 0) g.moveTo(x, y); else g.lineTo(x, y);
      });
      g.strokeStyle = `rgba(${s.color},0.95)`;
      g.lineWidth = 2;
      g.stroke();
      g.lineTo(w, hgt);
      g.lineTo(0, hgt);
      g.closePath();
      const grad = g.createLinearGradient(0, 0, 0, hgt);
      grad.addColorStop(0, `rgba(${s.color},0.22)`);
      grad.addColorStop(1, `rgba(${s.color},0)`);
      g.fillStyle = grad;
      g.fill();
    }
  }

  const ro = new ResizeObserver(() => drawChart());
  ro.observe(canvas);
  ctx.onLeave(() => ro.disconnect());
  requestAnimationFrame(drawChart);

  function onStats(ev) {
    state.history.push({ pps: ev.pps || 0, bps: ev.bps || 0 });
    if (state.history.length > 90) state.history.shift();
    renderGauges(ev);
    drawChart();
  }

  function setRunning(on) {
    startBtn.disabled = on;
    stopBtn.disabled = !on;
  }

  async function start() {
    const target = targetBox.value.trim();
    if (!target) {
      toast('请填写目标 IP', 'warn');
      return;
    }
    const protocol = proto.get();
    const port = portBox.value.trim();
    if (protocol !== 'icmp' && !port) {
      toast('该协议必须填写端口', 'warn');
      return;
    }
    const rate = Number(rateBox.value) || 0;
    if (rate === 0 && /^(127\.|localhost$|::1$)/i.test(target)) {
      toast('回环地址禁止不限速（rate=0），请填写正速率', 'warn');
      return;
    }
    state.history = [];
    clear(logEl);
    statusEl.textContent = '正在启动…';
    setRunning(true);

    const params = {
      target,
      protocol,
      rate,
      duration: Number(durSel.value) || 30,
      concurrency: Number(concRange.value) || 1,
      packet_size: Number(sizeBox.value) || 64,
    };
    if (protocol !== 'icmp') params.port = port;

    const job = new JobRun('traffic_send', params, {
      onEvent(ev) {
        if (state.disposed) return;
        if (ev.type === 'stats') onStats(ev);
        else if (ev.type === 'progress') {
          progressRowSet(ev);
          if (ev.pps || ev.bps) onStats({ pps: ev.pps, bps: ev.bps });
        } else if (ev.type === 'status') statusEl.textContent = ev.text;
        else if (ev.type === 'log') logEl.append(h('div', { class: `logline ${ev.level || 'info'}` }, ev.text));
        else if (ev.type === 'done') statusEl.textContent = ev.message || '';
      },
      onDone(snap) {
        if (state.disposed) return;
        setRunning(false);
        if (snap.status === 'failed') {
          statusEl.textContent = `失败：${snap.error || ''}`;
          toast(snap.error || '压测失败', 'bad');
        } else if (snap.status === 'cancelled') {
          toast('压测已取消', 'warn');
        } else {
          toast('压测已结束', 'ok');
          const r = snap.result || {};
          if (r.note) statusEl.textContent = r.note;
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

  /* 进度条（压测页单独一条，避免与服务端 progress 语义混淆） */
  let progressBar = null;
  function progressRowSet(ev) {
    if (!progressBar) {
      progressBar = h('div', { class: 'progress-row' }, h('div', { class: 'meta' },
        h('span', null, '运行中'), h('span', { class: 'num' }, '')),
        h('div', { class: 'bar' }, h('i')));
      gauges.parentNode.insertBefore(progressBar, gauges);
    }
    const bar = progressBar.querySelector('.bar');
    const fill = bar.querySelector('i');
    const pct = ev.total ? Math.min(100, (ev.done / ev.total) * 100) : 0;
    fill.style.width = `${pct}%`;
    bar.classList.toggle('run', true);
    progressBar.querySelector('.meta span:last-child').textContent = ev.total ? `${ev.done} / ${ev.total}` : '';
  }

  async function startReceiver() {
    const port = Number(rxPort.value) || 5001;
    rxStart.disabled = true;
    rxStop.disabled = false;
    mount(rxStats);
    rxStatus.textContent = `正在监听 0.0.0.0:${port} …`;
    const job = new JobRun('traffic_recv', { port, duration: Number(rxDur.value) || 30 }, {
      onEvent(ev) {
        if (state.disposed) return;
        if (ev.type === 'status') rxStatus.textContent = ev.text;
        else if (ev.type === 'stats') {
          const rate = fmt.rate(ev.bps);
          mount(rxStats,
            badge(`收包 ${fmt.num(ev.packets)}`, 'info'),
            badge(`字节 ${fmt.bytes(ev.bytes)}`, 'info'),
            badge(`${rate.value} ${rate.unit}`, 'accent'),
            badge(fmt.hms(ev.elapsed), ''));
        } else if (ev.type === 'log') rxStatus.textContent = ev.text;
      },
      onDone(snap) {
        rxStart.disabled = false;
        rxStop.disabled = true;
        if (snap.status === 'failed') {
          rxStatus.textContent = `失败：${snap.error || ''}`;
          toast(snap.error || '接收端启动失败', 'bad');
        } else if (snap.status === 'cancelled') {
          rxStatus.textContent = '已停止';
        } else {
          rxStatus.textContent = '监听结束';
        }
      },
      onError(err) { toast(err.message, 'bad'); },
    });
    state.rx = job;
    try {
      await job.start();
    } catch (err) {
      rxStart.disabled = false;
      rxStop.disabled = true;
      rxStatus.textContent = err.message;
      toast(err.message, 'bad');
    }
  }

  ctx.setStatus('流量测试 · 就绪');
}
