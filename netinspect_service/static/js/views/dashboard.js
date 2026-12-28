/* 总览：指挥舱 */

import { api, h, mount, clear, store, fmt, statusTone, KIND_LABEL } from '../core.js';
import { icon } from '../icons.js';
import { panel, btn, empty, listItem, statusPill, badge, viewTextFile, downloadReport, toast } from '../ui.js';

const TYPE_COLOR = { linux: '#4f9bff', cisco: '#6fe0ff', huawei: '#7fb8ff', h3c: '#f2c14e', ruijie: '#f2786d' };
export async function render(root, ctx) {
  let disposed = false;
  ctx.onLeave(() => { disposed = true; });

  const hero = panel({ cls: 'hero' });
  const flight = panel({ title: '推荐流程', sub: '从清单到结论的四步' });
  const kpis = h('div', { class: 'grid grid-4' });
  const mapPanel = panel({ title: '设备星图', sub: '来自最近一次任务' });
  const reportPanel = panel({ title: '最近报告', sub: 'reports/' });
  const activityPanel = panel({ title: '任务动态', sub: '最近执行的任务' });

  mount(root,
    h('div', { class: 'deck' }, h('div', { class: 'deck-open' }), hero.el),
    kpis, flight.el, h('div', { class: 'grid grid-2' }, mapPanel.el, reportPanel.el), activityPanel.el);

  function renderHero() {
    const counts = store.state?.counts || {};
    const meta = store.meta || {};
    mount(hero.body,
      h('div', { class: 'hero-grid' },
        h('div', { class: 'row tight' },
          h('span', { class: 'pill run' }, h('span', { class: 'dot' }), '指挥舱就绪'),
          h('span', { class: 'muted truncate' }, 'netinspectd · 本机服务 · 只监听 127.0.0.1')),
        h('h2', { class: 'hero-title' }, '今天要巡检什么？'),
        h('p', { class: 'hero-lead' },
          '从连接档案或设备清单开始，一台或一批设备跑完，异常自动标红；结果进入报告目录，环路与硬件健康单独判定。'),
        h('div', { class: 'hero-actions' },
          btn({ label: '一键巡检', iconName: 'play', variant: 'primary', onClick: quickInspect }),
          btn({ label: '单机巡检', iconName: 'single', onClick: () => ctx.navigate('single') }),
          btn({ label: '批量巡检', iconName: 'batch', onClick: () => ctx.navigate('batch') }),
          btn({ label: '配置备份', iconName: 'backup', onClick: () => ctx.navigate('backup') }),
          btn({ label: '环路告警', iconName: 'ring', onClick: () => ctx.navigate('ring') }),
          btn({ label: '测试中心', iconName: 'testing', onClick: () => ctx.navigate('testing') })),
        h('div', { class: 'hero-counts' },
          `${counts.profiles || 0} 份档案 · ${counts.reports || 0} 份报告 · ${counts.presets || 0} 套预设 · ${counts.tasks || 0} 次任务`),
        h('div', { class: 'fault-block' },
          h('h6', null, '运行环境'),
          h('dl', { class: 'kv' },
            h('dt', null, '服务'), h('dd', null, `netinspectd ${meta.engine_version || ''}`),
            h('dt', null, '任务能力'), h('dd', null, `${(meta.task_kinds || []).length} 种：${(meta.task_kinds || []).join(' / ')}`),
            h('dt', null, '凭据'), h('dd', null, '服务端保险箱（回显恒为 ******）'),
            h('dt', null, '设备类型'), h('dd', null, (meta.devtypes || []).map((d) => d.zh).join(' / '))))));
  }

  function renderFlight() {
    mount(flight.body,
      h('div', { class: 'flight' },
        [
          ['连接档案 / 设备清单', '把常用设备与凭据存好'],
          ['批量或单机巡检', '并行执行，异常自动标红'],
          ['报告导出', 'HTML / CSV / Excel'],
          ['环路告警 / 配置备份', '两轮差分定位故障点'],
        ].map(([title, desc], i) => h('div', { class: 'flight-step' },
          h('div', { class: 'node' }, String(i + 1)),
          h('h5', null, title),
          h('p', null, desc)))));
  }

  function renderKpis() {
    const c = store.state?.counts || {};
    const tiles = [
      { key: 'profiles', label: '连接档案', value: c.profiles, icon: 'profiles', foot: '常用设备与凭据', go: 'profiles' },
      { key: 'reports', label: '最近报告', value: c.reports, icon: 'file', foot: 'reports/ 目录', go: null },
      { key: 'presets', label: '命令预设', value: c.presets, icon: 'terminal', foot: '可复用的命令集', go: 'profiles' },
      { key: 'tasks', label: '任务', value: c.tasks, icon: 'clock', foot: '本次会话执行', go: null },
    ];
    mount(kpis, tiles.map((t) => h('div', {
      class: 'panel kpi-card',
      onClick: () => (t.go ? ctx.navigate(t.go) : reportPanel.el.scrollIntoView({ behavior: 'smooth', block: 'center' })),
    },
      h('div', { class: 'kpi' },
        h('div', { class: 'kpi-top' },
          h('span', { class: 'kpi-label' }, t.label),
          h('span', { class: 'kpi-icon' }, icon(t.icon))),
        h('div', { class: 'kpi-value' }, fmt.num(t.value || 0)),
        h('div', { class: 'kpi-foot' }, t.foot)))));
  }

  function renderReports() {
    const reports = store.state?.reports || [];
    mount(reportPanel.body,
      reports.length
        ? h('div', { class: 'list scroll-y max-h-360' },
            reports.slice(0, 12).map((r) => listItem({
              iconName: r.name.endsWith('.html') ? 'file' : r.name.endsWith('.xlsx') ? 'backup' : 'file',
              name: r.name,
              meta: `${fmt.bytes(r.size)} · ${r.mtime_str || fmt.ago(r.mtime)}`,
              right: h('div', { class: 'row tight' },
                badge((r.name.split('.').pop() || 'FILE').toUpperCase()),
                r.name.endsWith('.html') || r.name.endsWith('.csv')
                  ? btn({ iconName: 'eye', size: 'sm', variant: 'ghost', title: '预览', onClick: () => viewTextFile({ name: r.name, title: r.name }) })
                  : null,
                btn({ iconName: 'download', size: 'sm', variant: 'ghost', title: '下载', onClick: () => downloadReport(r.name) })),
            })))
        : empty({ iconName: 'file', title: '还没有报告', hint: '跑一次批量巡检，导出后报告就会出现在这里',
            action: btn({ label: '去批量巡检', size: 'sm', onClick: () => ctx.navigate('batch') }) }));
  }

  function renderActivity() {
    const jobs = store.state?.jobs || [];
    mount(activityPanel.body,
      jobs.length
        ? h('div', { class: 'list' },
            jobs.slice(0, 8).map((j) => h('div', { class: 'list-item' },
              h('div', { class: 'ico' }, icon('clock')),
              h('div', { class: 'main' },
                h('div', { class: 'name' }, j.title),
                h('div', { class: 'meta' }, `${KIND_LABEL[j.kind] || j.kind} · ${fmt.time(j.started)} · 耗时 ${fmt.duration(j.duration)}`)),
              statusPill(j.status, { running: '运行中', pending: '排队中', ok: '完成', failed: '失败', cancelled: '已取消' }[j.status] || j.status))))
        : empty({ iconName: 'clock', title: '暂无任务', hint: '任何巡检、探测或分析任务执行后都会在这里留下记录' }));
  }

  function quickInspect() {
    // 服务端不提供清单预览接口：直接进批量页填清单路径
    toast('在批量巡检页填入设备清单路径即可开跑', 'info', 2200);
    ctx.navigate('batch');
  }

  /* ── 设备星图 ── */
  async function renderMap() {
    const jobs = store.state?.jobs || [];
    const last = jobs[jobs.length - 1];
    if (!last) {
      mount(mapPanel.body, empty({ iconName: 'network', title: '还没有任务记录', hint: '跑一次巡检或测试后，这里会显示那批设备的分布',
        action: btn({ label: '去批量巡检', size: 'sm', onClick: () => ctx.navigate('batch') }) }));
      return;
    }
    let devices = [];
    try {
      const snap = await api.get(`/api/tasks/${last.id}`);
      const rows = snap?.result?.rows || snap?.result?.results || [];
      devices = rows.map((r) => ({ host: r.host, devtype: r.devtype || r.type || '' }));
    } catch (err) {
      mount(mapPanel.body, empty({ iconName: 'alert', title: '任务明细读取失败', hint: err.message }));
      return;
    }
    if (disposed) return;
    if (!devices.length) {
      mount(mapPanel.body, empty({ iconName: 'network', title: '这次任务没有设备明细', hint: last.title }));
      return;
    }
    mapPanel.head.querySelector('.sub').textContent = `${last.title} · ${devices.length} 台`;
    const canvas = h('canvas');
    const legend = h('div', { class: 'legend' },
      Object.entries(TYPE_COLOR).map(([k, c]) => h('span', null, h('i', { style: { background: c } }), store.devtypeLabel(k))));
    const wrap = h('div', { class: 'starmap', style: { height: '260px' } }, canvas, legend);
    mount(mapPanel.body, wrap);

    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const nodes = layoutNodes(devices);
    let w = 0;
    let hgt = 0;
    let raf = 0;
    let angle = 0;

    const resize = () => {
      const r = wrap.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      w = r.width;
      hgt = r.height;
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(hgt * dpr);
      canvas.getContext('2d').setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    const draw = () => {
      const g = canvas.getContext('2d');
      g.clearRect(0, 0, w, hgt);
      const cx = w / 2;
      const cy = hgt / 2 - 8;
      // 面板是宽屏：轨道走椭圆，正圆会把两侧空间全浪费掉
      const rx = Math.max(40, w / 2 - 74);
      const ry = Math.max(30, hgt / 2 - 44);

      // 轨道
      g.lineWidth = 1;
      for (const ring of nodes.rings) {
        g.strokeStyle = 'rgba(170,205,245,0.07)';
        g.beginPath();
        g.ellipse(cx, cy, ring.r * rx, ring.r * ry, 0, 0, Math.PI * 2);
        g.stroke();
      }

      const pts = nodes.rings.flatMap((ring) => ring.items.map((n) => {
        const a = n.a + angle * (ring.r > 0.5 ? 0.5 : 0.8);
        return { ...n, x: cx + Math.cos(a) * ring.r * rx, y: cy + Math.sin(a) * ring.r * ry };
      }));

      // 连线
      g.strokeStyle = 'rgba(120,180,255,0.12)';
      for (const p of pts) {
        g.beginPath();
        g.moveTo(cx, cy);
        g.lineTo(p.x, p.y);
        g.stroke();
      }

      // 中心
      const grad = g.createRadialGradient(cx, cy, 0, cx, cy, 22);
      grad.addColorStop(0, 'rgba(120,230,255,0.55)');
      grad.addColorStop(1, 'rgba(120,230,255,0)');
      g.fillStyle = grad;
      g.beginPath();
      g.arc(cx, cy, 22, 0, Math.PI * 2);
      g.fill();
      g.fillStyle = '#6fe0ff';
      g.beginPath();
      g.arc(cx, cy, 4, 0, Math.PI * 2);
      g.fill();

      // 节点
      g.font = '11px "Cascadia Mono", Consolas, monospace';
      g.textAlign = 'center';
      for (const p of pts) {
        const color = TYPE_COLOR[p.devtype] || '#b8d0ee';
        const tw = 0.75 + 0.25 * Math.sin(p.phase + angle * 6);
        g.shadowColor = color;
        g.shadowBlur = 10 * tw;
        g.fillStyle = color;
        g.beginPath();
        g.arc(p.x, p.y, 3.4, 0, Math.PI * 2);
        g.fill();
        g.shadowBlur = 0;
        if (pts.length <= 48) {
          g.fillStyle = 'rgba(186,210,242,0.72)';
          g.fillText(p.host, p.x, p.y + 15);
        }
      }
      wrap._pts = pts;
    };
    const loop = () => {
      angle += 0.0016;
      draw();
      raf = requestAnimationFrame(loop);
    };
    resize();
    if (reduced) draw();
    else loop();

    const ro = new ResizeObserver(() => { resize(); if (reduced) draw(); });
    ro.observe(wrap);

    canvas.addEventListener('click', (e) => {
      const r = canvas.getBoundingClientRect();
      const x = e.clientX - r.left;
      const y = e.clientY - r.top;
      const hit = (wrap._pts || []).find((p) => Math.hypot(p.x - x, p.y - y) < 12);
      if (hit) ctx.navigate('batch');
    });
    ctx.onLeave(() => {
      cancelAnimationFrame(raf);
      ro.disconnect();
    });
  }

  function layoutNodes(devices) {
    const rings = [];
    const perRing = [8, 14, 20, 26];
    let rest = [...devices];
    let r = 0.34;
    let idx = 0;
    while (rest.length && idx < 8) {
      const take = rest.slice(0, perRing[idx % perRing.length]);
      rest = rest.slice(take.length);
      const items = take.map((d, i) => ({
        host: d.host,
        devtype: d.devtype,
        a: (i / take.length) * Math.PI * 2 + idx * 0.4,
        phase: Math.random() * Math.PI * 2,
      }));
      rings.push({ r, items });
      r += 0.2;
      idx += 1;
    }
    if (rest.length) {
      const last = rings[rings.length - 1];
      rest.forEach((d, i) => last.items.push({ host: d.host, devtype: d.devtype, a: Math.random() * Math.PI * 2, phase: Math.random() * 6 }));
    }
    // 轨道半径按圈数摊开：只有一圈时也铺满画布，设备少时不至于缩成一小团
    const count = rings.length;
    rings.forEach((ring, i) => {
      ring.r = count === 1 ? 0.62 : 0.44 + (0.94 - 0.44) * (i / (count - 1));
    });
    return { rings };
  }

  function renderAll() {
    renderHero();
    renderFlight();
    renderKpis();
    renderReports();
    renderActivity();
  }

  renderAll();
  await renderMap();
  const off = store.subscribe(() => { if (!disposed) renderAll(); });
  ctx.onLeave(off);
}
