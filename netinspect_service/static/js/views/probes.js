/* 主动探测：ICMP / 跨 VLAN / DNS / DHCP / ARP（netinspectd probe） */

import { h, mount, clear, JobRun, fmt } from '../core.js';
import { icon } from '../icons.js';
import { panel, btn, field, input, statusPill, badge, empty, toast, kv } from '../ui.js';

const CARDS = [
  {
    kind: 'icmp', title: 'ICMP 连通性', desc: '系统 ping，不需要管理员权限', icon: 'zap',
    fields: [{ key: 'target', label: '目标 IP / 域名', placeholder: '192.168.1.1', required: true },
      { key: 'count', label: '发包个数', value: '4' },
      { key: 'timeout', label: '超时（秒）', value: '2' }],
  },
  {
    kind: 'vlan', title: '跨 VLAN 连通性', desc: '验证两个网段之间到底通不通', icon: 'network',
    fields: [{ key: 'target', label: '跨 VLAN 目标 IP', placeholder: '10.20.30.40', required: true },
      { key: 'count', label: '发包个数', value: '4' },
      { key: 'timeout', label: '超时（秒）', value: '2' }],
    note: '跨网段时包会走网关，ARP 环节拿不到目标 MAC，属正常现象',
  },
  {
    kind: 'dns', title: 'DNS 重定向探测', desc: 'UDP 53 直连指定 DNS，不走系统解析', icon: 'search',
    fields: [{ key: 'dns_server', label: 'DNS 服务器 IP', placeholder: '114.114.114.114', required: true },
      { key: 'domain', label: '查询域名', value: 'www.baidu.com' },
      { key: 'expected_ip', label: '预期 IP（可选）', placeholder: '留空则不比对' },
      { key: 'timeout', label: '超时（秒）', value: '5' }],
  },
  {
    kind: 'dhcp', title: 'DHCP 抢答探测', desc: '广播 Discover，收集网段内所有应答者', icon: 'plug',
    fields: [{ key: 'timeout', label: '等待时长（秒）', value: '6' }],
    note: '超过 1 个应答者说明有人私接路由器；广播发送可能需要管理员权限',
  },
  {
    kind: 'arp', title: 'ARP 冲突 / 欺骗', desc: '多次采样同一 IP 对应的 MAC', icon: 'link',
    fields: [{ key: 'ip', label: '目标 IP', placeholder: '网关或疑似冲突地址', required: true },
      { key: 'repeat', label: '采样轮数', value: '3' },
      { key: 'timeout', label: '超时（秒）', value: '2' }],
    note: 'ARP 只能解析同网段设备；跨网段目标会提示走网关路由',
  },
];

export async function render(root, ctx) {
  const state = { jobs: new Map(), disposed: false };
  ctx.onLeave(() => { state.disposed = true; });

  const grid = h('div', { class: 'probe-grid' });
  mount(root, grid);

  for (const spec of CARDS) {
    const inputs = {};
    const fields = spec.fields.map((f) => {
      const box = input({ value: f.value || '', placeholder: f.placeholder || '', mono: true });
      inputs[f.key] = box;
      return field({ label: f.label, required: f.required, control: box });
    });
    const result = h('div', { class: 'col' });
    const runBtn = btn({ label: '探测', iconName: 'play', variant: 'primary', size: 'sm', onClick: () => run(spec, inputs, result, runBtn) });
    const p = panel({
      title: spec.title,
      sub: spec.desc,
      headExtra: h('span', { class: 'kpi-icon' }, icon(spec.icon)),
      body: h('div', { class: 'probe-card' },
        h('div', { class: 'form-grid' }, fields),
        spec.note ? h('div', { class: 'field-hint' }, spec.note) : null,
        h('div', { class: 'row' }, runBtn),
        result),
    });
    grid.append(p.el);
    mount(result, empty({ iconName: spec.icon, title: '尚未探测', hint: spec.desc }));
  }

  async function run(spec, inputs, result, runBtn) {
    const params = { type: spec.kind };
    for (const [key, box] of Object.entries(inputs)) {
      const value = box.value.trim();
      if (key === 'count' || key === 'repeat' || key === 'timeout') params[key] = Number(value) || undefined;
      else params[key] = value;
    }
    const required = spec.fields.filter((f) => f.required && !inputs[f.key].value.trim());
    if (required.length) {
      toast(`请填写：${required.map((f) => f.label).join('、')}`, 'warn');
      return;
    }
    runBtn.disabled = true;
    mount(result, h('div', { class: 'row tight' }, h('span', { class: 'dot-live' }), h('span', { class: 'dim' }, '探测中…')));

    const job = new JobRun('probe', params, {
      onEvent(ev) {
        if (state.disposed) return;
        if (ev.type === 'probe') mount(result, renderProbe(ev));
      },
      onDone(snap) {
        runBtn.disabled = false;
        if (snap.status === 'failed') {
          mount(result, h('div', { class: 'alert-line critical' }, icon('alert', 14), h('span', null, snap.error || '探测失败')));
          toast(snap.error || '探测失败', 'bad');
        }
      },
      onError(err) { toast(err.message, 'bad'); },
    });
    state.jobs.set(spec.kind, job);
    try {
      await job.start();
    } catch (err) {
      runBtn.disabled = false;
      mount(result, h('div', { class: 'alert-line critical' }, icon('alert', 14), h('span', null, err.message)));
      toast(err.message, 'bad');
    }
  }

  function renderProbe(ev) {
    const d = ev.data || {};
    const status = ev.status || 'na';
    const tone = { ok: 'ok', warn: 'warn', fail: 'bad', na: 'idle' }[status] || 'info';
    const head = h('div', { class: 'row tight' },
      statusPill(tone, ev.summary || status),
      badge(`${fmt.num(ev.durationMs || 0)} ms`, ''));

    if (ev.kind === 'icmp' || ev.kind === 'vlan') {
      const rtts = d.rtts_ms || [];
      const max = Math.max(1, ...rtts);
      const avg = d.avg_rtt_ms ?? (rtts.length ? rtts.reduce((a, b) => a + b, 0) / rtts.length : 0);
      return h('div', { class: 'col', style: { gap: '10px' } },
        h('div', { class: 'row tight' },
          statusPill(d.reachable ? 'ok' : 'failed', d.reachable ? '可达' : '不可达'),
          badge(d.target || '—', 'info'),
          rtts.length ? badge(`平均 ${Number(avg).toFixed(1)} ms`, 'accent') : null,
          rtts.length ? badge(`最大 ${Math.max(...rtts).toFixed(0)} ms`, '') : null),
        rtts.length
          ? h('div', { class: 'rtt-bars' }, rtts.map((r) => h('i', { style: { height: `${Math.max(8, (r / max) * 100)}%` }, title: `${r} ms` })))
          : null,
        d.err ? h('div', { class: 'alert-line' }, icon('alert', 14), h('span', null, d.err)) : null,
        rtts.length ? kv(rtts.map((r, i) => [`第 ${i + 1} 包`, `${r} ms`])) : null,
        head);
    }

    if (ev.kind === 'dns') {
      return h('div', { class: 'col', style: { gap: '10px' } },
        h('div', { class: 'row tight' },
          statusPill(tone, { ok: '解析正常', warn: '疑似被重定向', fail: '查询失败', na: '参数错误' }[status] || status),
          d.rtt_ms ? badge(`${d.rtt_ms} ms`, 'accent') : null,
          badge(`${d.dns_server || '—'} → ${d.domain || '—'}`, 'info')),
        (d.answers || []).length
          ? kv(d.answers.map((ip, i) => [`A 记录 ${i + 1}`, ip]))
          : h('div', { class: 'muted' }, '没有拿到 A 记录'),
        d.expected_ip ? h('div', { class: 'muted' }, `预期 IP：${d.expected_ip}`) : null,
        d.err ? h('div', { class: `alert-line${status === 'fail' ? ' critical' : ''}` }, icon('alert', 14), h('span', null, d.err)) : null,
        head);
    }

    if (ev.kind === 'dhcp') {
      const servers = d.servers || [];
      if (status === 'fail' && !servers.length) {
        return h('div', { class: 'col', style: { gap: '8px' } },
          h('div', { class: 'alert-line critical' }, icon('alert', 14), h('span', null, ev.summary || 'DHCP 探测失败')),
          head);
      }
      return h('div', { class: 'col', style: { gap: '10px' } },
        h('div', { class: 'row tight' },
          statusPill(servers.length > 1 ? 'warning' : 'ok', servers.length > 1 ? `发现 ${servers.length} 个应答者` : '只有 1 个应答者')),
        servers.length > 1
          ? h('div', { class: 'alert-line critical' }, icon('alert', 14),
              h('span', null, '有多个 DHCP 服务器同时应答——大概率有人私接了路由器，终端会拿到错误地址'))
          : null,
        h('div', { class: 'table-wrap' },
          h('table', { class: 'tbl' },
            h('thead', null, h('tr', null, ['服务器', '分配给本机', '网关', 'DNS', '时延'].map((t) => h('th', null, t)))),
            h('tbody', null, servers.map((s) => h('tr', null,
              h('td', { class: 'mono' }, s.ip || '—'),
              h('td', { class: 'mono' }, s.yiaddr || '—'),
              h('td', { class: 'mono' }, s.router || '—'),
              h('td', { class: 'mono' }, s.dns || '—'),
              h('td', { class: 'num' }, s.rtt ? `${s.rtt} ms` : '—')))))),
        head);
    }

    if (ev.kind === 'arp') {
      const macs = d.macs || [];
      return h('div', { class: 'col', style: { gap: '10px' } },
        h('div', { class: 'row tight' },
          statusPill(tone, { ok: 'MAC 稳定', warn: '需要关注', fail: '不可达' }[status] || status),
          badge(d.ip || '—', 'info'),
          badge(`${macs.length} 个 MAC`, macs.length > 1 ? 'bad' : 'ok')),
        macs.length ? kv(macs.map((m, i) => [`MAC ${i + 1}`, m])) : h('div', { class: 'muted' }, '本机 ARP 表里没有这个 IP 的条目'),
        d.err ? h('div', { class: `alert-line${status === 'fail' ? ' critical' : ''}`, style: { whiteSpace: 'pre-wrap' } },
          icon('alert', 14), h('span', null, d.err)) : null,
        head);
    }

    return h('div', { class: 'col' }, head, h('div', { class: 'muted' }, '未知探测类型'));
  }

  ctx.setStatus('主动探测 · 就绪');
}
