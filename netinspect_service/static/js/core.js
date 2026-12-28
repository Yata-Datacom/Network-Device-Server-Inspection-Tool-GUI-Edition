/* 核心库：API 客户端、DOM 工具、格式化、全局状态、任务（Job）事件流
   ────────────────────────────────────────────────────────────────
   对接 netinspectd（契约 docs/INTERFACE_CONTRACT.md §4–§9）。

   鉴权：访问令牌只用于 POST /auth/session 换 HttpOnly 会话 cookie；
        之后所有请求走同源 cookie，令牌不进 URL、不写浏览器存储、不进日志（契约 §8）。

   任务事件：服务端用 {kind: task|device|log|done, state, device, detail, payload, ts}，
        这里归一化成界面认识的词表（status / progress / log / device / done / conn / base /
        section / result / backup / check / summary / probe / ring / stats），
        十个工作区的渲染逻辑因此可以保持不变。 */

const API = '/api';

/* ── 鉴权 ───────────────────────────────────────────────────────── */
let unauthorizedHandler = null;

/** 服务端返回 401 时通知外层弹令牌卡（契约 §8.2：口令永不回显） */
export function onUnauthorized(fn) {
  unauthorizedHandler = fn;
}

/** 用令牌换 HttpOnly 会话 cookie；令牌只在这一刻出现在请求体里 */
export async function signIn(token) {
  const body = JSON.stringify({ token });
  const res = await fetch('/auth/session', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || data.error || '访问令牌无效');
  return true;
}

/** 登出：清掉会话 cookie */
export async function signOut() {
  await fetch('/auth/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
}

async function request(path, { method = 'GET', body } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch(path, {
      method,
      headers,
      credentials: 'same-origin',
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (err) {
    throw new Error('无法连接本地服务（netinspectd 是否已启动？）');
  }
  if (res.status === 401) {
    unauthorizedHandler?.();
    throw new Error('需要访问令牌');
  }
  const data = await res.json().catch(() => ({ error: `响应解析失败（HTTP ${res.status}）` }));
  if (!res.ok) throw new Error(data.detail || data.error || `HTTP ${res.status}`);
  return data;
}

export const api = {
  get: (path) => request(path),
  post: (path, body = {}) => request(path, { method: 'POST', body }),
  del: (path) => request(path, { method: 'DELETE' }),
};

/* ── DOM ─────────────────────────────────────────────────────────── */
function append(el, kids) {
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
}

export function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === 'class') el.className = value;
    else if (key === 'style' && typeof value === 'object') Object.assign(el.style, value);
    else if (key === 'html') el.innerHTML = value;
    else if (key === 'text') el.textContent = value;
    else if (key.startsWith('on') && typeof value === 'function') {
      el.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === 'value' || key === 'checked' || key === 'disabled' || key === 'selected') {
      el[key] = value;
    } else el.setAttribute(key, value === true ? '' : value);
  }
  append(el, kids);
  return el;
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

export function mount(el, ...kids) {
  clear(el);
  append(el, kids);
  return el;
}

/* ── 格式化 ──────────────────────────────────────────────────────── */
export const fmt = {
  num(n) {
    return Number(n || 0).toLocaleString('zh-CN');
  },
  bytes(n) {
    const v = Number(n || 0);
    if (v < 1024) return `${v} B`;
    if (v < 1024 ** 2) return `${(v / 1024).toFixed(1)} KB`;
    if (v < 1024 ** 3) return `${(v / 1024 ** 2).toFixed(1)} MB`;
    return `${(v / 1024 ** 3).toFixed(2)} GB`;
  },
  rate(bytesPerSec) {
    const v = Number(bytesPerSec || 0) * 8;
    if (v < 1000) return { value: v.toFixed(0), unit: 'bps' };
    if (v < 1e6) return { value: (v / 1e3).toFixed(1), unit: 'Kbps' };
    if (v < 1e9) return { value: (v / 1e6).toFixed(2), unit: 'Mbps' };
    return { value: (v / 1e9).toFixed(2), unit: 'Gbps' };
  },
  pps(n) {
    const v = Number(n || 0);
    if (v < 1000) return { value: v.toFixed(0), unit: 'pps' };
    return { value: (v / 1e3).toFixed(1), unit: 'Kpps' };
  },
  duration(sec) {
    const s = Math.max(0, Math.round(Number(sec || 0)));
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
    return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  },
  time(ts) {
    if (!ts) return '—';
    const d = new Date(ts * 1000);
    const p = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
  },
  ago(ts) {
    if (!ts) return '—';
    const agoSec = Date.now() / 1000 - ts;
    if (agoSec < 60) return '刚刚';
    if (agoSec < 3600) return `${Math.floor(agoSec / 60)} 分钟前`;
    if (agoSec < 86400) return `${Math.floor(agoSec / 3600)} 小时前`;
    return `${Math.floor(agoSec / 86400)} 天前`;
  },
  hms(sec) {
    const s = Math.max(0, Math.floor(Number(sec || 0)));
    return `${String(Math.floor(s / 3600)).padStart(2, '0')}:${String(Math.floor((s % 3600) / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
  },
};

export function escapeHtml(text) {
  return String(text ?? '').replace(/[&<>"]/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}

/* ── 设备类型与任务类型 ─────────────────────────────────────────── */
export const DEV_TYPES = [
  { key: 'linux', zh: 'Linux 服务器' },
  { key: 'cisco', zh: '思科' },
  { key: 'huawei', zh: '华为' },
  { key: 'h3c', zh: '华三' },
  { key: 'ruijie', zh: '锐捷' },
];

export const KIND_LABEL = {
  connectivity: '连通性测试',
  inspect_single: '单机巡检',
  inspect_batch: '批量巡检',
  backup: '配置备份',
  baseline: '配置基线',
  traffic_send: '流量发送',
  traffic_recv: '流量接收',
  security_check: '安全核查',
  probe: '主动探测',
  ring_online: '环路两轮采样',
};

/* ── 全局状态 ───────────────────────────────────────────────────── */
export const store = {
  meta: null,
  state: null,
  error: null,
  listeners: new Set(),
  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  },
  notify() {
    for (const fn of this.listeners) fn(this);
  },
  async load() {
    const health = await api.get(`${API}/health`);
    const [profiles, presets, reports, tasks] = await Promise.all([
      api.get(`${API}/profiles`),
      api.get(`${API}/presets`),
      api.get(`${API}/reports`),
      api.get(`${API}/tasks`),
    ]);
    this.meta = {
      studio_version: health.version || '0',
      engine_version: health.version || '0',
      devtypes: DEV_TYPES,
      task_kinds: health.task_kinds || [],
      uptime: health.uptime,
    };
    this.state = {
      counts: {
        profiles: (profiles.profiles || []).length,
        presets: (presets.presets || []).length,
        reports: (reports.reports || []).length,
        backups: 0,
        tasks: (tasks.tasks || []).length,
      },
      profiles: profiles.profiles || [],
      presets: presets.presets || [],
      reports: reports.reports || [],
      jobs: (tasks.tasks || []).map(taskToJob),
      paths: { base: '', reports: 'reports', backups: 'backups', baselines: 'baselines' },
      device_files: [],
    };
    this.error = null;
    this.notify();
    return this;
  },
  async refresh() {
    try {
      await this.load();
      this.error = null;
    } catch (err) {
      this.error = err.message;
    }
    this.notify();
    return this.state;
  },
  devtypeLabel(key) {
    const hit = DEV_TYPES.find((d) => d.key === String(key || '').toLowerCase());
    return hit ? hit.zh : (key || '未知');
  },
};

/** 服务端任务 → 界面任务 */
function taskToJob(t) {
  const started = t.started_at || t.created_at || 0;
  const ended = t.ended_at || 0;
  return {
    id: t.id,
    kind: t.kind,
    title: KIND_LABEL[t.kind] || t.kind,
    status: t.state === 'pending' ? 'starting' : t.state,
    started,
    ended,
    duration: ended && started ? ended - started : 0,
    error: t.error || '',
  };
}

/* ── 任务：SSE 事件流 + 轮询兜底 ────────────────────────────────── */
export const jobRegistry = {
  list: [],
  listeners: new Set(),
  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  },
  notify() {
    for (const fn of this.listeners) fn(this.list);
  },
  add(job) {
    this.list.push(job);
    this.notify();
  },
  finish(job) {
    job.endedAt = Date.now();
    this.notify();
    setTimeout(() => {
      this.list = this.list.filter((j) => j !== job);
      this.notify();
    }, 1500);
  },
  running() {
    return this.list.filter((j) => j.status === 'running' || j.status === 'starting');
  },
  stopAll() {
    for (const job of this.running()) job.stop().catch(() => {});
  },
};

/** 事件归一：服务端事件 → 界面词表 */
function normalizeEvent(ev, kind) {
  const out = [];
  const t = ev.kind;
  if (t === 'task') {
    if (ev.state === 'running') out.push({ type: 'status', text: ev.detail || '' });
    else if (ev.state) out.push({ type: 'done', status: ev.state, message: ev.detail || '' });
    return out;
  }
  if (t === 'log') {
    out.push({ type: 'log', level: ev.state === 'failed' ? 'error' : 'info', text: ev.detail || '' });
    return out;
  }
  if (t === 'done') {
    out.push({ type: 'done', status: ev.state || '', message: ev.detail || '' });
    return out;
  }
  if (t === 'device') {
    const p = ev.payload || {};
    const base = { type: 'device', host: ev.device || p.host || '', status: ev.state || '', detail: ev.detail || '' };
    if (kind === 'connectivity') {
      out.push({ ...base, type: 'conn', rows: [p] });
    } else if (kind === 'baseline') {
      out.push({ ...base, type: 'base', rows: [p] });
    } else if (kind === 'backup') {
      out.push(base);            // 跳过 / 失败也要看得见
      if (p.path) {
        out.push({
          ...base,
          type: 'backup',
          host: ev.device || '',
          path: p.path,
          rel: String(p.path).split(/[\\/]/).pop(),
          chars: p.bytes || 0,
        });
      }
    } else if (kind === 'security_check') {
      out.push(base);
      for (const item of p.items || []) {
        out.push({
          type: 'check',
          host: ev.device || '',
          status: item.status || 'na',
          label: item.label || item.key || '',
          detail: item.detail || [],
          advice: item.advice || '',
        });
      }
    } else if (kind === 'inspect_single' || kind === 'inspect_batch') {
      out.push(base);
      const sections = (p.cmds_output || []).map((c, i) => ({
        index: i + 1,
        title: c.title || `命令 ${i + 1}`,
        cmd: c.title || '',
        text: c.output || '',
        alerts: [],
        flagged: [],
      }));
      out.push({
        type: 'result',
        host: ev.device || p.host || '',
        devtype: p.devtype || '',
        status: p.status || ev.state || '',
        error: p.error || '',
        alerts: p.alerts || [],
        sections,
        stats: alertStats(p.alerts || []),
        duration: 0,
      });
    }
    return out;
  }
  return out;
}

/** 异常按严重度计数（契约 §7.4） */
function alertStats(alerts) {
  const stats = { critical: 0, major: 0, minor: 0 };
  for (const a of alerts || []) {
    const sev = String(a.severity || a.level || a.tone || '').toLowerCase();
    if (sev.includes('critical') || sev.includes('high')) stats.critical += 1;
    else if (sev.includes('major') || sev.includes('medium') || sev.includes('warn')) stats.major += 1;
    else stats.minor += 1;
  }
  return stats;
}

export class JobRun {
  constructor(kind, params, handlers = {}) {
    this.kind = kind;
    this.params = params;
    this.handlers = handlers;
    this.id = null;
    this.title = KIND_LABEL[kind] || kind;
    this.status = 'starting';
    this.error = '';
    this.events = [];
    this.startedAt = Date.now();
    this.result = null;
    this._es = null;
    this._timer = null;
    this._done = false;
    this._lastProgress = '';
  }

  async start() {
    const res = await api.post(`${API}/tasks`, { kind: this.kind, params: this.params });
    this.id = res.task_id;
    this.status = 'running';
    jobRegistry.add(this);
    this._stream();
    this._poll();
    return this;
  }

  /* SSE：事件实时到；任务结束后服务端主动断流 */
  _stream() {
    if (!this.id) return;
    try {
      const es = new EventSource(`${API}/tasks/${this.id}/events`);
      this._es = es;
      es.onmessage = (e) => {
        let ev = null;
        try { ev = JSON.parse(e.data); } catch { return; }
        this._push(ev);
      };
      es.onerror = () => {
        es.close();
        this._es = null;
        if (!this._done) this._check();
      };
    } catch {
      /* 轮询兜底 */
    }
  }

  /* 轮询：进度 + 终态兜底（SSE 不可用时也靠它收尾） */
  async _poll() {
    if (this._done) return;
    try {
      const snap = await api.get(`${API}/tasks/${this.id}`);
      const p = snap.progress || {};
      const key = `${p.done}/${p.total}/${p.pps || 0}/${p.bps || 0}`;
      if (key !== this._lastProgress) {
        this._lastProgress = key;
        this._emit({
          type: 'progress',
          done: p.done || 0,
          total: p.total || 0,
          label: p.current || '',
          pps: p.pps || 0,
          bps: p.bps || 0,
        });
      }
      if (snap.state && snap.state !== 'running' && snap.state !== 'pending') {
        this._finish(snap.state, snap.error || '');
      }
    } catch (err) {
      this._finish('failed', err.message);
      return;
    }
    this._timer = setTimeout(() => this._poll(), 900);
  }

  async _check() {
    try {
      const snap = await api.get(`${API}/tasks/${this.id}`);
      if (snap.state && snap.state !== 'running' && snap.state !== 'pending') {
        this._finish(snap.state, snap.error || '');
      } else {
        this._poll();
      }
    } catch (err) {
      this._finish('failed', err.message);
    }
  }

  _push(ev) {
    this.events.push(ev);
    for (const le of normalizeEvent(ev, this.kind)) this._emit(le);
    if (ev.kind === 'done') this._finish(ev.state || 'ok', ev.detail || '');
  }

  _emit(le) {
    this.handlers.onEvent?.(le, this);
  }

  async _finish(state, error) {
    if (this._done) return;
    this._done = true;
    this.status = state || 'ok';
    this.error = error || '';
    if (this._es) { this._es.close(); this._es = null; }
    if (this._timer) { clearTimeout(this._timer); this._timer = null; }
    let snap = null;
    try {
      snap = await api.get(`${API}/tasks/${this.id}`);
      this.result = snap.result || null;
    } catch { /* 忽略：结果拿不到不影响收尾 */ }
    for (const le of this._finalEvents(this.result)) this._emit(le);
    jobRegistry.finish(this);
    this.handlers.onDone?.({ status: this.status, error: this.error, result: this.result }, this);
  }

  /** 终态：按任务类型补发结果事件（结构化结果在 task.result 里） */
  _finalEvents(result) {
    if (!result) return [];
    const out = [];
    if (this.kind === 'security_check') {
      out.push({ type: 'summary', ...(result.summary || {}) });
    } else if (this.kind === 'probe') {
      out.push({
        type: 'probe',
        kind: result.type || '',
        status: result.status || '',
        summary: result.summary || '',
        data: result.data || {},
        evidence: result.evidence || [],
        durationMs: result.duration_ms || 0,
      });
    } else if (this.kind === 'ring_online') {
      out.push({
        type: 'ring',
        summary: result.summary || {},
        warnings: result.warnings || [],
        faults: result.faults || [],
        alerts: result.alerts || [],
        unsupported: {},
        intervalText: result.interval_text || '',
        devices: result.devices || [],
      });
    } else if (this.kind === 'traffic_send' || this.kind === 'traffic_recv') {
      const st = result.stats || {};
      out.push({
        type: 'stats',
        pps: st.avg_pps || st.pps || 0,
        bps: st.avg_bps || st.bps || 0,
        packets: st.sent_packets ?? st.recv_packets ?? st.packets ?? 0,
        bytes: st.sent_bytes ?? st.bytes ?? 0,
        elapsed: result.duration || 0,
      });
    } else if (this.kind === 'connectivity') {
      out.push({ type: 'conn', rows: result.rows || [], done: true });
    } else if (this.kind === 'baseline') {
      out.push({ type: 'base', rows: result.rows || [], done: true });
    } else if (this.kind === 'backup') {
      out.push({ type: 'backup-summary', saved: result.saved || 0, skipped: result.skipped || 0, dir: result.dir || '' });
    }
    return out;
  }

  async stop() {
    if (!this.id) return;
    await api.post(`${API}/tasks/${this.id}/cancel`);
  }

  /** 导出报告：同步 POST 拿文件名，再由服务端下载（契约 §2.2） */
  async export(format) {
    return api.post(`${API}/reports/export`, { task_id: this.id, format });
  }
}

/* 报告下载链接（文件名来自服务端，前端不拼路径） */
export function reportUrl(name) {
  return `${API}/reports/${encodeURIComponent(name)}`;
}

/* ── 小工具 ─────────────────────────────────────────────────────── */
export function debounce(fn, ms = 200) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}

export function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

export function statusTone(status) {
  const s = String(status || '').toLowerCase();
  if (['ok', 'done', 'success', '通过', '一致', '新基线', '合规', '正常'].includes(s)) return 'ok';
  if (['warning', 'warn', 'ssh 失败', '端口不通', '已变更', '需关注', 'running...'].includes(s)) return 'warn';
  if (['failed', 'fail', 'error', '不可达', '失败', '不合规', 'unreachable', 'bad'].includes(s)) return 'bad';
  if (['running', 'queued', 'starting', '测试中'].includes(s)) return 'run';
  if (['skipped', 'na', '跳过', 'cancelled', '已取消'].includes(s)) return 'idle';
  return 'info';
}
