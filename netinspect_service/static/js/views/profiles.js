/* 连接档案与命令预设（netinspectd /api/profiles、/api/presets） */

import { h, mount, store } from '../core.js';
import { icon } from '../icons.js';
import {
  panel, btn, field, input, select, empty, toast, badge, modal, confirmDialog, term,
} from '../ui.js';

export async function render(root, ctx) {
  let disposed = false;
  ctx.onLeave(() => { disposed = true; });

  const profilesEl = h('div', { class: 'grid grid-3' });
  const presetsEl = h('div', { class: 'list' });

  const profilePanel = panel({
    title: '连接档案',
    sub: '口令由服务端加密保存（Windows DPAPI），列表回显恒为 ******',
    actions: [btn({ label: '新建档案', iconName: 'plus', variant: 'primary', size: 'sm', onClick: () => editProfile(null) })],
    body: profilesEl,
  });
  const presetPanel = panel({
    title: '命令预设',
    sub: '在单机巡检页保存',
    body: presetsEl,
  });

  mount(root, profilePanel.el, presetPanel.el);
  render();

  function render() {
    const profiles = store.state?.profiles || [];
    mount(profilesEl, profiles.length
      ? profiles.map((p) => h('div', { class: 'panel flat' },
          h('div', { class: 'panel-body col', style: { gap: '10px' } },
            h('div', { class: 'row', style: { justifyContent: 'space-between' } },
              h('div', { class: 'row tight' },
                h('span', { class: 'kpi-icon' }, icon('plug')),
                h('strong', null, p.name)),
              badge(store.devtypeLabel(p.devtype))),
            h('div', { class: 'kv' },
              h('dt', null, '主机'), h('dd', null, `${p.host}:${p.port}`),
              h('dt', null, '用户'), h('dd', null, p.user),
              h('dt', null, '口令'), h('dd', null,
                p.password === '******' ? `已加密保存${p._kind ? '（' + p._kind + '）' : ''}` : '未保存')),
            h('div', { class: 'row tight' },
              btn({ label: '去巡检', iconName: 'play', size: 'sm', onClick: () => ctx.navigate('single') }),
              btn({ label: '编辑', iconName: 'edit', size: 'sm', variant: 'ghost', onClick: () => editProfile(p) }),
              btn({ iconName: 'trash', size: 'sm', variant: 'ghost', title: '删除', onClick: () => removeProfile(p) })))))
      : empty({ iconName: 'profiles', title: '还没有连接档案', hint: '把常用设备存成档案，巡检时一键填入；口令由服务端加密保存',
          action: btn({ label: '新建档案', iconName: 'plus', onClick: () => editProfile(null) }) }));

    const presets = store.state?.presets || [];
    mount(presetsEl, presets.length
      ? presets.map((p) => h('div', { class: 'list-item' },
          h('div', { class: 'ico' }, icon('terminal')),
          h('div', { class: 'main' },
            h('div', { class: 'name' }, p.name),
            h('div', { class: 'meta' }, `${store.devtypeLabel(p.devtype)} · ${Object.keys(p.cmds || {}).length} 条命令`)),
          h('div', { class: 'row tight' },
            btn({ iconName: 'eye', size: 'sm', variant: 'ghost', title: '查看命令', onClick: () => viewPreset(p) }),
            btn({ iconName: 'trash', size: 'sm', variant: 'ghost', title: '删除', onClick: () => removePreset(p) }))))
      : empty({ iconName: 'terminal', title: '还没有命令预设', hint: '在单机巡检页编辑好命令集后点「存为预设」' }));
  }

  function editProfile(p) {
    const nameBox = input({ value: p?.name || '', placeholder: '例如 核心交换机-1' });
    const hostBox = input({ value: p?.host || '', mono: true, placeholder: '192.168.1.1' });
    const portBox = input({ value: String(p?.port || 22), mono: true });
    const userBox = input({ value: p?.user || '', placeholder: 'admin' });
    const pwdBox = input({ type: 'password', placeholder: p ? '编辑时需重新输入口令' : '登录口令' });
    const devSel = select({
      options: (store.meta?.devtypes || []).map((d) => ({ value: d.key, label: d.zh })),
      value: p?.devtype || 'huawei',
    });
    const m = modal({
      title: p ? `编辑档案 · ${p.name}` : '新建连接档案',
      body: h('div', { class: 'form-grid' },
        field({ label: '名称', required: true, control: nameBox, span: true }),
        field({ label: '主机 / IP', required: true, control: hostBox }),
        field({ label: '端口', control: portBox }),
        field({ label: '用户名', required: true, control: userBox }),
        field({ label: '密码', required: true, control: pwdBox, hint: p ? '服务端不回显也不保留旧口令，保存前需重新输入' : '' }),
        field({ label: '设备类型', control: devSel, span: true })),
      actions: [
        btn({ label: '取消', variant: 'ghost', onClick: () => m.close() }),
        btn({ label: '保存', variant: 'primary', onClick: async () => {
          const name = nameBox.value.trim();
          const password = pwdBox.value;
          if (!name || !hostBox.value.trim() || !userBox.value.trim() || !password) {
            toast('名称、主机、用户名与口令都要填', 'warn');
            return;
          }
          try {
            await ctx.api.post('/api/profiles', {
              name,
              host: hostBox.value.trim(),
              port: Number(portBox.value) || 22,
              user: userBox.value.trim(),
              password,
              devtype: devSel.value,
            });
            pwdBox.value = '';
            await ctx.refresh();
            if (!disposed) render();
            toast('档案已保存', 'ok');
            m.close();
          } catch (err) { toast(err.message, 'bad'); }
        } }),
      ],
    });
    nameBox.focus();
  }

  async function removeProfile(p) {
    const ok = await confirmDialog({ title: '删除档案', message: `确定删除「${p.name}」？保存的口令会一并删除。`, ok: '删除', danger: true });
    if (!ok) return;
    try {
      await ctx.api.del(`/api/profiles/${encodeURIComponent(p.name)}`);
      await ctx.refresh();
      if (!disposed) render();
      toast('档案已删除', 'ok');
    } catch (err) { toast(err.message, 'bad'); }
  }

  function viewPreset(p) {
    const text = Object.entries(p.cmds || {}).map(([t, c]) => `${t}::${c}`).join('\n');
    const m = modal({
      title: `预设 · ${p.name}`,
      wide: true,
      body: term(text, { cls: 'max-h-520' }),
      actions: [btn({ label: '关闭', variant: 'ghost', onClick: () => m.close() })],
    });
  }

  async function removePreset(p) {
    const ok = await confirmDialog({ title: '删除预设', message: `确定删除预设「${p.name}」？`, ok: '删除', danger: true });
    if (!ok) return;
    try {
      await ctx.api.del(`/api/presets/${encodeURIComponent(p.name)}`);
      await ctx.refresh();
      if (!disposed) render();
      toast('预设已删除', 'ok');
    } catch (err) { toast(err.message, 'bad'); }
  }

  ctx.setStatus('连接档案 · 就绪');
}
