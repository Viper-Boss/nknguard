'use strict';
(() => {
  const form = document.getElementById('subnet-form');
  const field = document.getElementById('subnet-routes');
  const result = document.getElementById('subnet-result');
  const badge = document.getElementById('subnet-state');
  const save = document.getElementById('subnet-save');
  const disable = document.getElementById('subnet-disable');
  const refresh = document.getElementById('subnet-refresh');
  const list = document.getElementById('subnet-devices');
  const changes = document.getElementById('subnet-changes');
  const effective = document.getElementById('subnet-effective');
  const count = document.getElementById('subnet-count');
  let busy = false;
  let stale = true;
  let saved = null;
  const access = new Map(); // Draft selections, never the source for copying.

  const devices = () => saved?.devices || [];
  const tokens = () => field.value.split(/[\s,，]+/).filter(Boolean);
  // The server validates the actual input, including host bits and overlaps.
  const typedRoutes = () => [...new Set(tokens().filter(value => /^\d+(\.\d+){3}\/\d+$/.test(value)))];
  const same = (a, b) => a.length === b.length && a.every(value => b.includes(value));

  function grants() {
    const routes = typedRoutes();
    return devices().filter(device => device.IP)
      .map(device => ({device: device.ID, routes: routes.filter(route => access.get(device.ID).has(route))}))
      .filter(grant => grant.routes.length);
  }

  function dirty() {
    if (!saved?.supported) return false;
    if (field.value !== (saved.routes || []).join('\n')) return true;
    return devices().some(d => !same([...access.get(d.ID)], d.Routes || []));
  }

  function updateControls() {
    const locked = busy || stale || !saved?.supported;
    const selections = grants().length;
    const changed = dirty();
    field.disabled = list.disabled = locked;
    refresh.disabled = busy;
    save.disabled = locked || !selections || (!changed && saved.active);
    disable.disabled = locked || !saved.routes?.length;
    count.textContent = tokens().length + ' / 8';
    changes.parentElement.toggleAttribute('data-pending', changed);
    changes.textContent = stale ? '等待核对授权' : !saved?.supported ? '子网转发不可用' :
      changed ? '未保存 · 已勾选 ' + selections + ' 台设备' :
      saved.active ? '授权已生效' : saved.routes?.length ? '已保存 · 尚未生效' : '子网转发已关闭';
  }

  function note(message, warning = false) {
    result.textContent = message;
    result.toggleAttribute('data-warning', warning);
  }

  function edited() {
    updateControls();
    if (!field.value.trim() && saved.routes?.length) note('要移除全部授权，请点击“关闭转发”。');
    else if (field.value.trim() && !grants().length) note('请为至少一台设备勾选网段。');
    else note(saved.error || '', !!saved.error);
  }

  function element(tag, text, className) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text) el.textContent = text;
    return el;
  }

  function checkbox(label, checked, disabled, description) {
    const row = element('label');
    const check = element('input');
    check.type = 'checkbox';
    check.checked = checked;
    check.disabled = disabled;
    check.setAttribute('aria-label', description);
    row.append(check, element('span', label));
    return {row, check};
  }

  function renderDevices() {
    const routes = typedRoutes();
    list.replaceChildren();
    let activeCount = 0;
    for (const device of devices()) {
      const name = device.Name || device.ID;
      const card = element('div', '', 'subnet-device');
      const top = element('div', '', 'subnet-device-top');
      const identity = element('div');
      identity.append(element('strong', name), element('small', [
        device.IP || '等待设备连接', device.Name && device.ID
      ].filter(Boolean).join(' · ')));
      top.append(identity);
      const live = element('div', '', 'subnet-live');
      const applied = !stale && saved.active && device.IP && device.client_routes;
      if (applied?.length) {
        activeCount++;
        live.append(element('span', '已生效'));
        for (const route of applied) live.append(element('code', route));
        const copy = element('button', '复制路由', 'secondary-button');
        copy.type = 'button';
        copy.setAttribute('aria-label', '复制 ' + name + ' 的已生效路由');
        copy.addEventListener('click', () => copyRoutes(device.ID, card));
        top.append(copy);
      } else {
        live.textContent = stale ? '状态待核对' : device.Selected ? '授权暂未生效' : '尚未授权';
      }
      card.append(top, live);
      if (applied?.length && applied.length < device.Routes.length) {
        card.append(element('div', '已合并包含关系。若只需远端单台设备，可在客户端单独填写其 /32 地址。', 'subnet-note'));
      }
      if (routes.length) {
        const choices = element('div', '', 'subnet-choices');
        const chosen = access.get(device.ID);
        const all = checkbox('全选', false, !device.IP, '为 ' + name + ' 选择全部网段');
        const individual = [];
        const sync = () => {
          const n = routes.filter(route => chosen.has(route)).length;
          all.check.checked = n === routes.length;
          all.check.indeterminate = n > 0 && n < routes.length;
        };
        sync();
        if (routes.length > 1) choices.append(all.row);
        for (const route of routes) {
          const one = checkbox(route, chosen.has(route), !device.IP, name + ' 可访问 ' + route);
          one.check.addEventListener('change', () => {
            one.check.checked ? chosen.add(route) : chosen.delete(route);
            sync();
            edited();
          });
          individual.push(one.check);
          choices.append(one.row);
        }
        all.check.addEventListener('change', () => {
          for (const route of routes) all.check.checked ? chosen.add(route) : chosen.delete(route);
          for (const check of individual) check.checked = all.check.checked;
          edited();
        });
        card.append(choices);
      }
      list.append(card);
    }
    effective.textContent = stale || !saved?.supported ? '' : activeCount + ' 台已生效';
    if (!devices().length && saved?.supported) list.textContent = '暂无可授权设备，请先完成配对并连接一次。';
  }

  function show(state) {
    saved = state;
    stale = false;
    access.clear();
    for (const device of devices()) access.set(device.ID, new Set(device.Routes || []));
    field.value = (state.routes || []).join('\n');
    renderDevices();
    const pending = !state.active && state.routes?.length;
    badge.textContent = state.active ? '已启用' : pending ? '未生效' : state.supported ? '已关闭' : '不可用';
    badge.className = 'pill ' + (state.active ? 'good' : pending ? 'warn' : 'neutral');
    note(state.error || (state.supported ? '' : '此功能适用于启用设备审批的 Linux NAS。'), !!state.error);
  }

  function invalidate(message) {
    stale = true;
    badge.textContent = '待核对';
    badge.className = 'pill warn';
    renderDevices();
    note(message + ' 请重新读取授权。', true);
  }

  async function request(options = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.method ? 30000 : 12000);
    try {
      const response = await dashboardFetch('/api/subnets', {cache: 'no-store', ...options, signal: controller.signal});
      if (!response.ok) {
        const message = (await response.text()).trim() || '操作未完成';
        const error = new Error(message);
        error.status = response.status;
        throw error;
      }
      const state = await response.json();
      if (state.supported && !state.revision) throw new Error('NAS 版本已变化，请刷新网页。');
      return state;
    } finally {
      clearTimeout(timer);
    }
  }

  // Serialize reads, clipboard checks and writes. Never replace an edited
  // draft merely because the user navigated away and came back.
  async function run(action) {
    if (busy) return;
    busy = true;
    updateControls();
    try {
      await action();
    } catch (error) {
      invalidate(error.name === 'AbortError' ? 'NAS 响应超时。' : error.message);
    } finally {
      busy = false;
      updateControls();
    }
  }

  function read(explicit) {
    return run(async () => {
      const state = await request();
      if (dirty()) {
        const changed = saved.revision !== state.revision;
        if (!explicit || !confirm('重新读取会放弃当前未保存的修改，是否继续？')) {
          if (changed) invalidate('授权已变化，当前草稿已保留。');
          else {
            stale = false;
            badge.textContent = state.active ? '已启用' : '未启用';
            badge.className = 'pill ' + (state.active ? 'good' : 'neutral');
            renderDevices();
            note('已核对授权，保留未保存的修改。');
          }
          return;
        }
      }
      show(state);
    });
  }

  function copyRoutes(id, card) {
    if (stale) return;
    return run(async () => {
      const state = await request();
      const device = state.devices?.find(d => d.ID === id);
      const routes = device?.client_routes;
      if (state.revision !== saved.revision || !state.active || !device?.IP || !routes?.length) {
        invalidate('授权已变化，未复制路由。');
        return;
      }
      const text = routes.join('\n');
      const copied = '已复制 ' + (device.Name || id) + ' 的 ' + routes.length + ' 条生效路由';
      try {
        await navigator.clipboard.writeText(text);
        toast(copied);
      } catch {
        // A NAS opened via plain LAN HTTP may have no Clipboard API. Keep
        // the actual authorized text selected if legacy copying also fails.
        let manual = card.querySelector('.subnet-manual');
        if (!manual) {
          manual = element('textarea', '', 'subnet-manual');
          manual.readOnly = true;
          manual.setAttribute('aria-label', '已生效的客户端路由');
          card.append(manual);
        }
        manual.rows = routes.length;
        manual.value = text;
        list.disabled = false;
        manual.focus();
        manual.select();
        try {
          if (document.execCommand('copy')) {
            manual.remove();
            toast(copied);
            return;
          }
        } catch { /* Manual selection remains available. */ }
        toast('已选中生效路由，长按或按 Ctrl+C 复制');
      }
    });
  }

  function apply(close) {
    if (busy || stale || (close ? disable : save).disabled) return;
    if (close && !confirm('关闭转发会清除全部子网授权和当前草稿，确定继续？')) return;
    const body = {revision: saved.revision, routes: close ? '' : field.value, grants: close ? [] : grants()};
    return run(async () => {
      note('正在应用…');
      let state;
      try {
        state = await request({
          method: 'POST', headers: {'Content-Type': 'application/json', 'X-NKNGuard-UI': '1'},
          body: JSON.stringify(body)
        });
      } catch (error) {
        // Input errors keep the editor usable. Even a failed firewall update
        // can change the live state, so verify the revision before retrying.
        if (error.status === 400 && (await request()).revision === saved.revision) {
          note(error.message, true);
          return;
        }
        throw error;
      }
      show(state);
      if (!state.error) note(state.active ? '已保存。复制设备的生效路由后，在客户端添加并重新连接。' : '已关闭子网转发。');
    });
  }

  field.addEventListener('input', () => { renderDevices(); edited(); });
  window.addEventListener('nknguard-subnets-view', () => read(false));
  refresh.addEventListener('click', () => read(true));
  form.addEventListener('submit', event => { event.preventDefault(); apply(false); });
  disable.addEventListener('click', () => apply(true));

  // Receipt of a REKEY message and proof of using it are separate events.
  // Poll only the local status, never initiate a delivery from this page.
  const rotation = {
    form: document.getElementById('rotate-form'),
    submit: document.getElementById('rotation-submit'),
    refresh: document.getElementById('rotation-refresh'),
    password: document.getElementById('rotate-password'),
    summary: document.getElementById('rotation-summary'),
    details: document.getElementById('rotation-details'),
    members: document.getElementById('rotation-members'),
    note: document.getElementById('rotation-note'),
    output: document.getElementById('rotate-result')
  };
  let preview = null;
  let rotating = false;
  let nextCheck = 0;
  const formatTime = value => new Date(value * 1000).toLocaleString('zh-CN', {hour12:false});

  function rotationRow(device) {
    const row = element('li', '', 'rotation-member');
    const identity = element('div');
    identity.append(element('strong', device.name || device.device_id));
    if (device.name) identity.append(element('small', device.device_id));
    const support = device.supported ? '支持按需领取' : '版本待核对，旧版可能需要重新配对';
    let title, hint;
    switch (device.state) {
      case 'ready': title = device.supported ? '支持轮换' : '版本待核对';
        hint = device.supported ? '下次连接时可领取新凭据。' : '建议先升级客户端，旧版可能需要重新配对。'; break;
      case 'confirmed': title = '已确认'; hint = '已验证新凭据 · ' + formatTime(device.confirmed_at); break;
      case 're_pair': title = '需重新配对'; hint = '缺少配对地址，请撤销旧授权后重新扫码。'; break;
      case 'send_failed': title = '发送失败'; hint = '请检查两端 NKN 连接，稍后在客户端重新连接以重试。'; break;
      case 'sent': title = '已发送 · 待确认'; hint = '尚未收到新凭据证明，请让客户端完成重连。'; break;
      case 'new': title = '轮换后配对'; hint = '不计入上次轮换进度。' + support + '。'; break;
      default: title = '等待连接'; hint = support + '。请在客户端连接这台 NAS。';
    }
    const badge = element('span', title, 'rotation-badge');
    badge.setAttribute('data-state', device.state);
    row.append(identity, badge, element('span', hint, 'rotation-help'));
    return row;
  }

  function rotationMessage(message, warning = false) {
    rotation.output.textContent = message;
    rotation.output.toggleAttribute('data-warning', warning);
  }

  function rotationControls() {
    rotation.refresh.disabled = rotating || !!preview?.reloading;
    rotation.submit.disabled = rotating || !preview?.supported || !preview?.revision || !!preview?.reloading;
    rotation.password.disabled = rotation.submit.disabled;
  }

  function renderRotation(state) {
    const devices = state.devices || [];
    const tracked = devices.filter(d => d.state !== 'new');
    const confirmed = tracked.filter(d => d.state === 'confirmed').length;
    const repair = devices.filter(d => !d.bound).length;
    const failed = devices.filter(d => d.state === 'send_failed').length;
    const unknown = devices.filter(d => d.bound && !d.supported && d.state !== 'confirmed').length;
    rotation.members.replaceChildren();
    rotation.members.toggleAttribute('data-many', devices.length > 8);
    rotation.summary.textContent = !state.supported ? '仅开启审批的 NAS 可轮换凭据' :
      state.reloading ? '凭据已写入，正在重新加载服务' :
      state.rotated_at ? '上次轮换 · 已确认 ' + confirmed + ' / ' + tracked.length + ' 台' :
      '本次轮换将影响 ' + devices.length + ' 台已授权设备';
    const details = [];
    if (state.rotated_at) details.push(formatTime(state.rotated_at), '当前授权 ' + devices.length + ' 台');
    if (repair) details.push(repair + ' 台需重新配对');
    if (unknown) details.push(unknown + ' 台版本待核对');
    if (failed) details.push(failed + ' 台发送失败');
    rotation.details.textContent = details.join(' · ');
    for (const device of devices) rotation.members.append(rotationRow(device));
    rotation.note.textContent = state.warning || (!state.supported ? '' : state.rotated_at ?
      '仅在验证新凭据后计入确认，不代表设备当前在线。重试请在客户端重连，无需再次轮换。' :
      '离线设备下次连接时按需领取新凭据。NAS 不会主动向离线设备发送。');
    rotation.note.toggleAttribute('data-warning', !!state.warning);
    nextCheck = state.rotated_at && confirmed + repair < tracked.length ? Date.now() + 15000 : 0;
  }

  async function readRotation() {
    if (rotating || preview?.reloading) return;
    rotating = true;
    rotationControls();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const response = await dashboardFetch('/api/admin/rotate', {cache:'no-store', signal:controller.signal});
      if (!response.ok) throw new Error();
      const state = await response.json();
      if (state.supported && (!state.revision || (state.devices && !Array.isArray(state.devices)))) throw new Error();
      if (preview && state.revision !== preview.revision) {
        rotation.password.value = '';
        rotationMessage('授权设备或凭据有变化，请重新核对。', true);
      } else if (!preview) rotationMessage('');
      renderRotation(state);
      preview = state;
    } catch {
      preview = null;
      nextCheck = 0;
      rotation.password.value = '';
      rotation.members.replaceChildren();
      rotation.summary.textContent = '无法核对当前授权';
      rotation.details.textContent = rotation.note.textContent = '';
      rotationMessage('请检查 NAS 连接与密钥目录后点击“刷新进度”重试。', true);
    } finally {
      clearTimeout(timeout);
      rotating = false;
      rotationControls();
    }
  }

  rotation.refresh.addEventListener('click', readRotation);
  document.querySelector?.('[data-view="security"]')?.addEventListener('click', readRotation);
  window.addEventListener('nknguard-status', () => {
    if (nextCheck && !document.hidden && document.getElementById('security').classList.contains('active') &&
        !rotation.password.value && Date.now() >= nextCheck) readRotation();
  });

  rotation.form.addEventListener('submit', async event => {
    event.preventDefault();
    if (rotating || rotation.submit.disabled || !preview?.revision || !rotation.password.value) return;
    const devices = preview.devices || [];
    const repair = devices.filter(d => !d.bound).length;
    if (!confirm('确认轮换网络凭据？将影响 ' + devices.length + ' 台设备，其中 ' + repair +
      ' 台需重新配对。当前连接会中断。请先撤销不再信任的设备。')) {
      rotation.password.value = '';
      return;
    }
    const body = JSON.stringify({current:rotation.password.value, revision:preview.revision});
    rotation.password.value = '';
    rotating = true;
    rotationControls();
    rotationMessage('正在轮换，请勿重复提交…');
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 20000);
    try {
      const response = await dashboardFetch('/api/admin/rotate', {
        method:'POST', headers:{'Content-Type':'application/json','X-NKNGuard-UI':'1'},
        body, signal:controller.signal
      });
      if (response.status === 204) {
        preview.reloading = true;
        nextCheck = 0;
        rotationMessage('凭据已轮换，服务正在重新加载。请稍后重新登录查看逐台进度。');
      } else if (response.status === 403) {
        rotationMessage('管理密码不正确或会话已失效，请核对后重试。', true);
      } else if (response.status === 429) {
        rotationMessage('尝试过于频繁，请稍后重试。', true);
      } else if (response.status === 409) {
        preview = null;
        nextCheck = 0;
        rotationMessage((await response.text()).trim() + '。请先刷新进度。', true);
      } else throw new Error();
    } catch {
      preview = null;
      nextCheck = 0;
      rotationMessage('未收到轮换结果，请重新登录或刷新进度核对后再操作。', true);
    } finally {
      clearTimeout(timeout);
      rotating = false;
      rotationControls();
    }
  });

})();
