'use strict';
(() => {
  const form = document.getElementById('subnet-form');
  const field = document.getElementById('subnet-routes');
  const result = document.getElementById('subnet-result');
  const badge = document.getElementById('subnet-state');
  const save = document.getElementById('subnet-save');
  const disable = document.getElementById('subnet-disable');
  let busy = false;

  let devices = [];
  const access = new Map(); // device ID -> chosen networks

  // The networks as typed; the server has the final say on their validity.
  const typedRoutes = () => [...new Set(field.value.split(/[\s,，]+/).filter(value => /^\d+(\.\d+){3}\/\d+$/.test(value)))];

  function checkbox(label, checked, disabled) {
    const row = document.createElement('label');
    const check = document.createElement('input');
    check.type = 'checkbox';
    check.checked = checked;
    check.disabled = disabled;
    const text = document.createElement('span');
    text.textContent = label;
    row.append(check, text);
    return {row, check};
  }

  function renderDevices() {
    const list = document.getElementById('subnet-devices');
    const routes = typedRoutes();
    list.replaceChildren();
    for (const device of devices) {
      const chosen = access.get(device.ID);
      const count = routes.filter(route => chosen.has(route)).length;
      const card = document.createElement('div');
      card.className = 'subnet-device';
      const name = [device.Name, device.ID, device.IP || '等待设备连接'].filter(Boolean).join(' · ');
      const all = checkbox(name, count > 0 && count === routes.length, !device.IP || !routes.length);
      all.check.indeterminate = count > 0 && count < routes.length;
      all.check.addEventListener('change', () => {
        for (const route of routes) all.check.checked ? chosen.add(route) : chosen.delete(route);
        renderDevices();
      });
      card.append(all.row);
      const choices = document.createElement('div');
      choices.className = 'subnet-choices';
      for (const route of routes) {
        const one = checkbox(route, chosen.has(route), !device.IP);
        one.check.setAttribute('aria-label', `${device.Name || device.ID} 可访问 ${route}`);
        one.check.addEventListener('change', () => {
          one.check.checked ? chosen.add(route) : chosen.delete(route);
          const now = routes.filter(value => chosen.has(value)).length;
          all.check.checked = now === routes.length;
          all.check.indeterminate = now > 0 && now < routes.length;
        });
        choices.append(one.row);
      }
      card.append(choices);
      list.append(card);
    }
    if (!devices.length) list.textContent = '暂无可授权设备，请先完成配对并连接一次。';
  }
  field.addEventListener('input', renderDevices);

  function show(state) {
    devices = state.devices || [];
    access.clear();
    for (const device of devices) access.set(device.ID, new Set(device.Routes || []));
    field.value = (state.routes || []).join('\n');
    renderDevices();
    field.disabled = save.disabled = !state.supported;
    disable.disabled = !state.supported || !(state.active || field.value);
    const pending = !state.active && state.error && (state.routes || []).length > 0;
    badge.textContent = state.active ? '已启用' : pending ? '未生效' : state.supported ? '已关闭' : '不可用';
    badge.className = 'pill ' + (state.active ? 'good' : 'neutral');
    result.textContent = state.error || (state.supported ? '' : '此功能适用于启用设备审批的 Linux NAS。');
  }

  window.addEventListener('nknguard-subnets-view', async () => {
    if (busy) return;
    try {
      const response = await dashboardFetch('/api/subnets', {cache: 'no-store'});
      if (!response.ok) throw new Error('读取子网状态失败');
      show(await response.json());
    } catch (error) { result.textContent = error.message; }
  });

  function grants() {
    const routes = typedRoutes();
    return devices.filter(device => device.IP)
      .map(device => ({device: device.ID, routes: routes.filter(route => access.get(device.ID).has(route))}))
      .filter(grant => grant.routes.length);
  }

  async function apply(routes) {
    if (busy) return;
    busy = true;
    save.disabled = disable.disabled = true;
    result.textContent = '正在应用…';
    try {
      const response = await dashboardFetch('/api/subnets', {
        method: 'POST', headers: {'Content-Type': 'application/json', 'X-NKNGuard-UI': '1'},
        body: JSON.stringify({routes, grants: routes ? grants() : []})
      });
      if (!response.ok) throw new Error((await response.text()).trim());
      const state = await response.json();
      show(state);
      result.textContent = state.active ? '已保存。客户端添加自己获准的网段后即可访问。' : '已关闭子网转发。';
    } catch (error) {
      result.textContent = error.message;
      save.disabled = disable.disabled = false;
    } finally { busy = false; }
  }

  document.getElementById('rotate-form').addEventListener('submit', async event => {
    event.preventDefault();
    if (!confirm('确认轮换网络凭据？当前连接会中断。请先撤销不再信任的设备。')) return;
    const output = document.getElementById('rotate-result');
    const password = document.getElementById('rotate-password');
    const button = event.target.querySelector('button');
    button.disabled = true;
    try {
      const response = await dashboardFetch('/api/admin/rotate', {
        method: 'POST', headers: {'Content-Type':'application/json','X-NKNGuard-UI':'1'},
        body: JSON.stringify({current:password.value})
      });
      if (!response.ok) throw new Error((await response.text()).trim());
      output.textContent = '凭据已轮换，服务正在重新加载，请稍后重新登录。';
    } catch (error) { output.textContent = error.message; button.disabled = false; }
    finally { password.value = ''; }
  });

  form.addEventListener('submit', event => { event.preventDefault(); apply(field.value); });
  disable.addEventListener('click', () => apply(''));
})();
