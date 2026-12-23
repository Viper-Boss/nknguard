'use strict';
(() => {
  const form = document.getElementById('subnet-form');
  const field = document.getElementById('subnet-routes');
  const result = document.getElementById('subnet-result');
  const badge = document.getElementById('subnet-state');
  const save = document.getElementById('subnet-save');
  const disable = document.getElementById('subnet-disable');
  let busy = false;

  function show(state) {
    const list = document.getElementById('subnet-devices');
    list.replaceChildren();
    for (const device of state.devices || []) {
      const row = document.createElement('label');
      const check = document.createElement('input');
      check.type = 'checkbox';
      check.value = device.ID;
      check.checked = device.Selected;
      check.disabled = !device.IP;
      const label = document.createElement('span');
      label.textContent = [device.Name, device.ID, device.IP || '等待设备连接'].filter(Boolean).join(' · ');
      row.append(check, label);
      list.append(row);
    }
    if (!list.childElementCount) list.textContent = '暂无可授权设备，请先完成配对并连接一次。';
    field.value = (state.routes || []).join('\n');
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

  async function apply(routes) {
    if (busy) return;
    busy = true;
    save.disabled = disable.disabled = true;
    result.textContent = '正在应用…';
    try {
      const response = await dashboardFetch('/api/subnets', {
        method: 'POST', headers: {'Content-Type': 'application/json', 'X-NKNGuard-UI': '1'},
        body: JSON.stringify({routes, devices: Array.from(form.querySelectorAll('input:checked:not(:disabled)'), input => input.value)})
      });
      if (!response.ok) throw new Error((await response.text()).trim());
      const state = await response.json();
      show(state);
      result.textContent = state.active ? '已保存。客户端添加相同的网段后即可访问。' : '已关闭子网转发。';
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
