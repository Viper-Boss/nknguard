const byId = id => document.getElementById(id);
const setText = (id, value) => { byId(id).textContent = value ?? '—'; };
const pathLabel = path => ({'direct-wg':'WireGuard 直连','nkn-relay':'NKN 中继','none':'等待连接'})[path] || '等待连接';
const stateLabel = state => ({'DIRECT':'已直连','RELAY':'已中继','PUNCHING':'正在打洞','RELAY_CONNECTING':'建立中继','OFFLINE':'离线'})[state] || '连接中';
function connectionLabel(peer) {
  const title = peer.health?.connection_label || ({
    reconnecting: '正在重连', connecting: '正在连接', disconnected: '已断开', idle: '等待客户端连接'
  })[peer.connection_phase] || stateLabel(peer.state);
  return hasRecoveryClock(peer) ? `${title} · ${peer.recovery_remaining_seconds} 秒` : title;
}
const natLabel = value => ({'endpoint-independent':'映射稳定','address-dependent':'映射随目标变化','open':'公网 · 无地址转换','unknown':'尚未测定'})[value] || '未知';
const natHint = value => ({'endpoint-independent':'端点无关映射 · 具体锥型待测定','address-dependent':'映射受限 · 可能需要中继','open':'直接连接公网','unknown':'等待自动探测'})[value] || '等待自动探测';
let currentStatus = null;
let currentUsage = null;
window.addEventListener('nknguard-network-ready', () => {
  if (currentStatus) window.dispatchEvent(new CustomEvent('nknguard-status', {detail:currentStatus}));
  if (currentUsage) window.dispatchEvent(new CustomEvent('nknguard-usage', {detail:currentUsage}));
});
let lastUpdate = 0;
let inviteURI = '';
let activeInviteID = '';
let inviteExpires = 0;
let inviteTimer;

function clearInvite(message = '点击下方按钮，为新设备生成配对二维码') {
  clearTimeout(inviteTimer);
  inviteURI = ''; activeInviteID = ''; inviteExpires = 0;
  const placeholder = document.createElement('div');
  placeholder.className = 'qr-placeholder'; placeholder.textContent = message;
  byId('qr-wrap').replaceChildren(placeholder);
  byId('qr-wrap').classList.add('is-idle');
  byId('qr-dialog').close(); byId('qr-large').removeAttribute('src');
  byId('copy-invite').disabled = true;
  setText('invite-link', ''); byId('invite-link-box').hidden = true;
  setText('invite-expiry', '二维码只在你主动生成后显示，配对完成或过期后自动收起');
}

function toast(message) {
  const element = byId('toast');
  element.textContent = message;
  element.classList.add('visible');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => element.classList.remove('visible'), 3400);
}

function changeView(name) {
  document.querySelectorAll('.view').forEach(element => element.classList.toggle('active', element.id === name));
  document.querySelectorAll('.nav-item').forEach(element => element.classList.toggle('active', element.dataset.view === name));
  setText('page-title', ({overview:'连接总览',devices:'设备列表',pairing:'配对与授权',paths:'链路状态',subnets:'子网路由',logs:'运行日志',security:'安全设置',updates:'系统更新',support:'赞赏作者'})[name]);
  if (name === 'subnets') window.dispatchEvent(new Event('nknguard-subnets-view'));
  if (name === 'logs') refreshLogs();
  if (name === 'pairing') refreshPairState();
}

function formatHandshake(value) {
  if (!value || value.startsWith('0001-')) return '尚未握手';
  const age = Math.max(0, Math.floor((Date.now() - Date.parse(value)) / 1000));
  if (!Number.isFinite(age)) return '尚未握手';
  return age < 60 ? `${age} 秒前` : age < 3600 ? `${Math.floor(age / 60)} 分钟前` : `${Math.floor(age / 3600)} 小时前`;
}

function badge(path) {
  const element = document.createElement('span');
  element.className = `mini-path ${path === 'direct-wg' || path === 'nkn-relay' ? path : 'none'}`;
  element.textContent = pathLabel(path);
  return element;
}

function hasRecoveryClock(peer) {
  return ['connecting', 'reconnecting'].includes(peer.connection_phase)
    && Number.isFinite(peer.recovery_remaining_seconds) && peer.recovery_remaining_seconds > 0;
}

function attachRecoveryClock(element, peer, prefix = '') {
  if (!hasRecoveryClock(peer)) return;
  element.dataset.recoveryUntil = String(Date.now() + peer.recovery_remaining_seconds * 1000);
  element.dataset.recoveryPrefix = prefix + (peer.health?.connection_label || (peer.connection_phase === 'reconnecting' ? '正在重连' : '正在连接'));
}

function observedPeers(status) {
  return (Array.isArray(status.peers) ? status.peers : []).map(peer => {
    const health = status.connections?.[peer.device_id];
    if (!health) return peer;
    // A cached path or a ready bridge alone must never light up the counter.
    const path = health.connection_step === 'direct' && peer.path === 'direct-wg' ? peer.path
      : health.connection_step === 'relay' && peer.path === 'nkn-relay' ? peer.path : 'none';
    return {...peer, health, path, recovery_remaining_seconds:health.recovery_remaining_seconds || 0};
  });
}

function formatConnectionTime(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '—';
  if (ms < 1000) return `${Math.floor(ms)} 毫秒`;
  if (ms < 60000) return `${Math.floor(ms / 100) / 10} 秒`;
  const minutes = Math.floor(ms / 60000);
  return minutes < 60 ? `${minutes} 分 ${Math.floor(ms / 1000) % 60} 秒`
    : `${Math.floor(minutes / 60)} 小时 ${minutes % 60} 分`;
}

function renderConnectionHealth(peers) {
  const list = byId('peer-health-list');
  list.replaceChildren();
  const node = (tag, cls, text = '') => {
    const el = document.createElement(tag);
    el.className = cls;
    el.textContent = text;
    return el;
  };
  if (!peers.length) {
    list.append(node('div', 'empty', '暂无连接记录。已配对的设备发起连接后，进度会显示在这里。'));
    return;
  }
  for (const peer of peers) {
    const health = peer.health || {};
    const row = node('div', 'peer-health-row');
    const body = node('div', 'peer-health-body');
    const title = node('div', 'peer-health-title');
    const stage = badge(peer.path);
    stage.textContent = connectionLabel(peer);
    stage.dataset.step = health.connection_step || '';
    attachRecoveryClock(stage, peer);
    title.append(node('strong', '', peer.name || peer.device_id), stage);
    body.append(title, node('p', '', health.connection_hint || '等待更新连接状态。'));
    row.append(body);
    const ended = peer.connection_phase === 'disconnected';
    for (const [name, value] of [[ended ? '上次会话时长' : '本次会话时长', health.elapsed_ms], ['首次握手耗时', health.first_handshake_ms]]) {
      const metric = node('div', 'peer-health-time');
      metric.append(node('small', '', name), node('b', '', formatConnectionTime(value)));
      row.append(metric);
    }
    list.append(row);
  }
}

function renderDevices(peers) {
  const recent = byId('recent-devices');
  const table = byId('device-table');
  recent.replaceChildren();
  table.replaceChildren();
  setText('devices-count', `${peers.length} 台设备`);
  if (!peers.length) {
    const empty = document.createElement('div'); empty.className = 'empty'; empty.textContent = '暂时没有对端设备。配对后会显示在这里。'; recent.append(empty);
    const row = table.insertRow(); const cell = row.insertCell(); cell.colSpan = 5; cell.className = 'empty'; cell.textContent = '暂无已验证设备';
    return;
  }
  peers.slice(0, 3).forEach(peer => {
    const item = document.createElement('div'); item.className = 'device-item';
    const icon = document.createElement('span'); icon.className = 'device-icon'; icon.textContent = '▣';
    const info = document.createElement('div');
    const name = document.createElement('b'); name.textContent = peer.name || peer.device_id;
    const sub = document.createElement('small'); sub.textContent = `${peer.virtual_ip || '无虚拟 IP'} · ${connectionLabel(peer)}`;
    attachRecoveryClock(sub, peer, `${peer.virtual_ip || '无虚拟 IP'} · `);
    info.append(name, sub); item.append(icon, info, badge(peer.path)); recent.append(item);
  });
  peers.forEach(peer => {
    const row = table.insertRow();
    const name = row.insertCell(); const strong = document.createElement('b'); strong.textContent = peer.name || peer.device_id; name.append(strong);
    row.insertCell().textContent = peer.virtual_ip || '—';
    const pathBadge = badge(peer.path);
    if (peer.path !== 'direct-wg' && peer.path !== 'nkn-relay') pathBadge.textContent = connectionLabel(peer);
    pathBadge.title = peer.health?.connection_hint || '';
    pathBadge.dataset.step = peer.health?.connection_step || '';
    attachRecoveryClock(pathBadge,peer);
    row.insertCell().append(pathBadge);
    const handshake = row.insertCell();
    handshake.textContent = formatHandshake(peer.last_handshake);
    if (Number.isFinite(peer.health?.first_handshake_ms)) {
      const first = document.createElement('small');
      first.className = 'device-first-handshake';
      first.textContent = `首次耗时 ${formatConnectionTime(peer.health.first_handshake_ms)}`;
      handshake.append(first);
    }
    const action = row.insertCell(); const button = document.createElement('button'); button.className = 'secondary-button'; button.textContent = '重试直连';
    button.disabled = peer.path === 'direct-wg';
    button.addEventListener('click', () => reconnect(peer.device_id)); action.append(button);
  });
}

function render(status) {
  currentStatus = status;
  const peers = observedPeers(status);
  const direct = peers.filter(p => p.path === 'direct-wg').length;
  const relay = peers.filter(p => p.path === 'nkn-relay').length;
  const online = direct + relay;
  setText('side-version', status.version || '—');
  setText('online-count', `${online} / ${peers.length}`);
  setText('total-count', peers.length ? `${peers.length} 台已验证设备` : '等待设备配对');
  setText('direct-count', direct);
  setText('relay-count', relay);
  setText('nat-state', natLabel(status.nat_behaviour));
  const measured = status.nat_measured_at > 0 ? new Date(status.nat_measured_at * 1000).toLocaleTimeString('zh-CN', {hour12:false}) : '';
  setText('nat-note', status.nat_cached ? `上次有效探测 ${measured} · 等待复测` : natHint(status.nat_behaviour));
  setText('hero-device-name', status.device_name || '我的飞牛 NAS');
  const nknVerified = status.nkn_connected === true;
  byId('nkn-sidebar-state').textContent = nknVerified ? 'NKN 已连接' : status.nkn_connection?.state === 'checking' ? '正在验证 NKN' : 'NKN 连接待恢复';
  document.querySelector('.sidebar').dataset.connection = nknVerified ? 'online' : 'offline';
  setText('route-direct', direct);
  setText('route-relay', relay);
  setText('route-idle', peers.length - online);
  const pill = byId('overall-pill');
  const wgReady = status.wireguard?.state === 'up';
  const beaconReady = nknVerified;
  pill.className = `pill ${wgReady && beaconReady ? 'good' : 'warn'}`;
  pill.replaceChildren(); const dot = document.createElement('i'); pill.append(dot, document.createTextNode(!wgReady ? '检查 WireGuard' : beaconReady ? 'NAS 已就绪' : '等待 NKN 信标 · 本地管理可用'));
  setText('detail-name', status.device_name);
  setText('detail-id', status.device_id);
  setText('detail-ip', status.virtual_ip);
  setText('overview-nas-ip', status.virtual_ip);
  setText('overview-cidr', status.overlay_cidr);
  window.dispatchEvent(new CustomEvent('nknguard-status', {detail: status}));
  setText('overview-fnos-address', status.virtual_ip ? `${status.virtual_ip}:5666` : '等待 NAS 虚拟 IP');
  byId('copy-fnos-address').disabled = !status.virtual_ip;
  setText('detail-nkn', status.nkn_address);
  setText('overview-nkn-address', status.nkn_address || 'NKN 尚未连接');
  byId('copy-nkn-address').disabled = !status.nkn_address;
  setText('detail-uptime', status.uptime);
  setText('detail-wg', status.wireguard?.state);
  setText('detail-port', status.wireguard?.listen_port);
  setText('detail-nat', natLabel(status.nat_behaviour) + (measured ? ` · ${status.nat_cached ? '上次有效' : '测于'} ${measured}` : ''));
  setText('detail-punch', status.metrics?.punch_success);
  setText('detail-router-mapping', status.router_mapping?.message || '等待路由器映射检测');
  setText('detail-router-endpoint', status.router_mapping?.endpoint || '暂无公网映射');
  setText('detail-fallback', status.metrics?.relay_fallback_count);
  renderDevices(peers);
  renderConnectionHealth(peers);
  lastUpdate = Date.now();
  setText('updated', '刚刚更新');
}

async function refresh() {
  try {
    const response = await dashboardFetch('/api/status', {cache:'no-store'});
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    render(await response.json());
  } catch (error) {
    currentStatus = null;
    window.dispatchEvent(new Event('nknguard-status-unavailable'));
    const pill = byId('overall-pill'); pill.className = 'pill bad'; pill.textContent = '状态不可用';
    setText('updated', '连接中断');
  }
}

async function refreshLogs() {
  try {
    const response = await dashboardFetch('/api/logs', {cache:'no-store'});
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const lines = await response.json();
    setText('log-lines', Array.isArray(lines) && lines.length ? lines.slice(-300).join('\n') : '暂无日志');
  } catch (error) { setText('log-lines', '读取日志失败'); }
}

async function reconnect(id) {
  try {
    const response = await dashboardFetch(`/api/peers/${encodeURIComponent(id)}/reconnect`, {method:'POST',headers:{'X-NKNGuard-UI':'1'}});
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    toast('已安排重新尝试直连');
    setTimeout(refresh, 700);
  } catch (error) { toast('重试失败，请查看日志'); }
}

async function changePassword(event) {
  event.preventDefault();
  const current = byId('current-password').value;
  const next = byId('new-password').value;
  const confirmation = byId('confirm-password').value;
  const message = byId('password-message');
  if (next && [...next].length < 12) { message.textContent = '新密码至少需要 12 个字符。'; return; }
  if (next !== confirmation) { message.textContent = '两次输入的新密码不一致。'; return; }
  try {
    const response = await dashboardFetch('/api/admin/account', {method:'POST',headers:{'Content-Type':'application/json','X-NKNGuard-UI':'1'},body:JSON.stringify({current,username:byId('account-username').value.trim(),new:next})});
    if (!response.ok) throw new Error((await response.text()).trim() || `HTTP ${response.status}`);
    byId('password-form').reset();
    location.replace('/login?account_changed=1');
  } catch (error) { message.textContent = `修改失败：${error.message}`; }
}

const countText = value => (typeof value === 'number' ? value.toLocaleString('zh-CN') : '—');

function renderUsage(status) {
  currentUsage = status;
  window.dispatchEvent(new CustomEvent('nknguard-usage', {detail: status}));
  const counts = status.counts || {};
  const missing = ['day','month','quarter'].filter(key => typeof counts[key] !== 'number').length;
  byId('network-usage-message').textContent = missing ? `${missing} 项暂未读取成功，可稍后刷新` : '统计已更新';
}

async function refreshUsage(force) {
  const button = byId('refresh-usage');
  if (button.disabled) return;
  button.disabled = true;
  byId('network-usage-message').textContent = '正在读取统计…';
  try {
    const response = await dashboardFetch(`/api/usage${force ? '?refresh=1' : ''}`, {cache:'no-store'});
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    renderUsage(await response.json());
  } catch (error) {
    byId('network-usage-message').textContent = currentUsage ? '刷新失败，保留上次结果，请稍后重试' : '暂时无法读取，请稍后刷新';
  } finally {
    button.disabled = false;
  }
}
byId('refresh-usage').addEventListener('click', () => refreshUsage(true));

async function postAction(route) {
  const response = await dashboardFetch(route, {method:'POST',headers:{'X-NKNGuard-UI':'1'}});
  if (!response.ok) throw new Error((await response.text()).trim() || `HTTP ${response.status}`);
  return response.json();
}

async function newInvite() {
  const button = byId('new-invite');
  if (button.disabled) return;
  button.disabled = true;
  try {
    const result = await postAction('/api/pair/invite');
    clearInvite();
    inviteURI = result.uri;
    activeInviteID = result.invite_id;
    inviteExpires = Date.parse(result.expires_at);
    inviteTimer = setTimeout(() => clearInvite('二维码已过期，请点击下方按钮重新生成'), Math.max(0, inviteExpires - Date.now()));
    const qr = document.createElement('img'); qr.src = result.qr_data_url; qr.alt = 'NKNGuard 一次性配对二维码';
    qr.tabIndex = 0;
    qr.setAttribute('role', 'button');
    qr.setAttribute('aria-label', '放大配对二维码');
    const enlarge = () => { byId('qr-large').src = qr.src; byId('qr-dialog').showModal(); };
    qr.addEventListener('click', enlarge);
    qr.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); enlarge(); } });
    byId('qr-large').src = qr.src;
    byId('qr-wrap').replaceChildren(qr);
    byId('qr-wrap').classList.remove('is-idle');
    byId('copy-invite').disabled = false;
    setText('invite-link', result.uri);
    byId('invite-link-box').hidden = false;
    setText('invite-expiry', `有效至 ${new Date(result.expires_at).toLocaleTimeString()} · 需要本机批准`);
    toast('二维码已生成，请现场扫码');
  } catch (error) { toast('生成失败：' + error.message); }
  finally { button.disabled = false; }
}

async function refreshPairState() {
  const inviteAtRequest = activeInviteID;
  try {
    const response = await dashboardFetch('/api/pair/state', {cache:'no-store'});
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const state = await response.json();
    if (inviteURI && inviteAtRequest === activeInviteID && (Date.now() >= inviteExpires || state.invite_id !== activeInviteID)) {
      clearInvite(Date.now() >= inviteExpires ? '二维码已过期，请点击下方按钮重新生成' : '本次二维码已使用或失效；添加其他设备时请生成新的');
    }
    const pending = Array.isArray(state.pending) ? state.pending : [];
    const approved = Array.isArray(state.approved) ? state.approved : [];
    setText('pending-count', pending.length);
    const pendingList = byId('pending-list'); pendingList.replaceChildren();
    if (!pending.length) { const empty = document.createElement('div'); empty.className = 'empty'; empty.textContent = '暂无配对申请'; pendingList.append(empty); }
    pending.forEach(entry => {
      const item = document.createElement('div'); item.className = 'pending-item';
      const icon = document.createElement('span'); icon.className = 'device-icon'; icon.textContent = '▣';
      const copy = document.createElement('div'); copy.className = 'pending-copy';
      const name = document.createElement('b'); name.textContent = entry.name;
      const id = document.createElement('small'); id.textContent = entry.device_id;
      copy.append(name,id);
      const code = document.createElement('span'); code.className = 'verify-code'; code.textContent = entry.code;
      const button = document.createElement('button'); button.className = 'primary-button'; button.textContent = '核对后批准';
      button.addEventListener('click', async () => {
        if (!confirm(`请确认新设备上显示的验证码也是 ${entry.code}，并且设备名为 ${entry.name}。确认批准？`)) return;
        try { await postAction(`/api/pair/${encodeURIComponent(entry.device_id)}/approve`); clearInvite('配对已完成；添加其他设备时请生成新的二维码'); toast('设备已授权'); refreshPairState(); refresh(); }
        catch (error) { toast('批准失败：' + error.message); }
      });
      item.append(icon,copy,code,button); pendingList.append(item);
    });
    const approvedList = byId('approved-list'); approvedList.replaceChildren();
    if (!approved.length) { const empty = document.createElement('div'); empty.className = 'empty'; empty.textContent = '暂无已授权设备'; approvedList.append(empty); }
    approved.forEach(id => {
      const item = document.createElement('div'); item.className = 'approved-item';
      const icon = document.createElement('span'); icon.className = 'device-icon'; icon.textContent = '✓';
      const copy = document.createElement('div'); copy.className = 'pending-copy';
      const name = document.createElement('b'); name.textContent = currentStatus?.peers?.find(p => p.device_id === id)?.name || '已授权设备';
      const device = document.createElement('small'); device.textContent = id; copy.append(name,device);
      const button = document.createElement('button'); button.className = 'danger-button'; button.textContent = '撤销';
      button.addEventListener('click', async () => {
        if (!confirm(`撤销 ${id} 的连接权限？`)) return;
        try { await postAction(`/api/pair/${encodeURIComponent(id)}/revoke`); toast('授权已撤销'); refreshPairState(); refresh(); }
        catch (error) { toast('撤销失败：' + error.message); }
      });
      item.append(icon,copy,button); approvedList.append(item);
    });
  } catch (error) { toast('读取配对状态失败'); }
}

document.querySelectorAll('.nav-item').forEach(button => button.addEventListener('click', () => changeView(button.dataset.view)));
document.querySelectorAll('[data-go]').forEach(button => button.addEventListener('click', () => changeView(button.dataset.go)));
byId('refresh').addEventListener('click', refresh);
byId('refresh-logs').addEventListener('click', refreshLogs);

byId('password-form').addEventListener('submit', changePassword);
byId('new-invite').addEventListener('click', newInvite);
byId('copy-invite').addEventListener('click', () => {
  if (!inviteURI || Date.now() >= inviteExpires) { clearInvite('二维码已过期，请重新生成'); return; }
  if (!navigator.clipboard) { selectInviteLink(); toast('已选中配对链接，请按 Ctrl+C 复制'); return; }
  navigator.clipboard.writeText(inviteURI).then(() => toast('配对链接已复制')).catch(() => { selectInviteLink(); toast('已选中配对链接，请按 Ctrl+C 复制'); });
});
byId('invite-link').addEventListener('click', selectInviteLink);
function selectInviteLink() {
  const range = document.createRange();
  range.selectNodeContents(byId('invite-link'));
  const selection = window.getSelection();
  selection.removeAllRanges();
  selection.addRange(range);
}
byId('copy-nkn-address').addEventListener('click', () => {
  const address = currentStatus?.nkn_address;
  if (address) navigator.clipboard.writeText(address).then(() => toast('NKN 地址已复制')).catch(() => toast('复制失败'));
});
byId('close-qr').addEventListener('click', () => byId('qr-dialog').close());
byId('copy-fnos-address').addEventListener('click', async () => {
  if (!currentStatus?.virtual_ip) return;
  const value = `${currentStatus.virtual_ip}:5666`;
  try { await navigator.clipboard.writeText(value); toast('飞牛地址已复制'); }
  catch (_) {
    const range = document.createRange(); range.selectNodeContents(byId('overview-fnos-address'));
    const selection = window.getSelection(); selection.removeAllRanges(); selection.addRange(range);
    toast('已选中飞牛地址，请手动复制');
  }
});
clearInvite();
changeView('overview');
refresh();
refreshPairState();
refreshUsage(false);
setInterval(refresh, 3000);
setInterval(() => refreshUsage(false), 60000);
setInterval(refreshPairState, 3000);
setInterval(() => { if (lastUpdate) setText('updated', `${Math.round((Date.now()-lastUpdate)/1000)} 秒前更新`); }, 1000);
setInterval(() => document.querySelectorAll('[data-recovery-until]').forEach(element => {
  const remaining = Math.max(0, Math.ceil((Number(element.dataset.recoveryUntil) - Date.now()) / 1000));
  element.textContent = `${element.dataset.recoveryPrefix} · ${remaining} 秒`;
}), 1000);

byId('logout').addEventListener('click', async event => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    const response = await dashboardFetch('/api/auth/logout', {method:'POST',headers:{'X-NKNGuard-UI':'1'}});
    if (!response.ok) throw new Error('退出失败，请重试');
    location.replace('/login');
  } catch (error) { button.disabled = false; toast(error.message); }
});

async function refreshAccount() {
  try {
    const response = await dashboardFetch('/api/admin/account');
    if (!response.ok) throw new Error('无法读取管理员账号');
    const data = await response.json(); byId('account-username').value = data.username;
    document.querySelector('.avatar').textContent = [...data.username][0]?.toUpperCase() || 'N';
  } catch(error) { byId('password-message').textContent = error.message; }
}
refreshAccount();
if (location.hash === '#pairing') changeView('pairing');
