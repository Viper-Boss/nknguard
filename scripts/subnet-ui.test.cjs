const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const dashboard = path.join(__dirname, '../internal/app/dashboard');
const source = fs.readFileSync(path.join(dashboard, 'subnets.js'), 'utf8');
const html = fs.readFileSync(path.join(dashboard, 'index.html'), 'utf8');
const lan = '192.168.120.0/24', printer = '192.168.120.15/32';

// A minimal DOM for running the shipped controller with node --test. No
// package manager, browser permissions, real network or clipboard required.
class Element {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.listeners = {};
    this.value = this.textContent = '';
    this.parentElement = this;
  }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  append(...items) { this.children.push(...items); }
  replaceChildren() { this.children = []; }
  setAttribute(key, value) { this[key] = value; }
  toggleAttribute(key, value) { this[key] = value; }
  all() { return [this, ...this.children.flatMap(child => child.all())]; }
  querySelector(name) { return this.all().find(el => '.' + el.className === name); }
  select() { this.selected = true; }
  focus() {}
  async fire(type) {
    await this.listeners[type]({preventDefault() {}});
    await new Promise(setImmediate);
  }
}

async function open() {
  const nodes = new Map();
  const node = id => {
    assert.ok(html.includes('id="' + id + '"'), 'missing element ' + id);
    if (!nodes.has(id)) nodes.set(id, new Element(id));
    return nodes.get(id);
  };
  const doc = {getElementById: node, createElement: tag => new Element(tag), execCommand: () => false};
  const window = new Element('window');
  const security = new Element('security-nav');
  doc.querySelector = selector => selector === '[data-view="security"]' ? security : null;
  node('security').classList = {contains: () => true};
  const ctx = {
    node, window, security, posts: [], copies: [], confirm: true, offline: false,
    reads: 0, rotationCode: 204, rotation: {supported:true, revision:'scope-1', devices:[
      {device_id:'a', name:'phone', bound:true, state:'ready', supported:true},
      {device_id:'b', name:'<b>old</b>', bound:false, state:'re_pair'}
    ]},
    state: {supported:true, active:true, revision:'initial', routes:[lan, printer], devices:[
      {ID:'a', Name:'手机', IP:'10.88.1.2', Selected:true, Routes:[printer], client_routes:[printer]},
      {ID:'b', Name:'电脑', IP:'10.88.1.3', Selected:true, Routes:[lan, printer], client_routes:[lan]},
      {ID:'c', IP:'', Selected:false, Routes:[]}
    ]}
  };
  ctx.navigator = {clipboard: {writeText: async text => ctx.copies.push(text)}};
  const dashboardFetch = async (url, options) => {
    if (url === '/api/admin/rotate') {
      if (options.method === 'POST') {
        ctx.posts.push(JSON.parse(options.body));
        assert.equal(options.headers['X-NKNGuard-UI'], '1');
        if (ctx.offline) throw new Error('uncertain');
        return {status:ctx.rotationCode, text:async () => '授权范围或凭据已变化'};
      }
      ctx.reads++;
      if (ctx.offline) throw new Error('offline');
      return {ok:true, json:async () => structuredClone(ctx.rotation)};
    }
    assert.equal(url, '/api/subnets');
    if (ctx.offline) throw new Error('offline');
    if (options.method === 'POST') {
      const post = JSON.parse(options.body);
      ctx.posts.push(post);
      if (post.revision !== ctx.state.revision) return {ok:false, status:409, text:async () => '已变化'};
    }
    return {ok:true, json:async () => structuredClone(ctx.state)};
  };
  vm.runInNewContext(source, {window, document:doc, navigator:ctx.navigator, dashboardFetch,
    confirm: message => { ctx.question = message; return ctx.confirm; }, toast: () => {}, setTimeout, clearTimeout, AbortController});
  ctx.device = i => node('subnet-devices').children[i];
  ctx.copy = i => ctx.device(i).all().find(el => el.tag === 'button');
  ctx.network = () => ctx.device(0).all().find(el => el['aria-label'] === '手机 可访问 ' + lan);
  await window.fire('nknguard-subnets-view');
  return ctx;
}

test('rotation shows the reviewed scope and does not confuse a delivery with confirmation', async () => {
  const ui = await open();
  assert.equal(ui.reads, 0);
  await ui.security.fire('click');
  const summary = ui.node('rotation-summary');
  const rows = () => ui.node('rotation-members').all().map(e => e.textContent).join(' ');
  assert.match(summary.textContent, /影响 2 台/);
  assert.match(rows(), /支持轮换/);
  assert.match(rows(), /<b>old<\/b>/);
  assert.match(rows(), /需重新配对/);
  ui.rotation.rotated_at = 1780000000;
  ui.rotation.devices[0].state = 'sent';
  ui.rotation.devices.push({device_id:'new', state:'new', bound:true});
  await ui.node('rotation-refresh').fire('click');
  assert.match(summary.textContent, /已确认 0 \/ 2 台/);
  assert.match(rows(), /已发送 · 待确认/);
  assert.match(rows(), /轮换后配对/);
  ui.rotation.devices[0].state = 'send_failed';
  await ui.node('rotation-refresh').fire('click');
  assert.match(rows(), /发送失败/);
  assert.match(rows(), /重新连接以重试/);
  Object.assign(ui.rotation.devices[0], {state:'confirmed', confirmed_at:1780000060});
  await ui.node('rotation-refresh').fire('click');
  assert.match(summary.textContent, /已确认 1 \/ 2 台/);
  assert.equal(ui.posts.length, 0, 'progress checks must not deliver or rotate');
});

test('a stale scope or uncertain result requires a fresh preview before another rotation', async () => {
  for (const offline of [false,true]) {
    const ui = await open();
    const password = ui.node('rotate-password'), form = ui.node('rotate-form');
    const submit = ui.node('rotation-submit');
    await ui.security.fire('click');
    ui.confirm = false;
    password.value = 'sample-password';
    await form.fire('submit');
    assert.equal(ui.posts.length, 0);
    assert.match(ui.question, /影响 2 台设备，其中 1 台需重新配对/);
    ui.confirm = true;
    ui.rotationCode = 409;
    ui.offline = offline;
    password.value = 'sample-password';
    await form.fire('submit');
    assert.deepEqual(ui.posts, [{current:'sample-password',revision:'scope-1'}]);
    assert.equal(password.value, '');
    assert.equal(submit.disabled, true);
    assert.match(ui.node('rotate-result').textContent, /刷新进度/);
    await form.fire('submit');
    assert.equal(ui.posts.length, 1);
    ui.offline = false;
    ui.rotation.revision = 'scope-2';
    ui.rotationCode = 204;
    await ui.node('rotation-refresh').fire('click');
    assert.equal(submit.disabled, false);
    password.value = 'sample-password';
    await form.fire('submit');
    assert.equal(ui.posts[1].revision, 'scope-2');
    assert.equal(submit.disabled, true);
    assert.match(ui.node('rotate-result').textContent, /重新登录/);
  }
});

test('password mistakes can be retried but failed previews and a reload disable rotation', async () => {
  const ui = await open();
  const submit = ui.node('rotation-submit');
  await ui.security.fire('click');
  for (const code of [403,429]) {
    ui.rotationCode = code;
    ui.node('rotate-password').value = 'sample';
    await ui.node('rotate-form').fire('submit');
    assert.equal(ui.node('rotate-password').value,'');
    assert.equal(submit.disabled,false);
  }
  ui.offline = true;
  await ui.node('rotation-refresh').fire('click');
  assert.equal(submit.disabled, true);
  assert.equal(ui.node('rotation-members').children.length, 0);
  ui.offline = false;
  ui.rotation.reloading = true;
  await ui.node('rotation-refresh').fire('click');
  assert.equal(submit.disabled, true);
  assert.match(ui.node('rotation-summary').textContent, /重新加载/);
});

test('copy uses only the saved grant for one device, even while editing', async () => {
  const ui = await open();
  assert.equal(ui.copy(2), undefined);
  ui.network().checked = true;
  await ui.network().fire('change');
  assert.equal(ui.node('subnet-save').disabled, false);
  await ui.window.fire('nknguard-subnets-view');
  assert.equal(ui.network().checked, true, 'navigation erased the draft');
  await ui.copy(0).fire('click');
  await ui.copy(1).fire('click');
  assert.deepEqual(ui.copies, [printer, lan]);
  ui.navigator.clipboard = undefined;
  await ui.copy(0).fire('click');
  const manual = ui.device(0).querySelector('.subnet-manual');
  assert.equal(manual.value, printer);
  assert.equal(manual.selected, true);
});

test('lost authorization or connection prevents copying a stale grant', async () => {
  for (const mode of ['offline', 'revoked', 'disabled']) {
    const ui = await open();
    if (mode === 'offline') ui.offline = true;
    if (mode === 'revoked') ui.state.devices[0].client_routes = [];
    if (mode === 'disabled') ui.state.active = false;
    await ui.copy(0).fire('click');
    assert.deepEqual(ui.copies, []);
    assert.equal(ui.copy(0), undefined);
    assert.equal(ui.node('subnet-disable').disabled, true);
    assert.equal(ui.node('subnet-save').disabled, true);
    assert.equal(ui.node('subnet-refresh').disabled, false);
  }
});

test('editor sends its original revision and retains drafts after a conflict', async () => {
  const ui = await open();
  ui.network().checked = true;
  await ui.network().fire('change');
  ui.state.revision = 'other-tab';
  await ui.node('subnet-form').fire('submit');
  assert.equal(ui.posts.length, 1);
  assert.equal(ui.posts[0].revision, 'initial');
  assert.deepEqual(ui.posts[0].grants, [
    {device:'a', routes:[lan, printer]}, {device:'b', routes:[lan, printer]}
  ]);
  assert.equal(ui.node('subnet-save').disabled, true);
  assert.equal(ui.copy(0), undefined);
  ui.confirm = false;
  await ui.node('subnet-refresh').fire('click');
  assert.equal(ui.network().checked, true);
  assert.equal(ui.node('subnet-save').disabled, true);
  ui.confirm = true;
  await ui.node('subnet-refresh').fire('click');
  assert.equal(ui.network().checked, false);
  assert.ok(ui.copy(0));
});

test('clearing a text field cannot silently disable all sharing', async () => {
  const ui = await open();
  ui.node('subnet-routes').value = '';
  await ui.node('subnet-routes').fire('input');
  await ui.node('subnet-form').fire('submit');
  ui.confirm = false;
  await ui.node('subnet-disable').fire('click');
  assert.deepEqual(ui.posts, []);
  ui.confirm = true;
  await ui.node('subnet-disable').fire('click');
  assert.deepEqual(ui.posts, [{revision:'initial', routes:'', grants:[]}]);
});
