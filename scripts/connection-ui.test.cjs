'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const dashboard = path.join(__dirname, '../internal/app/dashboard');
const source = fs.readFileSync(path.join(dashboard, 'app.js'), 'utf8');
const html = fs.readFileSync(path.join(dashboard, 'index.html'), 'utf8');

class Element {
  constructor() {
    this.children = [];
    this.dataset = {};
    this.classList = {add() {}, remove() {}, toggle() {}};
  }
  set innerHTML(_) { throw Error('use text nodes for device-supplied strings'); }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  insertRow() { const row = new Element(); this.append(row); return row; }
  insertCell() { return this.insertRow(); }
  addEventListener() {}
  removeAttribute() {}
  close() {}
}

function load() {
  const nodes = new Map();
  const el = id => {
    if (!nodes.has(id)) nodes.set(id, new Element());
    return nodes.get(id);
  };
  const ctx = {
    document: {
      getElementById: el, querySelector: el, querySelectorAll: () => [],
      createElement: () => new Element(), createTextNode: value => value
    },
    location: {}, window: {addEventListener() {}, dispatchEvent() {}},
    CustomEvent: class {}, setInterval() {}, setTimeout() {}, clearTimeout() {},
    dashboardFetch: () => new Promise(() => {})
  };
  vm.runInNewContext(source, ctx);
  return {ctx, el};
}

test('only confirmed paths count and a recovery countdown supersedes an old direct path', () => {
  assert.match(html, /href="\/api\/diagnostics" download=/);
  assert.match(html, /id="peer-health-list"/);
  const {ctx, el} = load();
  const peer = {device_id:'demo', name:'<img onerror=bad>', path:'direct-wg', connection_phase:'reconnecting'};
  const health = {connection_step:'reconnecting', connection_label:'正在恢复连接', connection_hint:'正在尝试恢复',
    first_handshake_ms:1320, elapsed_ms:123000, recovery_remaining_seconds:37};
  const status = {peers:[peer], connections:{demo:health}};
  ctx.render(status);
  assert.equal(el('direct-count').textContent, 0);
  assert.equal(el('relay-count').textContent, 0);
  const row = el('peer-health-list').children[0];
  const title = row.children[0].children[0];
  assert.equal(title.children[0].textContent, peer.name);
  assert.equal(title.children[1].textContent, '正在恢复连接 · 37 秒');
  assert.equal(title.children[1].dataset.recoveryPrefix, '正在恢复连接');
  assert.equal(row.children[1].children[1].textContent, '2 分 3 秒');
  assert.equal(row.children[2].children[1].textContent, '1.3 秒');
  assert.equal(el('device-table').children[0].children[2].children[0].textContent, '正在恢复连接 · 37 秒');
  assert.equal(peer.path, 'direct-wg', 'render must not mutate shared status');
  peer.connection_phase = 'connected';
  health.connection_step = 'direct';
  health.connection_label = '直连握手成功';
  ctx.render(status);
  assert.equal(el('direct-count').textContent, 1);
  assert.equal(el('peer-health-list').children.length, 1);
  peer.path = 'nkn-relay';
  health.connection_step = 'relay_handshake';
  ctx.render(status);
  assert.equal(el('relay-count').textContent, 0);
  health.connection_step = 'relay';
  ctx.render(status);
  assert.equal(el('relay-count').textContent, 1);
});

test('missing milestones stay unknown, measured zero is preserved, and the empty state clears previous rows', () => {
  const {ctx, el} = load();
  assert.equal(ctx.formatConnectionTime(undefined), '—');
  assert.equal(ctx.formatConnectionTime(null), '—');
  assert.equal(ctx.formatConnectionTime(0), '0 毫秒');
  assert.equal(ctx.formatConnectionTime(7250000), '2 小时 0 分');
  ctx.render({peers:[{connection_phase:'disconnected', device_id:'p'}], connections:{p:{connection_label:'连接超时', connection_step:'error'}}});
  const row = el('peer-health-list').children[0];
  assert.equal(row.children[1].children[0].textContent, '上次会话时长');
  assert.equal(row.children[2].children[1].textContent, '—');
  ctx.render({peers:[]});
  assert.match(el('peer-health-list').children[0].textContent, /暂无连接记录/);
});
