// 心跳与 idle 判定的环境分支回归测试。
//
// 起因：客服聊天页每隔一会儿就自己断开重连一次，状态条反复出现
// 「连接断开，正在重连（idle timeout）」，每重连一次页面就整段重载历史。
// 根因是 SDK 把「控制帧心跳 + 入站 idle 判定」当成普适手段：浏览器原生
// WebSocket 既没有 `ping()`，也不派发 `pong` 事件（控制帧由内核自动应答），
// 于是 idle 计时只会被入站业务帧刷新——只要业务静默比 `idleTimeoutMs`
//（默认 45 秒）长，就必然把活连接误判成死连接。
//
// 这里用假 WebSocket 分别扮演两种环境，把分支两侧都钉住：
//   * 没有 `ping()`（浏览器形态）：不起心跳、不做 idle 判死，长时间静默也不许断开；
//   * 有 `ping()`（Node ws 形态）：心跳真的在发，且长时间收不到 pong 时仍会
//     按 idle 判死并重连——不能把原生环境的死链探测一起关掉。
import test from 'node:test';
import assert from 'node:assert/strict';

import { WscallClient } from '../src/index.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * 一个够用的 WebSocket 桩：只实现 client 真正用到的接口。
 * @param {{pingable?: boolean}} opts pingable 为真时模拟 Node 的 `ws`
 */
function installFakeWebSocket({ pingable = false } = {}) {
  const instances = [];

  class FakeSocket {
    constructor(url) {
      this.url = url;
      this.binaryType = '';
      this.readyState = 1;
      this.sent = [];
      this.closed = null;
      this.pingCalls = 0;
      this.listeners = new Map();
      instances.push(this);
      // 真实握手是异步的；同步派发 open 会让 client 来不及注册监听。
      setTimeout(() => this.dispatch('open', {}), 0);
    }

    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }

    removeEventListener(type, fn) {
      const list = this.listeners.get(type) || [];
      const i = list.indexOf(fn);
      if (i !== -1) list.splice(i, 1);
    }

    dispatch(type, event) {
      for (const fn of [...(this.listeners.get(type) || [])]) fn(event);
    }

    send(data) {
      this.sent.push(data);
    }

    close(code, reason) {
      if (this.closed) return;
      this.closed = { code, reason };
      this.readyState = 3;
      this.dispatch('close', { code, reason });
    }
  }

  if (pingable) {
    // Node 的 ws 用 ping() 发控制帧，对端 pong 由内核回——桩里故意不回，
    // 用来验证“收不到 pong 就按 idle 判死”这条原生语义还在。
    FakeSocket.prototype.ping = function ping() {
      this.pingCalls += 1;
    };
  }

  const saved = globalThis.WebSocket;
  globalThis.WebSocket = FakeSocket;
  const restore = () => {
    if (saved === undefined) delete globalThis.WebSocket;
    else globalThis.WebSocket = saved;
  };
  return { FakeSocket, instances, restore };
}

/** 明文、无凭证：open 之后直接算连上，不需要任何对端配合。 */
function makeClient(overrides = {}) {
  return new WscallClient({
    url: 'ws://fake.invalid/socket',
    useEcdh: false,
    credential: null,
    autoReconnect: true,
    heartbeatIntervalMs: 20,
    idleTimeoutMs: 100,
    // 重连退避压到最小，否则用例得等满 3 秒才能看到第二次握手。
    reconnectBaseDelayMs: 20,
    reconnectMaxDelayMs: 40,
    ...overrides,
  });
}

test('浏览器形态：没有 ping() 就不做 idle 判死，静默再久也不断', async (t) => {
  const { instances, restore } = installFakeWebSocket({ pingable: false });
  t.after(() => restore());

  const client = makeClient();
  try {
    await client.connect();
    assert.equal(client.isConnected, true, '应已连上');
    assert.equal(instances.length, 1);

    // 4 倍于 idleTimeoutMs 的静默期：修复前这里必然自杀式 close(4000, 'idle timeout')。
    await sleep(400);
    assert.equal(client.isConnected, true, '浏览器里没有保活手段，不该按静默判死');
    assert.equal(instances[0].closed, null, '不该主动关闭连接');
    assert.equal(instances.length, 1, '不该发生重连');
  } finally {
    client.close();
  }
});

test('Node 形态：心跳在发，收不到 pong 时仍按 idle 判死并重连', async (t) => {
  const { instances, restore } = installFakeWebSocket({ pingable: true });
  t.after(() => restore());

  const disconnects = [];
  const client = makeClient();
  client.onDisconnected((info) => disconnects.push(info));
  try {
    await client.connect();
    await sleep(250);

    assert.ok(instances[0].pingCalls > 0, '有 ping() 能力时应当周期性发心跳');
    assert.equal(client.isConnected, false, '收不到 pong 超过 idleTimeoutMs 应判死');
    // 判死必须真的把旧 socket 关掉：否则它会以 OPEN 状态一直挂着。
    assert.ok(instances[0].closed, '判死后旧 socket 应被关闭');
    assert.equal(instances[0].closed.reason, 'idle timeout');
    assert.ok(
      disconnects.some((info) => String(info.reason || '').includes('idle timeout')),
      '断开事件要带上判死原因',
    );
    assert.ok(instances.length >= 2, '判死后应走自动重连');
  } finally {
    client.close();
  }
});
