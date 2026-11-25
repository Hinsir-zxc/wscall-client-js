// 重连行为的回归测试。
//
// 起因：线上出现过日志风暴——一个被服务端拒绝的浏览器凭证在几分钟内把
// wscall 端口刷成成百上千次失败握手。根因有三处：
//   1. 重连调度有两个入口（onClose → #handleDisconnect 与
//      #establishConnection() 的 reject 分支），一次失败排下两个定时器，
//      重试链每轮翻倍；
//   2. 认证被服务端明确拒绝后仍按“网络抖动”无限重连；
//   3. 首次 connect() 失败时调用方拿不到 client，内部重连链停不下来，
//      变成谁也管不了的僵尸连接。
// 这里用真实的 ws 服务端把这三条行为钉住。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { WebSocketServer } from 'ws';

import {
  WscallClient,
  WscallClientConfig,
  FrameCodec,
  K_AUTH_REQUEST,
  K_AUTH_RESPONSE,
} from '../src/index.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * 起一个本地 wscall 服务端，记录它看到过多少次连接。
 * @param {(socket: import('ws').WebSocket, state: object, codec: FrameCodec) => void} policy 单条连接的处理策略
 */
async function startServer(policy) {
  const state = { attempts: 0, sockets: new Set() };
  const codec = new FrameCodec();
  const wss = new WebSocketServer({ host: '127.0.0.1', port: 0 });
  wss.on('connection', (socket) => {
    state.attempts += 1;
    state.sockets.add(socket);
    socket.on('close', () => state.sockets.delete(socket));
    socket.on('error', () => {});
    policy(socket, state, codec);
  });
  await once(wss, 'listening');
  const { port } = wss.address();
  const stop = async () => {
    for (const s of state.sockets) s.terminate();
    state.sockets.clear();
    wss.close();
    await once(wss, 'close').catch(() => {});
  };
  return { wss, state, url: `ws://127.0.0.1:${port}/socket`, stop };
}

/** 收到认证帧就回绝，然后关闭连接——模拟令牌过期或会话已销毁。 */
function rejectAuth(socket, state, codec) {
  socket.on('message', async (raw) => {
    const { body } = await codec.decode(new Uint8Array(raw));
    if (body.k !== K_AUTH_REQUEST) return;
    state.rejections = (state.rejections || 0) + 1;
    socket.send(await codec.encode({
      k: K_AUTH_RESPONSE,
      o: false,
      er: { message: 'token expired', code: 'AUTH_FAILED' },
    }));
    socket.close();
  });
}

/** 接受连接后立刻断开，模拟服务端重启或网络抖动。 */
function dropImmediately(socket) {
  socket.close();
}

/** 第一条连接断开，之后的连接正常放行，用于验证恢复后停止重连。 */
function dropFirstThenAccept(socket, state, codec) {
  if (state.attempts === 1) {
    socket.close();
    return;
  }
  socket.on('message', async (raw) => {
    const { body } = await codec.decode(new Uint8Array(raw));
    if (body.k !== K_AUTH_REQUEST) return;
    socket.send(await codec.encode({ k: K_AUTH_RESPONSE, o: true }));
  });
}

test('认证被拒后停止自动重连，只留下这一次失败握手', async (t) => {
  const { state, url, stop } = await startServer(rejectAuth);
  t.after(stop);
  const cfg = WscallClientConfig.plaintext()
    .withCredential('过期的令牌')
    .withAutoReconnect(true)
    .withReconnectBaseDelay(50);

  await assert.rejects(
    () => WscallClient.connect(url, cfg),
    (err) => err.code === 'AUTH_FAILED'
  );

  // 留出足够多个重连周期的时间：修复前这里会指数级增长。
  await sleep(1200);
  assert.equal(state.attempts, 1, '认证失败不应触发任何重连');
  assert.equal(state.rejections, 1);
});

test('反复断线时重连是线性而非翻倍', async (t) => {
  const { state, url, stop } = await startServer(dropImmediately);
  t.after(stop);

  // 走实例入口而不是静态 connect()：这里要保留句柄以便手动 close。
  const client = new WscallClient({
    url,
    autoReconnect: true,
    reconnectBaseDelayMs: 100,
    reconnectMaxDelayMs: 200,
  });
  let reconnectingDrops = 0;
  client.onDisconnected((info) => { if (info && info.willReconnect) reconnectingDrops += 1; });

  await client.connect().catch(() => {});
  await sleep(1500);
  const attemptsAtStop = state.attempts;
  client.close();
  await sleep(800);

  // 单条重连链在 100~200ms 退避下，1.5s 内最多十来次；翻倍的话早已上百次。
  // 上限留了余量：与其他任务并发跑时事件循环调度会拖慢或加速几轮，不该把
  // 这里变成靠运气的断言（真正要钉住的是“不翻倍”与“close 后停下”）。
  assert.ok(
    attemptsAtStop <= 25,
    `重连次数超出线性预期：${attemptsAtStop}`
  );
  // 服务端一直断开，最终不可能处于连接态。
  assert.equal(client.isConnected, false);
  assert.ok(reconnectingDrops >= 2, `重连期间应观察到多次“将重连”的断开：${reconnectingDrops}`);
  // close() 之后不得再有新连接。
  assert.equal(state.attempts, attemptsAtStop, 'close() 后仍在重连');
});

test('首次 connect() 失败不留下停不下来的重连僵尸', async (t) => {
  const { state, url, stop } = await startServer(dropFirstThenAccept);
  t.after(stop);
  const cfg = WscallClientConfig.plaintext()
    .withCredential('ok')
    .withAutoReconnect(true)
    .withReconnectBaseDelay(50);

  // 第一条连接被服务端立刻断开，静态入口 reject。
  await assert.rejects(() => WscallClient.connect(url, cfg));
  const afterFirst = state.attempts;
  await sleep(500);
  assert.equal(state.attempts, afterFirst, '失败的 connect() 仍在后台重连');

  // 服务端此时放行，重连应当成功并停止。
  const client = await WscallClient.connect(url, cfg);
  assert.equal(client.isConnected, true);
  const settled = state.attempts;
  await sleep(600);
  assert.equal(state.attempts, settled, '连上之后不应继续重连');
  client.close();
});

test('未启用 autoReconnect 时断线不重连', async (t) => {
  const { state, url, stop } = await startServer(dropImmediately);
  t.after(stop);
  const cfg = WscallClientConfig.plaintext()
    .withAutoReconnect(false)
    .withReconnectBaseDelay(50);

  // 服务端在 open 之后才 close，所以首次 connect() 可能成功；
  // 这里要钉住的是“断开之后不再重连”。
  const client = await WscallClient.connect(url, cfg).catch(() => null);
  await sleep(800);

  assert.ok(state.attempts <= 1, `关闭重连后仍有新连接：${state.attempts}`);
  if (client) client.close();
});

test('连上之后重连被拒时，断开事件带上服务端给出的原因', async (t) => {
  // 开着超过令牌有效期的页面就是这种形状：首次连接正常，一次普通断线后
  // 重连被拒。此时上层需要看到真因（“token expired”），而不是只拿到
  // 一句 connection closed。
  const { state, url, stop } = await startServer((socket, s, codec) => {
    if (s.attempts === 1) {
      s.first = socket;
      socket.on('message', async (raw) => {
        const { body } = await codec.decode(new Uint8Array(raw));
        if (body.k !== K_AUTH_REQUEST) return;
        socket.send(await codec.encode({ k: K_AUTH_RESPONSE, o: true }));
      });
      return;
    }
    rejectAuth(socket, s, codec);
  });
  t.after(stop);

  const client = new WscallClient({
    url,
    credential: '已经过期的入场令牌',
    autoReconnect: true,
    reconnectBaseDelayMs: 50,
  });
  const events = [];
  client.onDisconnected((info) => events.push(info));
  await client.connect();
  assert.equal(client.isConnected, true);

  // 服务端主动断开这条连接以模拟网络抖动，随后的自动重连会被回绝。
  state.first.terminate();
  await sleep(900);

  const terminal = events.filter((e) => e && e.terminal);
  assert.ok(terminal.length >= 1, `应观察到终止断开：${JSON.stringify(events)}`);
  assert.equal(terminal.at(-1).authMessage, 'token expired');
  assert.equal(terminal.at(-1).willReconnect, false);
  assert.equal(client.isConnected, false);
  client.close();
});
