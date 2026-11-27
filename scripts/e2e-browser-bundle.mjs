/**
 * 端到端联调：加载优化后的浏览器产物 dist/wscall-client.browser.min.js，
 * 通过 Node v22 内置的全局 WebSocket/crypto，连接 Rust demo_server 真实走一遍
 * ECDH 动态密钥协商 + 各路由调用 + 事件广播 + 并发压测。
 *
 * 目的：确认体积优化（x25519 走 abstract/montgomery、chacha 静态注入）之后，
 * 浏览器分发面在真实服务端面前依然可靠。
 *
 * 前置：
 *   1. cd <wscall> && cargo build --release -p wscall --features server --example demo_server
 *   2. ./target/release/examples/demo_server --ecdh --port 9002
 *   3. node scripts/e2e-browser-bundle.mjs            # 默认 ECDH, 端口 9002
 *      node scripts/e2e-browser-bundle.mjs --psk       # PSK ChaCha20, 端口 9003
 */
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const bundlePath = fileURLToPath(new URL('../dist/wscall-client.browser.min.js', import.meta.url));
if (!existsSync(bundlePath)) {
  console.error('缺少浏览器产物，请先执行 npm run build');
  process.exit(1);
}

const usePsk = process.argv.includes('--psk');
const portIdx = process.argv.indexOf('--port');
const port = portIdx > -1 ? process.argv[portIdx + 1] : (usePsk ? '9003' : '9002');
const url = `ws://127.0.0.1:${port}/socket`;

// 与 Rust demo_server 一致的预置密钥：[0x42; 32]
const DEMO_KEY = new Uint8Array(32).fill(0x42);

// IIFE 产物用间接 eval 在全局作用域求值，模拟 <script> 加载语义。
const source = readFileSync(bundlePath, 'utf8');
(0, eval)(source);
const Wscall = globalThis.WscallClient;

if (!Wscall || typeof Wscall.WscallClient !== 'function') {
  console.error('产物未正确挂载 window.WscallClient');
  process.exit(1);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let passed = 0;
function ok(name) {
  passed++;
  console.log(`  ✓ ${name}`);
}

async function main() {
  const mode = usePsk ? 'PSK (ChaCha20)' : 'ECDH (dynamic key agreement)';
  console.log(`\n▶ 浏览器产物 e2e：${bundlePath.split('/').pop()} → ${url} (${mode})\n`);

  const config = usePsk
    ? Wscall.WscallClientConfig.pskChaCha20(DEMO_KEY).withMetadata({ client_name: 'js-bundle-e2e' })
    : Wscall.WscallClientConfig.ecdh().withMetadata({ client_name: 'js-bundle-e2e' });

  const client = await Wscall.WscallClient.connect(url, config);
  ok('连接建立 + ' + (usePsk ? 'PSK 密钥初始化' : 'X25519 握手派生会话密钥'));

  // 1. 带附件的 echo
  const echo = await client.call('system.echo', {
    message: 'Hello from optimized browser bundle!',
    sample_file: Wscall.attachmentRef('note-1'),
  }, [
    Wscall.createTextAttachment('note-1', 'hello.txt', 'text/plain', 'attachment via optimized bundle'),
  ]);
  assert.equal(echo.message, 'Hello from optimized browser bundle!');
  assert.ok(Array.isArray(echo.attachments) && echo.attachments.length === 1, '附件应被服务端收到');
  ok('system.echo（含附件）往返一致');

  // 2. 校验型路由
  const typed = await client.call('system.echo.typed', { message: 'typed echo' });
  assert.equal(typed.message, 'typed echo');
  ok('system.echo.typed（服务端参数校验通过）');

  // 3. 二进制附件
  const inspect = await client.call('files.inspect', {
    avatar: Wscall.attachmentRef('avatar-1'),
  }, [
    Wscall.createBytesAttachment('avatar-1', 'avatar.bin', 'application/octet-stream', new Uint8Array([1, 2, 3, 4])),
  ]);
  assert.equal(inspect.files[0].size, 4);
  ok('files.inspect（字节附件 size 正确）');

  // 4. 注册（多字段校验）
  const register = await client.call('user.register', {
    display_name: 'Bundle User',
    username: 'bundleUser01',
    email: 'bundle@example.com',
    age: 25,
    login_count: 0,
  });
  assert.equal(register.accepted, true);
  assert.equal(register.username, 'bundleUser01');
  ok('user.register（regex/email/数值校验全部通过）');

  // 5. 事件 + ACK + 广播回流
  let receivedBroadcast = false;
  client.onEvent('chat.message', (event) => {
    receivedBroadcast = true;
    return { seen: true, event_id: event.eventId };
  });
  const ack = await client.sendEvent('chat.message', { message: 'hello from bundle' });
  assert.equal(ack.stored, true);
  await sleep(400);
  assert.ok(receivedBroadcast, '应收到自己触发的事件广播');
  ok('sendEvent → ACK → 服务端广播回流');

  // 6. 历史
  const history = await client.call('chat.history', {});
  assert.ok(Array.isArray(history.messages) && history.messages.length >= 1);
  ok('chat.history 读取到已存消息');

  // 7. 并发 100
  const N = 100;
  const start = performance.now();
  const results = await Promise.all(
    Array.from({ length: N }, (_, i) => client.call('system.echo', { message: `c-${i}` }))
  );
  const elapsed = (performance.now() - start).toFixed(1);
  assert.equal(results.length, N);
  assert.equal(results[42].message, 'c-42');
  ok(`并发 ${N} 次调用全部命中（${elapsed}ms，加密/解密未错乱）`);

  client.close();
  console.log(`\n✅ 全部 ${passed} 项通过：优化后的浏览器产物在真实 Rust 服务端面前可靠。\n`);
  process.exit(0);
}

main().catch((err) => {
  console.error('\n❌ e2e 失败:', err);
  process.exit(1);
});
