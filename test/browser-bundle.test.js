/**
 * 浏览器分发产物的冒烟测试。
 *
 * 背景：聊天室服务端（chat 项目）会把 `dist/wscall-client.browser.min.js`
 * 作为 vendor 文件直接分发给浏览器，不再依赖公共 CDN。打包因此成了发布面的
 * 一部分，而它最容易回归的正是三件事：
 *   1. IIFE 挂上的全局名与导出成员是否齐全（浏览器只认 `window.WscallClient`）；
 *   2. 两个动态 import 的依赖（`@noble/ciphers/chacha`、`@noble/curves`）是否
 *      被内联干净——产物里若残留裸说明符，浏览器会直接抛错；
 *   3. 内联之后 X25519 与 ChaCha20-Poly1305 是否仍然可用（ECDH 握手的最小闭环）。
 *
 * 运行前需先 `npm run build`。
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const bundlePath = fileURLToPath(new URL('../dist/wscall-client.browser.min.js', import.meta.url));
const readablePath = fileURLToPath(new URL('../dist/wscall-client.browser.js', import.meta.url));

if (!existsSync(bundlePath)) {
  throw new Error('缺少浏览器产物，请先执行 npm run build');
}

const source = readFileSync(bundlePath, 'utf8');

// 产物是 IIFE：用间接 eval 在全局作用域执行，让 `var WscallClient` 真的挂到
// globalThis 上，模拟 <script> 标签的加载语义。
(0, eval)(source);
const Wscall = globalThis.WscallClient;

test('产物保留了 dist/ 之外的可读版本', () => {
  assert.ok(existsSync(readablePath), 'dist/wscall-client.browser.js 应同时产出，便于排查');
});

test('IIFE 挂载了约定的全局名与导出成员', () => {
  assert.equal(typeof Wscall, 'object', '缺少 window.WscallClient');
  // chat-client.js 依赖的具体入口，缺一不可。
  for (const name of [
    'WscallClient',
    'WscallClientConfig',
    'ClientError',
    'FrameCodec',
    'MessageType',
    'EncryptionKind',
    'buildApiRequest',
    'generateEcdhKeypair',
    'deriveEcdhSessionKey',
    'initCiphers',
    'createTextAttachment',
    'attachmentRef',
  ]) {
    assert.ok(name in Wscall, `导出缺失: ${name}`);
  }
});

test('打包后不再残留裸说明符', () => {
  // 浏览器无法解析 `@noble/...` 这类说明符，内联必须彻底。
  assert.doesNotMatch(source, /from\s*["']@noble/, '产物里仍有 @noble 静态导入');
  assert.doesNotMatch(source, /import\(\s*["']@noble/, '产物里仍有 @noble 动态导入');
});

test('内联的 X25519 仍能算出一致的会话密钥', async () => {
  const a = await Wscall.generateEcdhKeypair();
  const b = await Wscall.generateEcdhKeypair();
  const keyA = await Wscall.deriveEcdhSessionKey(a.privateKey, b.publicKey);
  const keyB = await Wscall.deriveEcdhSessionKey(b.privateKey, a.publicKey);
  assert.equal(keyA.length, 32);
  assert.deepEqual(Array.from(keyA), Array.from(keyB), '双方会话密钥应一致');
});

test('内联的 ChaCha20-Poly1305 帧编解码可往返', async () => {
  const key = new Uint8Array(32).fill(3);
  const sender = new Wscall.FrameCodec().withChaCha20Key(key);
  const receiver = new Wscall.FrameCodec().withChaCha20Key(key);
  const body = Wscall.buildApiRequest('req-1', 'system.echo', { message: '服务端分发' });

  const frame = await sender.encode(body);
  // 帧头是 len(u32) + messageType(u8)，加密方式属于连接态不入帧头。
  assert.equal(frame[4], Wscall.MessageType.Api, '帧头的 messageType 应为 Api');
  // 明文里的路由名不应裸露在密文段中。
  const bytes = Buffer.from(frame.subarray(5));
  assert.ok(!bytes.includes(Buffer.from('system.echo').toString('latin1')), '密文裸露了明文');

  const decoded = await receiver.decode(frame);
  assert.equal(decoded.body.i, 'req-1');
  assert.equal(decoded.body.r, 'system.echo');
  assert.deepEqual(decoded.body.p, { message: '服务端分发' });
});

test('篡改帧会被 AEAD 拒绝', async () => {
  const key = new Uint8Array(32).fill(3);
  const codec = new Wscall.FrameCodec().withChaCha20Key(key);
  const frame = await codec.encode(Wscall.buildApiRequest('req-2', 'system.echo', {}));
  frame[frame.length - 1] ^= 0x01;
  await assert.rejects(() => codec.decode(frame), 'AEAD 校验本应失败');
});
