/**
 * 浏览器 IIFE 打包专用入口。
 *
 * 目标：让 esbuild 在打包时能通过静态具名 import 对 @noble/ciphers 和
 * @noble/curves 做最大程度的 tree-shaking，从而把 wscall-client.browser.min.js
 * 的体积压到最小。
 *
 * 原理：
 *  1. 静态具名 import 仅引入 chacha20poly1305 与 x25519，esbuild 可以裁掉
 *     同模块中未被使用的其他导出（xchacha20poly1305 / ed25519 / Ristretto 等）。
 *  2. 打包后 protocol.js 里的 getCiphers() 和 getX25519() 首先命中注入的
 *     globalThis.__wscall_ciphers / _injectedX25519，动态 import 分支在运行时
 *     永远不会被执行，因此无需打包整个 ed25519.js（含 SHA-512、twistedEdwards、
 *     hash-to-curve 等）和完整的 chacha.js 命名空间。
 *  3. scripts/build-browser.mjs 的 esbuild 插件会将 protocol.js 里的动态 import
 *     语句在构建时重定向到本地桩文件（_x25519-direct.js / _chacha-stub.js），
 *     确保 esbuild 不去内联原始重型模块，进一步缩减包体。
 *
 * 注意：本文件只用于浏览器打包（npm run build），Node.js 端应继续使用
 * src/index.js，保留动态 import 的懒加载语义。
 */

// ── 第一步：引入最小化 crypto 后端并注入 ────────────────────────────────────

// x25519：直接来自 abstract/montgomery.js，跳过 ed25519.js 中的
// RistrettoPoint、ed25519 签名、hash-to-curve 等不相关实现。
import { x25519 } from './_x25519-direct.js';

// chacha20poly1305：通过静态具名重导出桩，让 esbuild 裁掉
// xchacha20poly1305 / hchacha / chacha8 / chacha12 等 WSCALL 不用的变体。
import { chacha20poly1305 } from './_chacha-stub.js';

import { initX25519, initCiphers } from './protocol.js';

// 在任何协议操作之前注入，使 protocol.js 的动态 import 分支成为死代码。
initX25519(x25519);
initCiphers({ chacha20poly1305 });

// ── 第二步：透传完整公共 API ─────────────────────────────────────────────────
// 将所有 SDK 公开符号原样转发给 IIFE 的 window.WscallClient 全局对象。
export {
  WscallClient,
  WscallClientConfig,
  ClientError,
} from './client.js';

export {
  FrameCodec,
  ProtocolError,
  MessageType,
  EncryptionKind,
  DEFAULT_MAX_FRAME_BYTES,
  K_API_REQUEST,
  K_EVENT_EMIT,
  K_API_RESPONSE,
  K_EVENT_ACK,
  K_AUTH_REQUEST,
  K_AUTH_RESPONSE,
  ECDH_DOMAIN_TAG,
  ECDH_KEY_LEN,
  buildApiRequest,
  buildEventEmit,
  buildEventAck,
  buildAuthRequest,
  createAttachment,
  createTextAttachment,
  createBytesAttachment,
  attachmentRef,
  initCiphers,
  initX25519,
  generateEcdhKeypair,
  parsePeerPublic,
  deriveEcdhSessionKey,
} from './protocol.js';
