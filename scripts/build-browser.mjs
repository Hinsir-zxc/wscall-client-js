/**
 * 浏览器 bundle 构建脚本。
 *
 * 优化策略（相比直接在命令行里调用 esbuild）：
 *
 *  1. 以 src/browser.js 为入口，通过静态具名 import 让 esbuild 对
 *     @noble/ciphers/chacha.js 和 @noble/curves/abstract/montgomery.js
 *     执行精准 tree-shaking，而不是打包整个 @noble/curves/ed25519.js 模块
 *     （后者含 SHA-512、twistedEdwards、Ristretto255、hash-to-curve 等
 *     WSCALL 协议完全不需要的实现）。
 *
 *  2. 插件 nobleSlim：拦截 protocol.js 里 getCiphers() / getX25519() 的
 *     动态 import 语句，在构建时把重型 @noble/curves/ed25519.js 重定向到
 *     轻量的 _x25519-direct.js，把重型 @noble/ciphers/chacha.js 重定向到
 *     仅导出 chacha20poly1305 的 _chacha-stub.js。
 *     这样 esbuild 不需要为动态 import 保留完整的模块命名空间，
 *     进一步压缩产物体积。
 *
 *  3. --legal-comments=none：去掉 noble 库尾部的许可注释块，节省约 500 B。
 *
 * 用法：npm run build（由 package.json 调用）
 */
import * as esbuild from 'esbuild';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const entry = resolve(rootDir, 'src/browser.js');

// ── esbuild 插件：nobleSlim ──────────────────────────────────────────────────
//
// 将 protocol.js 内针对重型 @noble 子模块的"动态 import"重定向到轻量本地桩。
// 仅对 kind === 'dynamic-import' 生效；browser.js 里对 @noble/ciphers/chacha.js
// 的静态具名 import 不受影响，仍由 esbuild 正常 tree-shake。
const nobleSlim = {
  name: 'nobleSlim',
  setup(build) {
    // @noble/curves/ed25519(.js) → _x25519-direct.js（约 9 KB，vs 完整 ed25519.js 31 KB）
    build.onResolve(
      { filter: /@noble\/curves\/ed25519(\.js)?$/ },
      ({ kind }) => {
        // 仅拦截动态 import（来自 protocol.js 的 getX25519 兜底路径）；
        // browser.js 里的静态具名 import 不受影响，正常由 esbuild tree-shake。
        if (kind !== 'dynamic-import') return undefined;
        return { path: resolve(rootDir, 'src/_x25519-direct.js') };
      },
    );

    // @noble/ciphers/chacha(.js) → _chacha-stub.js（仅含 chacha20poly1305 及依赖链）
    build.onResolve(
      { filter: /@noble\/ciphers\/chacha(\.js)?$/ },
      ({ kind }) => {
        if (kind !== 'dynamic-import') return undefined;
        return { path: resolve(rootDir, 'src/_chacha-stub.js') };
      },
    );
  },
};

// ── 公共 esbuild 选项 ─────────────────────────────────────────────────────────
const baseOptions = {
  entryPoints: [entry],
  bundle: true,
  format: 'iife',
  globalName: 'WscallClient',
  platform: 'browser',
  target: 'es2020',
  // ws 只在 Node.js 路径用到；浏览器有原生 WebSocket，无需打包 ws 模块。
  external: ['ws'],
  plugins: [nobleSlim],
  // 不输出 noble 库尾部的 /*! ... */ 许可注释，节省约 500 字节。
  legalComments: 'none',
};

// ── 构建两次：可读版 + 压缩版 ─────────────────────────────────────────────────
async function build() {
  const results = await Promise.allSettled([
    esbuild.build({
      ...baseOptions,
      outfile: resolve(rootDir, 'dist/wscall-client.browser.js'),
    }),
    esbuild.build({
      ...baseOptions,
      minify: true,
      outfile: resolve(rootDir, 'dist/wscall-client.browser.min.js'),
    }),
  ]);

  let failed = false;
  for (const r of results) {
    if (r.status === 'rejected') {
      console.error(r.reason);
      failed = true;
    }
  }
  if (failed) process.exit(1);

  // 打印产物大小，方便确认体积缩减效果。
  const { statSync } = await import('node:fs');
  const minPath = resolve(rootDir, 'dist/wscall-client.browser.min.js');
  const rawPath = resolve(rootDir, 'dist/wscall-client.browser.js');
  const fmt = (b) => b >= 1024 ? `${(b / 1024).toFixed(1)} KB` : `${b} B`;
  console.log(`✓ dist/wscall-client.browser.js     ${fmt(statSync(rawPath).size)}`);
  console.log(`✓ dist/wscall-client.browser.min.js ${fmt(statSync(minPath).size)}`);
}

build();
