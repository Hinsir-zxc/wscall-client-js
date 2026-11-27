# 更新日志

本文件记录 wscall-client（JavaScript SDK）的重要变更。版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)，
JS SDK 的版本线独立于 Rust 侧的 wscall。

格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [0.6.0] - 2026-11-26

浏览器分发产物（`dist/wscall-client.browser.min.js`）的极致体积优化，无破坏性 API 变更。

### Added

- 新增公共导出 `initX25519(impl)`：与既有的 `initCiphers()` 对称，允许在使用方注入自定义
  X25519 实现；浏览器产物在模块加载时据此静态注入精简实现，Node 侧仍保留动态 import 兜底。

### Optimized

- **浏览器产物体积从 72,079 字节（约 70.4 KiB）缩减到 38,243 字节（37.3 KiB），降幅约 46.9%。**
- 根因：原打包把整个 `@noble/curves/ed25519.js`（含 ed25519 签名、RistrettoPoint、hash-to-curve、
  x25519）连同 SHA-512 一并内联——因为 `getX25519()` 的动态 `import()` 会强制 esbuild 保留整个模块
  命名空间，且该模块存在顶层副作用导致无法 tree-shake。
- 三层叠加优化：
  1. 新增 `src/_x25519-direct.js`：直接调用 `@noble/curves/abstract/montgomery.js` 内联 curve25519
     参数（`mod` / `pow2` / 费马小定理求逆元）实现 x25519，绕过整个 ed25519.js，裁掉
     SHA-512 / RistrettoPoint / twistedEdwards / hashToCurve / ed25519ctx。
  2. 新增 `src/_chacha-stub.js`：仅重导出 `chacha20poly1305`，让 esbuild 静态 tree-shake 掉
     `xchacha20poly1305` / `hchacha` / `chacha8` / `chacha12`。
  3. 新增 `src/browser.js`（浏览器打包入口）+ `scripts/build-browser.mjs`（esbuild 插件在构建期把
     `protocol.js` 里的动态 import 重定向到上述精简模块），构建改由该脚本驱动。

### Verified

- 单元冒烟测试 13/13 通过（`npm test`）：产物全局名/导出齐全、无裸说明符残留、X25519 会话密钥一致、
  ChaCha20-Poly1305 帧编解码往返、AEAD 拒绝篡改。
- 联合 Rust `demo_server` 端到端联调（`scripts/e2e-browser-bundle.mjs`）：ECDH 与 PSK 两种模式各 8 项
  全部通过，覆盖真实握手、各路由调用、附件、事件广播回流与 100 并发。

## [0.5.0]

### Fixed

- 修复浏览器形态客户端的入站 idle 误判导致的周期性自杀式重连（浏览器 `WebSocket` 无 ping/pong 控制帧）。
- 修复终端认证拒绝后的处理，以及重连定时器叠加的问题。

## [0.4.0]

- 首个对外发布版本线（npm registry 已发布）。

[0.6.0]: https://github.com/Hinsir-zxc/wscall-client-js/compare/v0.4.0...main
