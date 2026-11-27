/**
 * chacha20poly1305 专用重导出桩文件。
 *
 * 背景：protocol.js 里 getCiphers() 用动态 import('@noble/ciphers/chacha') 加载
 * ChaCha20 后端。esbuild 在打包 IIFE 时会把整个模块命名空间内联，包含
 * xchacha20poly1305 / hchacha / chacha8 / chacha12 等 WSCALL 协议不需要的变体。
 *
 * 本文件通过静态具名重导出，让 esbuild 只对 chacha20poly1305 及其依赖链做
 * tree-shaking，从而裁掉其余变体。构建脚本（scripts/build-browser.mjs）的
 * 插件会将 protocol.js 的动态 import 重定向到此文件。
 *
 * 注意：本文件仅供浏览器打包使用，Node.js 端仍通过 protocol.js 里的动态
 * import 直接加载 @noble/ciphers/chacha。
 */
export { chacha20poly1305 } from '@noble/ciphers/chacha.js';
