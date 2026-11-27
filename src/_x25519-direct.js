/**
 * 最小化 X25519 实现，专供浏览器打包使用。
 *
 * 背景：@noble/curves/ed25519.js 除了 x25519，还在顶层初始化了
 * RistrettoPoint / ed25519 / hash-to-curve 等大量 ECDH 不需要的代码，
 * 导致动态 import 时 esbuild 无法裁剪，打包体积膨胀近 30 KB。
 *
 * 本文件直接引用 @noble/curves/abstract/montgomery.js，仅携带 X25519
 * 所需的 Montgomery 阶梯 + 模运算工具，跳过 SHA-512、twisted Edwards、
 * Ristretto255 等无关实现。经实测 minified 后约 9 KB（对比 ed25519.js
 * 整包的 31 KB），缩减超过 68%。
 *
 * 用法（浏览器入口 browser.js 在初始化时注入，Node.js 无需手动引用）：
 *   import { x25519 } from './_x25519-direct.js';
 *   initX25519(x25519);
 */
import { montgomery } from '@noble/curves/abstract/montgomery.js';
import { mod, pow2 } from '@noble/curves/abstract/modular.js';

// Curve25519 素数域：2^255 − 19（与 ed25519.js 中的常量完全一致）
const P = BigInt('0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed');
const _1n = BigInt(1);
const _2n = BigInt(2);
const _3n = BigInt(3);

/**
 * RFC 7748 §5 要求的 X25519 标量钳位：
 * - 首字节最低三位清零（确保是 8 的倍数）
 * - 末字节最高位清零、次高位清零后再置 1（确保标量在 [2^254, 2^255) 内）
 */
function adjustScalarBytes(bytes) {
  bytes[0] &= 248;   // 0b1111_1000
  bytes[31] &= 127;  // 0b0111_1111
  bytes[31] |= 64;   // 0b0100_0000
  return bytes;
}

/**
 * 快速幂加法链，计算 x^((p+3)/8) = x^(2^252−3) 并顺便返回 b2 = x^3。
 * 与 ed25519.js 中 ed25519_pow_2_252_3() 完全等价，仅内联了 BigInt 常量。
 *
 * @returns {{ pow_p_5_8: bigint, b2: bigint }}
 */
function _pow2_252_3(x) {
  const _5n = BigInt(5), _10n = BigInt(10), _20n = BigInt(20), _40n = BigInt(40), _80n = BigInt(80);
  const x2 = (x * x) % P;
  const b2 = (x2 * x) % P;                          // x^3      = x^(2^2−1)
  const b4 = (pow2(b2, _2n, P) * b2) % P;          // x^15     = x^(2^4−1)
  const b5 = (pow2(b4, _1n, P) * x) % P;           // x^31     = x^(2^5−1)
  const b10 = (pow2(b5, _5n, P) * b5) % P;         // x^(2^10−1)
  const b20 = (pow2(b10, _10n, P) * b10) % P;      // x^(2^20−1)
  const b40 = (pow2(b20, _20n, P) * b20) % P;      // x^(2^40−1)
  const b80 = (pow2(b40, _40n, P) * b40) % P;      // x^(2^80−1)
  const b160 = (pow2(b80, _80n, P) * b80) % P;     // x^(2^160−1)
  const b240 = (pow2(b160, _80n, P) * b80) % P;    // x^(2^240−1)
  const b250 = (pow2(b240, _10n, P) * b10) % P;    // x^(2^250−1)
  const pow_p_5_8 = (pow2(b250, _2n, P) * x) % P;  // x^(2^252−3) = x^((p+3)/8)
  return { pow_p_5_8, b2 };
}

/**
 * 费马小定理求逆元：x^(P−2) mod P = x^(2^255−21) mod P。
 *
 * montgomery.js 调用此函数来还原 z_2^(P−2)，完成 Montgomery 阶梯的最后一步。
 * 使用与 ed25519.js x25519 定义完全相同的加法链，确保数值行为一致。
 */
function powPminus2(x) {
  const { pow_p_5_8, b2 } = _pow2_252_3(x);
  // pow_p_5_8 = x^((p−5)/8)，则 (x^((p−5)/8))^(2^3) × x^3 = x^(p−2)
  return mod(pow2(pow_p_5_8, _3n, P) * b2, P);
}

export const x25519 = montgomery({ P, type: 'x25519', powPminus2, adjustScalarBytes });
