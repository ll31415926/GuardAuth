/**
 * GuardAuth - TOTP算法模块
 * 符合RFC 6238标准
 * 支持SHA-1/SHA-256/SHA-512
 */

import { sm3Hash, base64Encode, base64Decode, hexEncode } from './sm-crypto.js';

// Base32编码/解码
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Decode(encoded) {
  const cleaned = encoded.toUpperCase().replace(/[^A-Z2-7]/g, '');
  const result = [];
  let buffer = 0;
  let bitsLeft = 0;

  for (const char of cleaned) {
    buffer = (buffer << 5) | BASE32_ALPHABET.indexOf(char);
    bitsLeft += 5;

    if (bitsLeft >= 8) {
      bitsLeft -= 8;
      result.push((buffer >> bitsLeft) & 0xff);
    }
  }

  return new Uint8Array(result);
}

function base32Encode(data) {
  let result = '';
  let buffer = 0;
  let bitsLeft = 0;

  for (const byte of data) {
    buffer = (buffer << 8) | byte;
    bitsLeft += 8;

    while (bitsLeft >= 5) {
      bitsLeft -= 5;
      result += BASE32_ALPHABET[(buffer >> bitsLeft) & 0x1f];
    }
  }

  if (bitsLeft > 0) {
    result += BASE32_ALPHABET[(buffer << (5 - bitsLeft)) & 0x1f];
  }

  return result;
}

// HMAC-SHA1
async function hmacSha1(key, message) {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    key,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign('HMAC', cryptoKey, message);
  return new Uint8Array(signature);
}

// HMAC-SHA256
async function hmacSha256(key, message) {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    key,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign('HMAC', cryptoKey, message);
  return new Uint8Array(signature);
}

// HMAC-SHA512
async function hmacSha512(key, message) {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    key,
    { name: 'HMAC', hash: 'SHA-512' },
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign('HMAC', cryptoKey, message);
  return new Uint8Array(signature);
}

// 生成TOTP
export async function generateTOTP(secret, options = {}) {
  const {
    algorithm = 'SHA-1',
    digits = 6,
    period = 30,
    timestamp = Date.now()
  } = options;

  // 解码密钥
  let key;
  try {
    // 尝试Base32解码
    key = base32Decode(secret);
  } catch {
    // 尝试Hex解码
    key = new Uint8Array(secret.match(/.{2}/g).map(b => parseInt(b, 16)));
  }

  // 计算时间步长
  const counter = Math.floor(timestamp / 1000 / period);
  const counterBuffer = new ArrayBuffer(8);
  const counterView = new DataView(counterBuffer);
  counterView.setBigUint64(0, BigInt(counter), false);

  // 计算HMAC
  let hmac;
  switch (algorithm.toUpperCase()) {
    case 'SHA-256':
      hmac = await hmacSha256(key, new Uint8Array(counterBuffer));
      break;
    case 'SHA-512':
      hmac = await hmacSha512(key, new Uint8Array(counterBuffer));
      break;
    case 'SHA-1':
    default:
      hmac = await hmacSha1(key, new Uint8Array(counterBuffer));
      break;
  }

  // 动态截断
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  // 取模得到指定位数的验证码
  const otp = code % Math.pow(10, digits);
  return otp.toString().padStart(digits, '0');
}

// 验证TOTP（带时间漂移容错）
export async function verifyTOTP(token, secret, options = {}) {
  const {
    algorithm = 'SHA-1',
    digits = 6,
    period = 30,
    window = 1, // 前后容错窗口
    timestamp = Date.now()
  } = options;

  for (let i = -window; i <= window; i++) {
    const checkTime = timestamp + (i * period * 1000);
    const expected = await generateTOTP(secret, {
      algorithm,
      digits,
      period,
      timestamp: checkTime
    });

    if (token === expected) {
      return {
        valid: true,
        drift: i
      };
    }
  }

  return { valid: false };
}

// 生成TOTP URI (用于二维码)
export function generateTOTPUri(options) {
  const {
    secret,
    label,
    issuer = 'GuardAuth',
    algorithm = 'SHA1',
    digits = 6,
    period = 30
  } = options;

  const encodedLabel = encodeURIComponent(label);
  const encodedIssuer = encodeURIComponent(issuer);

  return `otpauth://totp/${encodedLabel}?secret=${secret}&issuer=${encodedIssuer}&algorithm=${algorithm}&digits=${digits}&period=${period}`;
}

// 解析TOTP URI
export function parseTOTPUri(uri) {
  const url = new URL(uri);

  if (url.protocol !== 'otpauth:') {
    throw new Error('Invalid OTP URI protocol');
  }

  const path = decodeURIComponent(url.pathname.substring(1));
  const params = url.searchParams;

  return {
    type: url.host,
    label: path,
    secret: params.get('secret'),
    issuer: params.get('issuer') || '',
    algorithm: params.get('algorithm') || 'SHA1',
    digits: parseInt(params.get('digits')) || 6,
    period: parseInt(params.get('period')) || 30
  };
}

// 生成随机TOTP密钥
export function generateTOTPSecret(length = 20) {
  const randomBytes = crypto.getRandomValues(new Uint8Array(length));
  return base32Encode(randomBytes);
}

// 获取当前TOTP及剩余时间
export async function getCurrentTOTP(secret, options = {}) {
  const timestamp = Date.now();
  const period = options.period || 30;

  const token = await generateTOTP(secret, {
    ...options,
    timestamp
  });

  const elapsed = Math.floor((timestamp / 1000) % period);
  const remaining = period - elapsed;

  return {
    token,
    remaining,
    period,
    progress: (elapsed / period) * 100
  };
}

// 生成二维码数据URL (使用Google Chart API)
export function generateQRCodeDataUrl(uri, size = 200) {
  return `https://api.qrserver.com/v1/create-qr-code/?size=${size}x${size}&data=${encodeURIComponent(uri)}`;
}

// 导出Base32工具
export { base32Encode, base32Decode };
