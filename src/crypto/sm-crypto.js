/**
 * GuardAuth - 国密算法核心模块
 * 支持SM2/SM3/SM4算法
 * 符合GM/T标准
 */

// ==================== SM3 哈希算法 ====================
const SM3_IV = [0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
                0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e];

const SM3_TJ = [];
for (let i = 0; i < 16; i++) SM3_TJ[i] = 0x79cc4519;
for (let i = 16; i < 64; i++) SM3_TJ[i] = 0x7a879d8a;

function sm3Rotl(x, n) {
  return (x << n) | (x >>> (32 - n));
}

function sm3P0(x) { return x ^ sm3Rotl(x, 9) ^ sm3Rotl(x, 17); }
function sm3P1(x) { return x ^ sm3Rotl(x, 15) ^ sm3Rotl(x, 23); }
function sm3FF0(x, y, z) { return x ^ y ^ z; }
function sm3FF1(x, y, z) { return (x & y) | (x & z) | (y & z); }
function sm3GG0(x, y, z) { return x ^ y ^ z; }
function sm3GG1(x, y, z) { return (x & y) | (~x & z); }

export function sm3Hash(message) {
  const msg = typeof message === 'string' ? new TextEncoder().encode(message) : message;
  const len = msg.length;
  const totalLen = Math.ceil((len + 9) / 64) * 64;
  const padded = new Uint8Array(totalLen);
  padded.set(msg);
  padded[len] = 0x80;
  const bitLen = BigInt(len * 8);
  const paddedView = new DataView(padded.buffer);
  paddedView.setBigUint64(totalLen - 8, bitLen, false);

  let V = [...SM3_IV];

  for (let i = 0; i < totalLen; i += 64) {
    const W = new Array(68);
    const W1 = new Array(64);

    for (let j = 0; j < 16; j++) {
      W[j] = paddedView.getUint32(i + j * 4, false);
    }
    for (let j = 16; j < 68; j++) {
      W[j] = sm3P1(W[j - 16] ^ W[j - 9] ^ sm3Rotl(W[j - 3], 15)) ^ sm3Rotl(W[j - 13], 7) ^ W[j - 6];
    }
    for (let j = 0; j < 64; j++) {
      W1[j] = W[j] ^ W[j + 4];
    }

    let [A, B, C, D, E, F, G, H] = V;

    for (let j = 0; j < 64; j++) {
      const SS1 = sm3Rotl(sm3Rotl(A, 12) + E + sm3Rotl(SM3_TJ[j], j), 7);
      const SS2 = SS1 ^ sm3Rotl(A, 12);
      const TT1 = (j < 16 ? sm3FF0(A, B, C) : sm3FF1(A, B, C)) + D + SS2 + W1[j];
      const TT2 = (j < 16 ? sm3GG0(E, F, G) : sm3GG1(E, F, G)) + H + SS1 + W[j];
      D = C;
      C = sm3Rotl(B, 9);
      B = A;
      A = TT1;
      H = G;
      G = sm3Rotl(F, 19);
      F = E;
      E = sm3P0(TT2);
    }

    V[0] ^= A; V[1] ^= B; V[2] ^= C; V[3] ^= D;
    V[4] ^= E; V[5] ^= F; V[6] ^= G; V[7] ^= H;
  }

  const result = new Uint8Array(32);
  const resultView = new DataView(result.buffer);
  for (let i = 0; i < 8; i++) {
    resultView.setUint32(i * 4, V[i], false);
  }
  return result;
}

export function sm3Hmac(message, key) {
  const blockSize = 64;
  let keyBytes = typeof key === 'string' ? new TextEncoder().encode(key) : key;

  if (keyBytes.length > blockSize) {
    keyBytes = sm3Hash(keyBytes);
  }
  if (keyBytes.length < blockSize) {
    const padded = new Uint8Array(blockSize);
    padded.set(keyBytes);
    keyBytes = padded;
  }

  const oKeyPad = new Uint8Array(blockSize);
  const iKeyPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    oKeyPad[i] = keyBytes[i] ^ 0x5c;
    iKeyPad[i] = keyBytes[i] ^ 0x36;
  }

  const msg = typeof message === 'string' ? new TextEncoder().encode(message) : message;
  const inner = new Uint8Array(blockSize + msg.length);
  inner.set(iKeyPad);
  inner.set(msg, blockSize);

  const innerHash = sm3Hash(inner);
  const outer = new Uint8Array(blockSize + 32);
  outer.set(oKeyPad);
  outer.set(innerHash, blockSize);

  return sm3Hash(outer);
}

export async function sm3Pbkdf2(password, salt, iterations, keyLength) {
  const passBytes = typeof password === 'string' ? new TextEncoder().encode(password) : password;
  const saltBytes = typeof salt === 'string' ? new TextEncoder().encode(salt) : salt;

  const blockCount = Math.ceil(keyLength / 32);
  const result = new Uint8Array(blockCount * 32);

  for (let i = 1; i <= blockCount; i++) {
    const block = new Uint8Array(saltBytes.length + 4);
    block.set(saltBytes);
    const view = new DataView(block.buffer);
    view.setUint32(saltBytes.length, i, false);

    let U = sm3Hmac(block, passBytes);
    let T = new Uint8Array(U);

    for (let j = 1; j < iterations; j++) {
      U = sm3Hmac(U, passBytes);
      for (let k = 0; k < 32; k++) {
        T[k] ^= U[k];
      }
    }

    result.set(T, (i - 1) * 32);
  }

  return result.slice(0, keyLength);
}

// ==================== SM4 分组加密算法 ====================

function sm4Rotl(value, shift) {
  return (value << shift) | (value >>> (32 - shift));
}
const SM4_SBOX = [
  0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
  0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
  0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
  0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
  0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
  0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
  0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
  0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
  0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
  0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
  0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
  0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
  0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
  0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
  0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
  0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48
];

const SM4_FK = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc];
const SM4_CK = [
  0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269, 0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9,
  0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249, 0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9,
  0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229, 0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299,
  0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209, 0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279
];

function sm4Tao(value) {
  return SM4_SBOX[(value >>> 24) & 0xff] << 24 |
         SM4_SBOX[(value >>> 16) & 0xff] << 16 |
         SM4_SBOX[(value >>> 8) & 0xff] << 8 |
         SM4_SBOX[value & 0xff];
}

function sm4L(value) {
  return value ^ sm4Rotl(value, 2) ^ sm4Rotl(value, 10) ^ sm4Rotl(value, 18) ^ sm3Rotl(value, 24);
}

function sm4LPrime(value) {
  return value ^ sm4Rotl(value, 13) ^ sm4Rotl(value, 23);
}

function sm4KeyExpansion(key) {
  const K = new Array(36);
  const rk = new Array(32);

  const keyView = new DataView(key.buffer || key.slice().buffer);
  for (let i = 0; i < 4; i++) {
    K[i] = keyView.getUint32(i * 4, false) ^ SM4_FK[i];
  }

  for (let i = 0; i < 32; i++) {
    K[i + 4] = K[i] ^ sm4LPrime(sm4Tao(K[i + 1] ^ K[i + 2] ^ K[i + 3] ^ SM4_CK[i]));
    rk[i] = K[i + 4];
  }

  return rk;
}

function sm4F(X0, X1, X2, X3, rk) {
  return X0 ^ sm4L(sm4Tao(X1 ^ X2 ^ X3 ^ rk));
}

function sm4CryptBlock(input, output, rk, encrypt) {
  const X = new Array(36);
  const inView = new DataView(input.buffer || input.slice().buffer);

  for (let i = 0; i < 4; i++) {
    X[i] = inView.getUint32(i * 4, false);
  }

  for (let i = 0; i < 32; i++) {
    const rki = encrypt ? rk[i] : rk[31 - i];
    X[i + 4] = sm4F(X[i], X[i + 1], X[i + 2], X[i + 3], rki);
  }

  const outView = new DataView(output.buffer);
  for (let i = 0; i < 4; i++) {
    outView.setUint32(i * 4, X[35 - i], false);
  }
}

export function sm4Encrypt(plaintext, key, iv, mode = 'CBC') {
  const plain = typeof plaintext === 'string' ? new TextEncoder().encode(plaintext) : plaintext;
  const keyBytes = key.length === 16 ? key : new Uint8Array(key).slice(0, 16);
  const ivBytes = iv && iv.length === 16 ? iv : new Uint8Array(16);

  const rk = sm4KeyExpansion(keyBytes);
  const blockSize = 16;
  const padLen = blockSize - (plain.length % blockSize);
  const padded = new Uint8Array(plain.length + padLen);
  padded.set(plain);
  padded.fill(padLen, plain.length);

  const numBlocks = padded.length / blockSize;
  const ciphertext = new Uint8Array(padded.length);

  let prevBlock = ivBytes;

  for (let i = 0; i < numBlocks; i++) {
    const block = padded.slice(i * blockSize, (i + 1) * blockSize);

    if (mode === 'CBC') {
      for (let j = 0; j < blockSize; j++) {
        block[j] ^= prevBlock[j];
      }
    }

    const outBlock = ciphertext.subarray(i * blockSize, (i + 1) * blockSize);
    sm4CryptBlock(block, outBlock, rk, true);
    prevBlock = outBlock;
  }

  return ciphertext;
}

export function sm4Decrypt(ciphertext, key, iv, mode = 'CBC') {
  const cipher = ciphertext;
  const keyBytes = key.length === 16 ? key : new Uint8Array(key).slice(0, 16);
  const ivBytes = iv && iv.length === 16 ? iv : new Uint8Array(16);

  const rk = sm4KeyExpansion(keyBytes);
  const blockSize = 16;
  const numBlocks = cipher.length / blockSize;

  const plaintext = new Uint8Array(cipher.length);
  let prevBlock = ivBytes;

  for (let i = 0; i < numBlocks; i++) {
    const block = cipher.slice(i * blockSize, (i + 1) * blockSize);
    const outBlock = plaintext.subarray(i * blockSize, (i + 1) * blockSize);

    sm4CryptBlock(block, outBlock, rk, false);

    if (mode === 'CBC') {
      for (let j = 0; j < blockSize; j++) {
        outBlock[j] ^= prevBlock[j];
      }
    }

    prevBlock = block;
  }

  const padLen = plaintext[plaintext.length - 1];
  return plaintext.slice(0, plaintext.length - padLen);
}

// ==================== SM2 非对称加密算法 ====================
// 简化的SM2实现 - 基于椭圆曲线
const SM2_P = BigInt('0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF');
const SM2_A = BigInt('0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC');
const SM2_B = BigInt('0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93');
const SM2_N = BigInt('0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123');
const SM2_GX = BigInt('0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7');
const SM2_GY = BigInt('0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0');

function modInverse(a, m) {
  let [old_r, r] = [a, m];
  let [old_s, s] = [BigInt(1), BigInt(0)];

  while (r !== BigInt(0)) {
    const quotient = old_r / r;
    [old_r, r] = [r, old_r - quotient * r];
    [old_s, s] = [s, old_s - quotient * s];
  }

  return ((old_s % m) + m) % m;
}

function pointAdd(P, Q) {
  if (!P) return Q;
  if (!Q) return P;

  const [x1, y1] = P;
  const [x2, y2] = Q;

  if (x1 === x2) {
    if (y1 !== y2) return null;
    const s = ((BigInt(3) * x1 * x1 + SM2_A) * modInverse(BigInt(2) * y1, SM2_P)) % SM2_P;
    const x3 = (s * s - BigInt(2) * x1) % SM2_P;
    const y3 = (s * (x1 - x3) - y1) % SM2_P;
    return [(x3 + SM2_P) % SM2_P, (y3 + SM2_P) % SM2_P];
  }

  const s = ((y2 - y1) * modInverse(x2 - x1, SM2_P)) % SM2_P;
  const x3 = (s * s - x1 - x2) % SM2_P;
  const y3 = (s * (x1 - x3) - y1) % SM2_P;
  return [(x3 + SM2_P) % SM2_P, (y3 + SM2_P) % SM2_P];
}

function pointMul(k, P) {
  let result = null;
  let addend = P;
  let kBig = k;

  while (kBig > BigInt(0)) {
    if (kBig & BigInt(1)) {
      result = pointAdd(result, addend);
    }
    addend = pointAdd(addend, addend);
    kBig >>= BigInt(1);
  }

  return result;
}

export function sm2GenerateKeyPair() {
  const privateKey = BigInt('0x' + Array.from(crypto.getRandomValues(new Uint8Array(32)))
    .map(b => b.toString(16).padStart(2, '0')).join('')) % SM2_N;
  const publicKey = pointMul(privateKey, [SM2_GX, SM2_GY]);

  return {
    privateKey: privateKey.toString(16).padStart(64, '0'),
    publicKey: {
      x: publicKey[0].toString(16).padStart(64, '0'),
      y: publicKey[1].toString(16).padStart(64, '0')
    }
  };
}

export function sm2Sign(message, privateKeyHex) {
  const msg = typeof message === 'string' ? new TextEncoder().encode(message) : message;
  const msgHash = sm3Hash(msg);
  const e = BigInt('0x' + Array.from(msgHash).map(b => b.toString(16).padStart(2, '0')).join(''));
  const d = BigInt('0x' + privateKeyHex);

  let k, R;
  do {
    k = BigInt('0x' + Array.from(crypto.getRandomValues(new Uint8Array(32)))
      .map(b => b.toString(16).padStart(2, '0')).join('')) % SM2_N;
    R = pointMul(k, [SM2_GX, SM2_GY]);
  } while (R[0] % SM2_N === BigInt(0));

  const r = (e + R[0]) % SM2_N;
  const s = (modInverse(BigInt(1) + d, SM2_N) * (k - r * d)) % SM2_N;

  return {
    r: ((r + SM2_N) % SM2_N).toString(16).padStart(64, '0'),
    s: ((s + SM2_N) % SM2_N).toString(16).padStart(64, '0')
  };
}

export function sm2Verify(message, signature, publicKey) {
  const msg = typeof message === 'string' ? new TextEncoder().encode(message) : message;
  const msgHash = sm3Hash(msg);
  const e = BigInt('0x' + Array.from(msgHash).map(b => b.toString(16).padStart(2, '0')).join(''));

  const r = BigInt('0x' + signature.r);
  const s = BigInt('0x' + signature.s);
  const Px = BigInt('0x' + publicKey.x);
  const Py = BigInt('0x' + publicKey.y);

  if (r <= BigInt(0) || r >= SM2_N || s <= BigInt(0) || s >= SM2_N) {
    return false;
  }

  const t = (r + s) % SM2_N;
  if (t === BigInt(0)) return false;

  const sG = pointMul(s, [SM2_GX, SM2_GY]);
  const tP = pointMul(t, [Px, Py]);
  const R = pointAdd(sG, tP);

  if (!R) return false;

  const v = (e + R[0]) % SM2_N;
  return v === r;
}

// ==================== 工具函数 ====================
export function base64Encode(bytes) {
  const binString = Array.from(bytes, (byte) => String.fromCharCode(byte)).join("");
  return btoa(binString);
}

export function base64Decode(base64) {
  const binString = atob(base64);
  return Uint8Array.from(binString, (m) => m.charCodeAt(0));
}

export function hexEncode(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

export function hexDecode(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
  }
  return bytes;
}

export function generateRandomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

// ==================== 加密导出数据结构 ====================
export async function encryptSecret(plainSecret, userPassword) {
  const salt = generateRandomBytes(16);
  const kdfKey = await sm3Pbkdf2(userPassword, salt, 100000, 16);
  const iv = generateRandomBytes(16);
  const encrypted = sm4Encrypt(plainSecret, kdfKey, iv, 'CBC');
  const hmac = sm3Hmac(encrypted, kdfKey);

  return {
    ciphertext: base64Encode(encrypted),
    iv: base64Encode(iv),
    salt: base64Encode(salt),
    hmac: base64Encode(hmac),
    version: 'GMv1.1',
    algorithm: 'SM4-CBC-SM3HMAC',
    kdfIterations: 100000
  };
}

export async function decryptSecret(encryptedData, userPassword) {
  const salt = base64Decode(encryptedData.salt);
  const iv = base64Decode(encryptedData.iv);
  const ciphertext = base64Decode(encryptedData.ciphertext);
  const hmac = base64Decode(encryptedData.hmac);

  const kdfKey = await sm3Pbkdf2(userPassword, salt, encryptedData.kdfIterations || 100000, 16);
  const computedHmac = sm3Hmac(ciphertext, kdfKey);

  if (hexEncode(computedHmac) !== hexEncode(hmac)) {
    throw new Error('HMAC verification failed - data may be tampered');
  }

  const decrypted = sm4Decrypt(ciphertext, kdfKey, iv, 'CBC');
  return new TextDecoder().decode(decrypted);
}
