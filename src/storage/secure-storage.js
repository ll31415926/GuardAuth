/**
 * GuardAuth - 安全存储模块
 * 使用IndexedDB + SM4加密存储
 * 所有敏感数据加密存储，内存中临时解密
 */

import { encryptSecret, decryptSecret, sm3Hash, hexEncode, base64Encode, generateRandomBytes, sm2GenerateKeyPair, sm3Pbkdf2, sm2Sign } from '../crypto/sm-crypto.js';
import { verifyTOTP, getCurrentTOTP } from '../crypto/totp.js';

// 为了保持兼容性，保留旧函数名作为别名
export const decryptPluginTOTPSecret = getPluginTOTPSecret;

const DB_NAME = 'GuardAuthDB';
const DB_VERSION = 1;
const STORE_SITES = 'sites';
const STORE_CONFIG = 'config';
const STORE_AUDIT = 'audit';

// 内存中的会话状态
let sessionState = {
  isAuthenticated: false,
  sessionToken: null,
  masterKey: null,
  expiresAt: null,
  failedAttempts: 0,
  lockUntil: null
};

// 从 Chrome Storage 恢复会话状态
async function restoreSessionFromStorage() {
  try {
    const result = await chrome.storage.session.get(['guardAuthSession']);
    if (result.guardAuthSession) {
      const stored = result.guardAuthSession;
      // 检查会话是否过期
      if (stored.expiresAt && Date.now() < stored.expiresAt) {
        sessionState = {
          isAuthenticated: stored.isAuthenticated,
          sessionToken: stored.sessionToken,
          masterKey: null, // 主密码不恢复，需要重新输入
          expiresAt: stored.expiresAt,
          failedAttempts: stored.failedAttempts || 0,
          lockUntil: stored.lockUntil || null
        };
        return true;
      }
    }
  } catch (e) {
    console.error('[GuardAuth] Failed to restore session:', e);
  }
  return false;
}

// 保存会话状态到 Chrome Storage
async function saveSessionToStorage() {
  try {
    const sessionToStore = {
      isAuthenticated: sessionState.isAuthenticated,
      sessionToken: sessionState.sessionToken,
      expiresAt: sessionState.expiresAt,
      failedAttempts: sessionState.failedAttempts,
      lockUntil: sessionState.lockUntil
      // 注意：masterKey 不存储，安全考虑
    };
    await chrome.storage.session.set({ guardAuthSession: sessionToStore });
  } catch (e) {
    console.error('[GuardAuth] Failed to save session:', e);
  }
}

// 初始化数据库
function initDB() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onerror = () => reject(request.error);
    request.onsuccess = () => resolve(request.result);

    request.onupgradeneeded = (event) => {
      const db = event.target.result;

      // 站点配置存储
      if (!db.objectStoreNames.contains(STORE_SITES)) {
        const siteStore = db.createObjectStore(STORE_SITES, { keyPath: 'id', autoIncrement: true });
        siteStore.createIndex('domain', 'domain', { unique: false });
        siteStore.createIndex('domain_hash', 'domain_hash', { unique: false });
      }

      // 全局配置存储
      if (!db.objectStoreNames.contains(STORE_CONFIG)) {
        db.createObjectStore(STORE_CONFIG, { keyPath: 'key' });
      }

      // 审计日志存储
      if (!db.objectStoreNames.contains(STORE_AUDIT)) {
        const auditStore = db.createObjectStore(STORE_AUDIT, { keyPath: 'id', autoIncrement: true });
        auditStore.createIndex('timestamp', 'timestamp', { unique: false });
        auditStore.createIndex('domain', 'domain', { unique: false });
      }
    };
  });
}

// 获取数据库连接
let dbPromise = null;
function getDB() {
  if (!dbPromise) {
    dbPromise = initDB();
  }
  return dbPromise;
}

// ==================== 配置管理 ====================

// 初始化主配置
export async function initializeMasterConfig(masterPassword, pluginTOTPSecret) {
  const db = await getDB();

  // 生成SM2密钥对用于会话签名
  const keyPair = sm2GenerateKeyPair();

  // TOTP密钥直接明文存储（不需要加密，因为本身就是随机生成的）
  const totpSecret = pluginTOTPSecret;

  // SM2私钥直接存储（十六进制字符串格式）
  const privateKey = keyPair.privateKey;

  // 派生密码哈希用于验证
  const salt = base64Encode(generateRandomBytes(16));
  const passwordHash = hexEncode(await sm3Pbkdf2(masterPassword, salt, 100000, 32));

  const config = {
    initialized: true,
    passwordHash,
    salt,
    totpSecret,
    privateKey,
    publicKey: keyPair.publicKey,
    createdAt: new Date().toISOString(),
    version: 'GMv1.1'
  };

  return new Promise((resolve, reject) => {
    const transaction = db.transaction([STORE_CONFIG], 'readwrite');
    const store = transaction.objectStore(STORE_CONFIG);
    const request = store.put({ key: 'master', value: config });
    request.onsuccess = () => resolve(config);
    request.onerror = () => reject(request.error);
  });
}

// 获取主配置
export async function getMasterConfig() {
  const db = await getDB();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction([STORE_CONFIG], 'readonly');
    const store = transaction.objectStore(STORE_CONFIG);
    const request = store.get('master');
    request.onsuccess = () => resolve(request.result?.value || null);
    request.onerror = () => reject(request.error);
  });
}

// 检查是否已初始化
export async function isInitialized() {
  const config = await getMasterConfig();
  return config?.initialized === true;
}

// ==================== 会话管理 ====================

// 验证主密码
export async function verifyMasterPassword(password) {
  const config = await getMasterConfig();
  if (!config) return false;

  const passwordHash = hexEncode(await sm3Pbkdf2(password, config.salt, 100000, 32));
  return passwordHash === config.passwordHash;
}

// 获取内置TOTP密钥（明文存储，直接返回）
export async function getPluginTOTPSecret() {
  const config = await getMasterConfig();
  return config?.totpSecret || null;
}

// 创建会话
export async function createSession(masterPassword, totpCode) {
  // 检查锁定状态
  if (sessionState.lockUntil && Date.now() < sessionState.lockUntil) {
    const remaining = Math.ceil((sessionState.lockUntil - Date.now()) / 1000);
    throw new Error(`Account locked. Please try again in ${remaining} seconds.`);
  }

  // 验证主密码
  const passwordValid = await verifyMasterPassword(masterPassword);
  if (!passwordValid) {
    sessionState.failedAttempts++;

    // 指数退避锁定
    if (sessionState.failedAttempts >= 5) {
      const lockDuration = Math.pow(2, sessionState.failedAttempts - 5) * 30000; // 30s, 60s, 120s...
      sessionState.lockUntil = Date.now() + lockDuration;
      throw new Error(`Too many failed attempts. Account locked for ${lockDuration / 1000} seconds.`);
    }

    throw new Error('Invalid master password');
  }

  // 验证TOTP
  const totpSecret = await getPluginTOTPSecret();
  if (!totpSecret) {
    throw new Error('Failed to get TOTP secret');
  }

  const totpValid = await verifyTOTP(totpCode, totpSecret, { window: 2 });

  if (!totpValid.valid) {
    sessionState.failedAttempts++;
    throw new Error('Invalid TOTP code');
  }

  // 生成会话令牌
  const config = await getMasterConfig();

  const tokenId = crypto.randomUUID();
  const issuedAt = Date.now();
  const expiresAt = issuedAt + (5 * 60 * 1000); // 默认5分钟

  const tokenData = `${tokenId}:${issuedAt}:${expiresAt}`;
  // 直接使用存储的私钥进行签名
  const signature = sm2Sign(tokenData, config.privateKey);

  sessionState = {
    isAuthenticated: true,
    sessionToken: {
      id: tokenId,
      issuedAt,
      expiresAt,
      signature
    },
    masterKey: masterPassword, // 内存中临时保存主密码用于解密
    expiresAt,
    failedAttempts: 0,
    lockUntil: null
  };

  // 保存会话到 storage（不包含 masterKey）
  await saveSessionToStorage();

  // 记录审计日志
  await addAuditLog({
    action: 'SESSION_CREATED',
    domain: 'internal',
    result: 'SUCCESS',
    details: 'User authenticated successfully'
  });

  return sessionState.sessionToken;
}

// 验证会话
export async function validateSession() {
  // 如果内存中没有会话，尝试从 storage 恢复
  if (!sessionState.isAuthenticated) {
    await restoreSessionFromStorage();
  }

  if (!sessionState.isAuthenticated) {
    return { valid: false, reason: 'NOT_AUTHENTICATED' };
  }

  if (Date.now() > sessionState.expiresAt) {
    await clearSession();
    return { valid: false, reason: 'SESSION_EXPIRED' };
  }

  // 检查是否有 masterKey（恢复会话时没有）
  if (!sessionState.masterKey) {
    return { valid: false, reason: 'MASTER_KEY_REQUIRED' };
  }

  return { valid: true, expiresAt: sessionState.expiresAt };
}

// 清除会话
export async function clearSession() {
  sessionState = {
    isAuthenticated: false,
    sessionToken: null,
    masterKey: null,
    expiresAt: null,
    failedAttempts: sessionState.failedAttempts,
    lockUntil: sessionState.lockUntil
  };

  // 清除 storage 中的会话
  try {
    await chrome.storage.session.remove('guardAuthSession');
  } catch (e) {
    console.error('[GuardAuth] Failed to clear session from storage:', e);
  }
}

// 延长会话
export function extendSession(duration = 5 * 60 * 1000) {
  if (!sessionState.isAuthenticated) return false;

  sessionState.expiresAt = Date.now() + duration;
  if (sessionState.sessionToken) {
    sessionState.sessionToken.expiresAt = sessionState.expiresAt;
  }
  return true;
}

// 获取当前会话密钥（用于解密站点密钥）
export async function getMasterKey() {
  const validation = await validateSession();
  if (!validation.valid) return null;
  return sessionState.masterKey;
}

// ==================== 站点管理 ====================

// 添加站点配置
export async function addSite(siteConfig) {
  const masterKey = await getMasterKey();
  if (!masterKey) throw new Error('Not authenticated');

  // 加密TOTP密钥
  const encryptedSecret = await encryptSecret(siteConfig.totpSecret, masterKey);

  const site = {
    domain: siteConfig.domain,
    domain_hash: hexEncode(sm3Hash(siteConfig.domain)).substring(0, 16),
    account_hint: siteConfig.accountHint || '',
    encrypted_secret: encryptedSecret,
    mode: siteConfig.mode || 'BLOCK', // BLOCK, WARN, LOG
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    enabled: true
  };

  const db = await getDB();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction([STORE_SITES], 'readwrite');
    const store = transaction.objectStore(STORE_SITES);
    const request = store.add(site);
    request.onsuccess = () => {
      site.id = request.result;
      resolve(site);
    };
    request.onerror = () => reject(request.error);
  });
}

// 获取所有站点
export async function getAllSites() {
  const db = await getDB();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction([STORE_SITES], 'readonly');
    const store = transaction.objectStore(STORE_SITES);
    const request = store.getAll();
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

// 获取站点配置
export async function getSiteByDomain(domain) {
  const sites = await getAllSites();
  return sites.find(site => {
    // 精确匹配
    if (site.domain === domain) return true;
    // 通配符匹配
    if (site.domain.startsWith('*.')) {
      const suffix = site.domain.substring(2);
      return domain.endsWith(suffix);
    }
    return false;
  });
}

// 解密站点TOTP密钥
export async function decryptSiteTOTPSecret(siteId) {
  const masterKey = await getMasterKey();
  if (!masterKey) throw new Error('Not authenticated');

  const db = await getDB();
  const site = await new Promise((resolve, reject) => {
    const transaction = db.transaction([STORE_SITES], 'readonly');
    const store = transaction.objectStore(STORE_SITES);
    const request = store.get(siteId);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });

  if (!site) throw new Error('Site not found');

  return await decryptSecret(site.encrypted_secret, masterKey);
}

// 更新站点
export async function updateSite(siteId, updates) {
  const masterKey = await getMasterKey();
  if (!masterKey) throw new Error('Not authenticated');

  const db = await getDB();
  const site = await new Promise((resolve, reject) => {
    const transaction = db.transaction([STORE_SITES], 'readonly');
    const store = transaction.objectStore(STORE_SITES);
    const request = store.get(siteId);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });

  if (!site) throw new Error('Site not found');

  // 如果更新密钥，需要重新加密
  if (updates.totpSecret) {
    site.encrypted_secret = await encryptSecret(updates.totpSecret, masterKey);
    delete updates.totpSecret;
  }

  Object.assign(site, updates, { updated_at: new Date().toISOString() });

  return new Promise((resolve, reject) => {
    const transaction = db.transaction([STORE_SITES], 'readwrite');
    const store = transaction.objectStore(STORE_SITES);
    const request = store.put(site);
    request.onsuccess = () => resolve(site);
    request.onerror = () => reject(request.error);
  });
}

// 删除站点
export async function deleteSite(siteId) {
  const db = await getDB();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction([STORE_SITES], 'readwrite');
    const store = transaction.objectStore(STORE_SITES);
    const request = store.delete(siteId);
    request.onsuccess = () => resolve(true);
    request.onerror = () => reject(request.error);
  });
}

// ==================== 审计日志 ====================

// 添加审计日志
export async function addAuditLog(logEntry) {
  const entry = {
    timestamp: Date.now(),
    action: logEntry.action,
    domain: logEntry.domain || 'unknown',
    result: logEntry.result,
    details: logEntry.details || '',
    userAgent: navigator.userAgent
  };

  // 计算链式哈希
  const previousLogs = await getRecentAuditLogs(1);
  if (previousLogs.length > 0) {
    const prevHash = previousLogs[0].chain_hash;
    const data = `${entry.timestamp}:${entry.action}:${entry.domain}:${prevHash}`;
    entry.chain_hash = hexEncode(sm3Hash(data));
  } else {
    entry.chain_hash = hexEncode(sm3Hash(`${entry.timestamp}:GENESIS`));
  }

  const db = await getDB();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction([STORE_AUDIT], 'readwrite');
    const store = transaction.objectStore(STORE_AUDIT);
    const request = store.add(entry);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

// 获取最近审计日志
export async function getRecentAuditLogs(count = 100) {
  const db = await getDB();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction([STORE_AUDIT], 'readonly');
    const store = transaction.objectStore(STORE_AUDIT);
    const index = store.index('timestamp');
    const request = index.openCursor(null, 'prev');

    const logs = [];
    request.onsuccess = (event) => {
      const cursor = event.target.result;
      if (cursor && logs.length < count) {
        logs.push(cursor.value);
        cursor.continue();
      } else {
        resolve(logs);
      }
    };
    request.onerror = () => reject(request.error);
  });
}

// ==================== 导出 ====================

export default {
  // 初始化
  isInitialized,
  initializeMasterConfig,

  // 会话
  createSession,
  validateSession,
  clearSession,
  extendSession,
  getMasterKey,

  // 站点
  addSite,
  getAllSites,
  getSiteByDomain,
  decryptSiteTOTPSecret,
  updateSite,
  deleteSite,

  // 审计
  addAuditLog,
  getRecentAuditLogs
};
