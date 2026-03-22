/**
 * GuardAuth - Background Service Worker
 * 后台服务核心，处理所有安全敏感操作
 */

import { generateTOTPSecret, getCurrentTOTP, verifyTOTP } from './src/crypto/totp.js';
import { sm3Hash, hexEncode, sm2GenerateKeyPair, sm2Sign, sm2Verify } from './src/crypto/sm-crypto.js';
import SecureStorage, { getPluginTOTPSecret } from './src/storage/secure-storage.js';

// ==================== 全局状态 ====================
const globalState = {
  initialized: false,
  sessionValid: false,
  pendingAuthTabs: new Map(), // tabId -> { domain, formData, resolve }
  activeSites: new Map() // domain -> { sessionExpiry }
};

// ==================== 初始化 ====================
chrome.runtime.onStartup.addListener(async () => {
  await initialize();
});

chrome.runtime.onInstalled.addListener(async (details) => {
  if (details.reason === 'install') {
    // 首次安装，打开配置页面
    chrome.tabs.create({ url: chrome.runtime.getURL('options.html?setup=true') });
  }
  await initialize();
});

async function initialize() {
  globalState.initialized = await SecureStorage.isInitialized();
  console.log('[GuardAuth] Initialized:', globalState.initialized);
}

// ==================== 消息处理 ====================
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender).then(sendResponse).catch(error => {
    sendResponse({ success: false, error: error.message });
  });
  return true; // 保持消息通道开放
});

async function handleMessage(message, sender) {
  const { action, data } = message;

  switch (action) {
    // 初始化
    case 'INIT_MASTER':
      return await initMasterConfig(data.password, data.pluginTOTPSecret);

    case 'CHECK_INITIALIZED':
      return { success: true, initialized: await SecureStorage.isInitialized() };

    // 认证
    case 'AUTHENTICATE':
      return await authenticate(data.password, data.totpCode);

    case 'VALIDATE_SESSION':
      return { success: true, ...(await SecureStorage.validateSession()) };

    case 'CLEAR_SESSION':
      SecureStorage.clearSession();
      globalState.sessionValid = false;
      return { success: true };

    case 'EXTEND_SESSION':
      return { success: SecureStorage.extendSession(data?.duration) };

    // TOTP
    case 'GET_PLUGIN_TOTP':
      return await getPluginTOTP();

    case 'VERIFY_TOTP':
      return await verifyTOTPCode(data.secret, data.code);

    case 'GENERATE_TOTP_SECRET':
      return { success: true, secret: generateTOTPSecret() };

    // 站点管理
    case 'ADD_SITE':
      return await addSite(data);

    case 'GET_SITES':
      return await getSites();

    case 'GET_SITE_BY_DOMAIN':
      return await getSiteByDomain(data.domain);

    case 'UPDATE_SITE':
      return await updateSite(data.id, data.updates);

    case 'DELETE_SITE':
      return await deleteSite(data.id);

    case 'GET_SITE_TOTP':
      return await getSiteTOTP(data.siteId);

    // 登录拦截
    case 'CHECK_LOGIN_INTERCEPT':
      return await checkLoginIntercept(data.domain);

    case 'VERIFY_PAGE_ACCESS':
      return await verifyPageAccess(data.domain, data.code);

    case 'REQUEST_2FA':
      return await request2FA(sender.tab?.id, data.domain);

    case 'SUBMIT_2FA':
      return await submit2FA(sender.tab?.id, data.code);

    case 'CANCEL_2FA':
      return await cancel2FA(sender.tab?.id);

    // 审计
    case 'GET_AUDIT_LOGS':
      return await getAuditLogs(data?.count);

    default:
      throw new Error(`Unknown action: ${action}`);
  }
}

// ==================== 初始化相关 ====================

async function initMasterConfig(password, pluginTOTPSecret) {
  // 使用传入的TOTP密钥，如果没有则生成新的
  const secret = pluginTOTPSecret || generateTOTPSecret();

  await SecureStorage.initializeMasterConfig(password, secret);
  globalState.initialized = true;

  // 获取当前TOTP用于显示
  const { token, remaining } = await getCurrentTOTP(secret);

  return {
    success: true,
    pluginTOTPSecret: secret,
    currentCode: token,
    remainingTime: remaining
  };
}

// ==================== 认证相关 ====================

async function authenticate(password, totpCode) {
  try {
    const session = await SecureStorage.createSession(password, totpCode);
    globalState.sessionValid = true;

    // 设置自动超时
    const timeout = session.expiresAt - Date.now();
    setTimeout(() => {
      SecureStorage.clearSession();
      globalState.sessionValid = false;
    }, timeout);

    return {
      success: true,
      expiresAt: session.expiresAt
    };
  } catch (error) {
    return {
      success: false,
      error: error.message
    };
  }
}

// ==================== TOTP相关 ====================

async function getPluginTOTP() {
  const masterKey = await SecureStorage.getMasterKey();
  if (!masterKey) {
    return { success: false, error: 'Not authenticated' };
  }

  // 从存储中获取TOTP密钥
  const secret = await getPluginTOTPSecret();

  if (!secret) {
    return { success: false, error: 'Failed to get TOTP secret' };
  }

  const { token, remaining, period } = await getCurrentTOTP(secret);

  return {
    success: true,
    token,
    remaining,
    period
  };
}

async function verifyTOTPCode(secret, code) {
  const result = await verifyTOTP(code, secret, { window: 1 });
  return {
    success: true,
    valid: result.valid,
    drift: result.drift
  };
}

async function getSiteTOTP(siteId) {
  try {
    const secret = await SecureStorage.decryptSiteTOTPSecret(siteId);
    const { token, remaining, period } = await getCurrentTOTP(secret);

    return {
      success: true,
      token,
      remaining,
      period
    };
  } catch (error) {
    return {
      success: false,
      error: error.message
    };
  }
}

// ==================== 站点管理 ====================

async function addSite(data) {
  const site = await SecureStorage.addSite({
    domain: data.domain,
    accountHint: data.accountHint,
    totpSecret: data.totpSecret,
    mode: data.mode || 'BLOCK'
  });

  await SecureStorage.addAuditLog({
    action: 'SITE_ADDED',
    domain: data.domain,
    result: 'SUCCESS',
    details: `Added site ${data.domain}`
  });

  return { success: true, site };
}

async function getSites() {
  const sites = await SecureStorage.getAllSites();
  // 移除敏感字段
  const sanitized = sites.map(s => ({
    id: s.id,
    domain: s.domain,
    domain_hash: s.domain_hash,
    account_hint: s.account_hint,
    mode: s.mode,
    enabled: s.enabled,
    created_at: s.created_at,
    updated_at: s.updated_at
  }));
  return { success: true, sites: sanitized };
}

async function getSiteByDomain(domain) {
  const site = await SecureStorage.getSiteByDomain(domain);
  return {
    success: true,
    site: site ? {
      id: site.id,
      domain: site.domain,
      mode: site.mode,
      enabled: site.enabled
    } : null
  };
}

async function updateSite(id, updates) {
  const site = await SecureStorage.updateSite(id, updates);
  return { success: true, site };
}

async function deleteSite(id) {
  await SecureStorage.deleteSite(id);
  return { success: true };
}

// ==================== 登录拦截 ====================

async function checkLoginIntercept(domain) {
  const site = await SecureStorage.getSiteByDomain(domain);

  if (!site || !site.enabled) {
    return { intercept: false };
  }

  // 检查是否有活跃的会话
  const activeSession = globalState.activeSites.get(domain);
  if (activeSession && activeSession.expiry > Date.now()) {
    return { intercept: false, reason: 'ACTIVE_SESSION' };
  }

  return {
    intercept: true,
    mode: site.mode,
    siteId: site.id
  };
}

async function verifyPageAccess(domain, code) {
  const site = await SecureStorage.getSiteByDomain(domain);

  if (!site || !site.enabled) {
    return { success: false, error: 'Site not configured for interception' };
  }

  // 验证TOTP码
  const secret = site.totpSecret;
  if (!secret) {
    return { success: false, error: 'No TOTP secret configured for this site' };
  }

  const isValid = await verifyTOTPCode(secret, code);

  if (isValid.success) {
    // 记录审计日志
    await addAuditLog('PAGE_ACCESS_VERIFIED', domain, true);

    // 设置活跃会话
    globalState.activeSites.set(domain, {
      expiry: Date.now() + 30 * 60 * 1000 // 30分钟有效期
    });

    return { success: true };
  } else {
    await addAuditLog('PAGE_ACCESS_DENIED', domain, false, 'Invalid TOTP code');
    return { success: false, error: '验证码错误' };
  }
}

async function request2FA(tabId, domain) {
  if (!tabId) {
    return { success: false, error: 'No tab ID provided' };
  }

  // 注入2FA弹窗到页面
  try {
    await chrome.scripting.executeScript({
      target: { tabId },
      func: inject2FADialog,
      args: [domain]
    });

    // 等待用户输入
    return new Promise((resolve) => {
      globalState.pendingAuthTabs.set(tabId, {
        domain,
        resolve,
        timestamp: Date.now()
      });

      // 5分钟超时
      setTimeout(() => {
        if (globalState.pendingAuthTabs.has(tabId)) {
          globalState.pendingAuthTabs.delete(tabId);
          resolve({ success: false, error: 'Timeout' });
        }
      }, 5 * 60 * 1000);
    });
  } catch (error) {
    return { success: false, error: error.message };
  }
}

async function submit2FA(tabId, code) {
  const pending = globalState.pendingAuthTabs.get(tabId);
  if (!pending) {
    return { success: false, error: 'No pending 2FA request' };
  }

  // 验证TOTP
  const site = await SecureStorage.getSiteByDomain(pending.domain);
  if (!site) {
    return { success: false, error: 'Site not found' };
  }

  try {
    const secret = await SecureStorage.decryptSiteTOTPSecret(site.id);
    const result = await verifyTOTP(code, secret, { window: 1 });

    if (result.valid) {
      // 创建站点会话
      globalState.activeSites.set(pending.domain, {
        expiry: Date.now() + (30 * 60 * 1000) // 30分钟
      });

      pending.resolve({ success: true });
      globalState.pendingAuthTabs.delete(tabId);

      // 关闭弹窗
      chrome.scripting.executeScript({
        target: { tabId },
        func: close2FADialog
      }).catch(() => { });

      await SecureStorage.addAuditLog({
        action: '2FA_VERIFIED',
        domain: pending.domain,
        result: 'SUCCESS',
        details: '2FA verification successful'
      });

      return { success: true };
    } else {
      return { success: false, error: 'Invalid code' };
    }
  } catch (error) {
    return { success: false, error: error.message };
  }
}

async function cancel2FA(tabId) {
  const pending = globalState.pendingAuthTabs.get(tabId);
  if (pending) {
    pending.resolve({ success: false, error: 'Cancelled by user' });
    globalState.pendingAuthTabs.delete(tabId);

    chrome.scripting.executeScript({
      target: { tabId },
      func: close2FADialog
    }).catch(() => { });
  }
  return { success: true };
}

// ==================== 审计日志 ====================

async function getAuditLogs(count = 100) {
  const logs = await SecureStorage.getRecentAuditLogs(count);
  return { success: true, logs };
}

// ==================== 注入页面的函数 ====================

function inject2FADialog(domain) {
  // 防止重复注入
  if (document.getElementById('guardauth-2fa-dialog')) return;

  const dialog = document.createElement('div');
  dialog.id = 'guardauth-2fa-dialog';
  dialog.innerHTML = `
    <div id="guardauth-overlay" style="
      position: fixed;
      top: 0;
      left: 0;
      width: 100%;
      height: 100%;
      background: rgba(0,0,0,0.7);
      backdrop-filter: blur(4px);
      z-index: 2147483647;
      display: flex;
      align-items: center;
      justify-content: center;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    ">
      <div style="
        background: white;
        border-radius: 16px;
        padding: 32px;
        width: 360px;
        box-shadow: 0 20px 60px rgba(0,0,0,0.3);
        animation: guardauth-slide-in 0.3s ease;
      ">
        <div style="text-align: center; margin-bottom: 24px;">
          <div style="
            width: 56px;
            height: 56px;
            background: linear-gradient(135deg, #1e90ff, #0077ea);
            border-radius: 50%;
            margin: 0 auto 16px;
            display: flex;
            align-items: center;
            justify-content: center;
          ">
            <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2">
              <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
              <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
            </svg>
          </div>
          <h2 style="margin: 0 0 8px; font-size: 20px; color: #1a1a1a;">双因素认证</h2>
          <p style="margin: 0; color: #666; font-size: 14px;">
            域名验证: <code style="background: #f0f0f0; padding: 2px 6px; border-radius: 4px;">${domain}</code>
          </p>
        </div>

        <div style="margin-bottom: 20px;">
          <label style="display: block; margin-bottom: 8px; font-size: 14px; color: #333; font-weight: 500;">
            请输入 Google Authenticator 验证码
          </label>
          <input
            type="text"
            id="guardauth-totp-input"
            maxlength="6"
            placeholder="000000"
            style="
              width: 100%;
              padding: 14px;
              font-size: 24px;
              text-align: center;
              letter-spacing: 8px;
              border: 2px solid #e0e0e0;
              border-radius: 12px;
              box-sizing: border-box;
              outline: none;
              transition: border-color 0.2s;
            "
            onfocus="this.style.borderColor='#1e90ff'"
            onblur="this.style.borderColor='#e0e0e0'"
          >
          <div id="guardauth-error" style="
            color: #ff4d4f;
            font-size: 13px;
            margin-top: 8px;
            display: none;
          "></div>
        </div>

        <div style="display: flex; gap: 12px;">
          <button
            id="guardauth-cancel-btn"
            style="
              flex: 1;
              padding: 12px;
              border: 1px solid #e0e0e0;
              background: white;
              border-radius: 8px;
              cursor: pointer;
              font-size: 14px;
              color: #666;
              transition: all 0.2s;
            "
            onmouseover="this.style.background='#f5f5f5'"
            onmouseout="this.style.background='white'"
          >取消</button>
          <button
            id="guardauth-verify-btn"
            style="
              flex: 1;
              padding: 12px;
              border: none;
              background: linear-gradient(135deg, #1e90ff, #0077ea);
              color: white;
              border-radius: 8px;
              cursor: pointer;
              font-size: 14px;
              font-weight: 500;
              transition: opacity 0.2s;
            "
            onmouseover="this.style.opacity='0.9'"
            onmouseout="this.style.opacity='1'"
          >验证</button>
        </div>

        <div style="margin-top: 16px; text-align: center;">
          <div style="display: flex; align-items: center; justify-content: center; gap: 8px;">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="#1e90ff">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            </svg>
            <span style="font-size: 12px; color: #1e90ff; font-weight: 500;">GuardAuth 安全保护</span>
          </div>
        </div>
      </div>
    </div>

    <style>
      @keyframes guardauth-slide-in {
        from {
          opacity: 0;
          transform: translateY(-20px) scale(0.95);
        }
        to {
          opacity: 1;
          transform: translateY(0) scale(1);
        }
      }
    </style>
  `;

  document.body.appendChild(dialog);

  // 绑定事件
  const input = document.getElementById('guardauth-totp-input');
  const verifyBtn = document.getElementById('guardauth-verify-btn');
  const cancelBtn = document.getElementById('guardauth-cancel-btn');
  const errorDiv = document.getElementById('guardauth-error');

  input.focus();

  input.addEventListener('input', (e) => {
    e.target.value = e.target.value.replace(/[^0-9]/g, '');
    errorDiv.style.display = 'none';
  });

  // 获取当前标签页ID（通过background script传递）
  const currentTabId = window.__guardAuthTabId;

  verifyBtn.addEventListener('click', async () => {
    const code = input.value.trim();
    if (code.length !== 6) {
      errorDiv.textContent = '请输入6位验证码';
      errorDiv.style.display = 'block';
      return;
    }

    verifyBtn.disabled = true;
    verifyBtn.textContent = '验证中...';

    try {
      const response = await chrome.runtime.sendMessage({
        action: 'SUBMIT_2FA',
        data: { code }
      });

      if (response.success) {
        dialog.remove();
      } else {
        errorDiv.textContent = response.error || '验证码错误';
        errorDiv.style.display = 'block';
        verifyBtn.disabled = false;
        verifyBtn.textContent = '验证';
        input.select();
      }
    } catch (error) {
      errorDiv.textContent = '验证失败，请重试';
      errorDiv.style.display = 'block';
      verifyBtn.disabled = false;
      verifyBtn.textContent = '验证';
    }
  });

  cancelBtn.addEventListener('click', async () => {
    await chrome.runtime.sendMessage({
      action: 'CANCEL_2FA'
    });
    dialog.remove();
  });

  input.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') verifyBtn.click();
  });
}

function close2FADialog() {
  const dialog = document.getElementById('guardauth-2fa-dialog');
  if (dialog) dialog.remove();
}

// ==================== 导出供其他模块使用 ====================
export { globalState };
