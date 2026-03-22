/**
 * GuardAuth Popup Script
 */

import { generateTOTPSecret, getCurrentTOTP, generateTOTPUri, generateQRCodeDataUrl } from './src/crypto/totp.js';

// DOM 元素
const elements = {
  // 视图
  authView: document.getElementById('auth-view'),
  mainView: document.getElementById('main-view'),

  // 认证
  setupPrompt: document.getElementById('setup-prompt'),
  loginForm: document.getElementById('login-form'),
  masterPassword: document.getElementById('master-password'),
  totpCode: document.getElementById('totp-code'),
  loginBtn: document.getElementById('login-btn'),
  authError: document.getElementById('auth-error'),
  gotoSetupBtn: document.getElementById('goto-setup-btn'),

  // 主界面
  siteDomain: document.getElementById('site-domain'),
  siteState: document.getElementById('site-state'),
  currentTotp: document.getElementById('current-totp'),
  timerProgress: document.getElementById('timer-progress'),
  timerText: document.getElementById('timer-text'),
  copyTotpBtn: document.getElementById('copy-totp-btn'),
  sitesList: document.getElementById('sites-list'),
  addSiteBtn: document.getElementById('add-site-btn'),
  lockBtn: document.getElementById('lock-btn'),
  settingsBtn: document.getElementById('settings-btn'),
  sessionTime: document.getElementById('session-time'),

  // 弹窗
  addSiteModal: document.getElementById('add-site-modal'),
  siteDomainInput: document.getElementById('site-domain-input'),
  siteAccountInput: document.getElementById('site-account-input'),
  siteSecretInput: document.getElementById('site-secret-input'),
  siteModeInput: document.getElementById('site-mode-input'),
  generateSecretBtn: document.getElementById('generate-secret-btn'),
  qrSection: document.getElementById('qr-section'),
  qrImage: document.getElementById('qr-image'),
  confirmAddBtn: document.getElementById('confirm-add-btn'),
  cancelAddBtn: document.getElementById('cancel-add-btn'),
  closeModalBtn: document.getElementById('close-modal-btn')
};

// 状态
let state = {
  initialized: false,
  authenticated: false,
  currentSite: null,
  sites: [],
  totpUpdateInterval: null,
  sessionCheckInterval: null
};

// 初始化
async function init() {
  // 检查初始化状态
  const response = await sendMessage('CHECK_INITIALIZED');
  state.initialized = response.initialized;

  if (!state.initialized) {
    // 未初始化，显示设置提示
    elements.setupPrompt.style.display = 'block';
    elements.loginForm.style.display = 'none';
  } else {
    // 已初始化，检查会话
    const session = await sendMessage('VALIDATE_SESSION');
    if (session.valid) {
      showMainView();
    } else {
      showAuthView();
    }
  }

  bindEvents();
}

// 绑定事件
function bindEvents() {
  // 认证
  elements.gotoSetupBtn?.addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
    window.close();
  });

  elements.loginBtn?.addEventListener('click', handleLogin);
  elements.masterPassword?.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') elements.totpCode.focus();
  });
  elements.totpCode?.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') handleLogin();
  });
  elements.totpCode?.addEventListener('input', (e) => {
    e.target.value = e.target.value.replace(/[^0-9]/g, '');
  });

  // 主界面
  elements.lockBtn?.addEventListener('click', handleLock);
  elements.settingsBtn?.addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
    window.close();
  });
  elements.copyTotpBtn?.addEventListener('click', copyCurrentTotp);
  elements.addSiteBtn?.addEventListener('click', showAddSiteModal);

  // 弹窗
  elements.closeModalBtn?.addEventListener('click', hideAddSiteModal);
  elements.cancelAddBtn?.addEventListener('click', hideAddSiteModal);
  elements.confirmAddBtn?.addEventListener('click', handleAddSite);
  elements.generateSecretBtn?.addEventListener('click', handleGenerateSecret);
}

// 发送消息到 background
function sendMessage(action, data = {}) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage({ action, data }, resolve);
  });
}

// 显示认证视图
function showAuthView() {
  elements.authView.style.display = 'block';
  elements.mainView.style.display = 'none';
  elements.masterPassword.value = '';
  elements.totpCode.value = '';
  elements.authError.textContent = '';
  elements.masterPassword.focus();
}

// 显示主视图
async function showMainView() {
  elements.authView.style.display = 'none';
  elements.mainView.style.display = 'block';

  // 获取当前站点
  await getCurrentSite();

  // 加载站点列表
  await loadSites();

  // 开始TOTP更新
  startTotpUpdates();

  // 开始会话检查
  startSessionCheck();
}

// 处理登录
async function handleLogin() {
  const password = elements.masterPassword.value;
  const code = elements.totpCode.value;

  if (!password) {
    elements.authError.textContent = '请输入主密码';
    return;
  }
  if (code.length !== 6) {
    elements.authError.textContent = '请输入6位验证码';
    return;
  }

  elements.loginBtn.disabled = true;
  elements.loginBtn.querySelector('.btn-text').textContent = '验证中...';
  elements.loginBtn.querySelector('.btn-loader').style.display = 'flex';

  const response = await sendMessage('AUTHENTICATE', { password, totpCode: code });

  elements.loginBtn.disabled = false;
  elements.loginBtn.querySelector('.btn-text').textContent = '验证并进入';
  elements.loginBtn.querySelector('.btn-loader').style.display = 'none';

  if (response.success) {
    showMainView();
  } else {
    elements.authError.textContent = response.error || '验证失败';
    elements.totpCode.select();
  }
}

// 处理锁定
async function handleLock() {
  await sendMessage('CLEAR_SESSION');
  stopTotpUpdates();
  stopSessionCheck();
  showAuthView();
}

// 获取当前站点
async function getCurrentSite() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab) {
    const url = new URL(tab.url);
    state.currentSite = url.hostname;
    elements.siteDomain.textContent = url.hostname;

    // 检查是否受保护
    const response = await sendMessage('GET_SITE_BY_DOMAIN', { domain: url.hostname });
    if (response.site) {
      elements.siteState.textContent = '已保护';
      elements.siteState.className = 'site-state protected';
    } else {
      elements.siteState.textContent = '未保护';
      elements.siteState.className = 'site-state unprotected';
    }

    // 设置favicon
    const favicon = document.getElementById('site-favicon');
    const placeholder = document.getElementById('site-placeholder');
    if (tab.favIconUrl) {
      favicon.src = tab.favIconUrl;
      favicon.style.display = 'block';
      placeholder.style.display = 'none';
    } else {
      favicon.style.display = 'none';
      placeholder.style.display = 'flex';
    }
  }
}

// 加载站点列表
async function loadSites() {
  const response = await sendMessage('GET_SITES');
  if (response.success) {
    state.sites = response.sites;
    renderSitesList();
  }
}

// 渲染站点列表
function renderSitesList() {
  if (state.sites.length === 0) {
    elements.sitesList.innerHTML = `
      <div class="empty-state">
        <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="#ccc" stroke-width="1.5">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
          <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
        </svg>
        <p>暂无受保护站点</p>
        <span>点击上方按钮添加</span>
      </div>
    `;
    return;
  }

  elements.sitesList.innerHTML = state.sites.map(site => `
    <div class="site-item" data-id="${site.id}">
      <div class="site-item-icon">${site.domain.charAt(0).toUpperCase()}</div>
      <div class="site-item-info">
        <div class="site-item-domain">${escapeHtml(site.domain)}</div>
        ${site.account_hint ? `<div class="site-item-hint">${escapeHtml(site.account_hint)}</div>` : ''}
      </div>
      <span class="site-item-mode ${site.mode.toLowerCase()}">${site.mode === 'BLOCK' ? '强制' : '警告'}</span>
    </div>
  `).join('');
}

// 开始TOTP更新
async function startTotpUpdates() {
  // 立即更新一次
  await updateTotpDisplay();

  // 每秒更新
  state.totpUpdateInterval = setInterval(updateTotpDisplay, 1000);
}

// 停止TOTP更新
function stopTotpUpdates() {
  if (state.totpUpdateInterval) {
    clearInterval(state.totpUpdateInterval);
    state.totpUpdateInterval = null;
  }
}

// 更新TOTP显示
async function updateTotpDisplay() {
  const response = await sendMessage('GET_PLUGIN_TOTP');
  if (response.success) {
    elements.currentTotp.textContent = response.token;
    elements.timerText.textContent = response.remaining;

    // 更新进度环
    const circumference = 2 * Math.PI * 10;
    const offset = circumference - (response.remaining / response.period) * circumference;
    elements.timerProgress.style.strokeDashoffset = offset;

    // 时间少于5秒时变红
    if (response.remaining <= 5) {
      elements.timerProgress.style.stroke = '#ff4d4f';
    } else {
      elements.timerProgress.style.stroke = '#1e90ff';
    }
  }
}

// 复制当前TOTP
async function copyCurrentTotp() {
  const code = elements.currentTotp.textContent;
  if (code && code !== '------') {
    await navigator.clipboard.writeText(code);

    // 显示复制成功提示
    const originalHTML = elements.copyTotpBtn.innerHTML;
    elements.copyTotpBtn.innerHTML = `
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#52c41a" stroke-width="2">
        <polyline points="20 6 9 17 4 12"></polyline>
      </svg>
    `;
    setTimeout(() => {
      elements.copyTotpBtn.innerHTML = originalHTML;
    }, 2000);
  }
}

// 开始会话检查
function startSessionCheck() {
  state.sessionCheckInterval = setInterval(async () => {
    const response = await sendMessage('VALIDATE_SESSION');
    if (!response.valid) {
      handleLock();
    }
  }, 30000); // 每30秒检查一次
}

// 停止会话检查
function stopSessionCheck() {
  if (state.sessionCheckInterval) {
    clearInterval(state.sessionCheckInterval);
    state.sessionCheckInterval = null;
  }
}

// 显示添加站点弹窗
function showAddSiteModal() {
  elements.addSiteModal.style.display = 'flex';
  elements.siteDomainInput.value = state.currentSite || '';
  elements.siteSecretInput.value = '';
  elements.siteAccountInput.value = '';
  elements.qrSection.style.display = 'none';
  elements.siteDomainInput.focus();
}

// 隐藏添加站点弹窗
function hideAddSiteModal() {
  elements.addSiteModal.style.display = 'none';
}

// 生成密钥
function handleGenerateSecret() {
  const secret = generateTOTPSecret();
  elements.siteSecretInput.value = secret;

  // 显示二维码
  const domain = elements.siteDomainInput.value || 'example.com';
  const uri = generateTOTPUri({
    secret,
    label: `GuardAuth:${domain}`,
    issuer: 'GuardAuth'
  });

  elements.qrImage.src = generateQRCodeDataUrl(uri);
  elements.qrSection.style.display = 'block';
}

// 处理添加站点
async function handleAddSite() {
  const domain = elements.siteDomainInput.value.trim();
  const accountHint = elements.siteAccountInput.value.trim();
  const secret = elements.siteSecretInput.value.trim();
  const mode = elements.siteModeInput.value;

  if (!domain) {
    alert('请输入站点域名');
    return;
  }
  if (!secret) {
    alert('请输入TOTP密钥');
    return;
  }

  elements.confirmAddBtn.disabled = true;
  elements.confirmAddBtn.textContent = '添加中...';

  const response = await sendMessage('ADD_SITE', {
    domain,
    accountHint,
    totpSecret: secret,
    mode
  });

  elements.confirmAddBtn.disabled = false;
  elements.confirmAddBtn.textContent = '添加';

  if (response.success) {
    hideAddSiteModal();
    await loadSites();
    await getCurrentSite();
  } else {
    alert(response.error || '添加失败');
  }
}

// HTML转义
function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

// 启动
init();
