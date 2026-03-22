/**
 * GuardAuth Options Page Script
 */

import { generateTOTPSecret, getCurrentTOTP, verifyTOTP, generateTOTPUri, generateQRCodeDataUrl } from './src/crypto/totp.js';

// 状态
let state = {
  initialized: false,
  currentStep: 1,
  generatedSecret: null,
  sites: [],
  auditLogs: []
};

// DOM 元素
const elements = {
  // 导航
  navItems: document.querySelectorAll('.nav-item'),
  sections: document.querySelectorAll('.section'),

  // 设置向导
  setupWizard: document.getElementById('setup-wizard'),
  alreadyInitialized: document.getElementById('already-initialized'),
  step1: document.getElementById('step-1'),
  step2: document.getElementById('step-2'),
  step3: document.getElementById('step-3'),
  setupPassword: document.getElementById('setup-password'),
  setupPasswordConfirm: document.getElementById('setup-password-confirm'),
  setupSecret: document.getElementById('setup-secret'),
  setupQR: document.getElementById('setup-qr'),
  setupVerifyCode: document.getElementById('setup-verify-code'),
  step1Error: document.getElementById('step-1-error'),
  step2Error: document.getElementById('step-2-error'),

  // 站点管理
  sitesList: document.getElementById('sites-list'),
  addSiteBtn: document.getElementById('add-site-btn'),

  // 审计日志
  auditList: document.getElementById('audit-list'),
  exportAuditBtn: document.getElementById('export-audit-btn'),

  // 弹窗
  addSiteModal: document.getElementById('add-site-modal'),
  modalDomain: document.getElementById('modal-domain'),
  modalAccount: document.getElementById('modal-account'),
  modalSecret: document.getElementById('modal-secret'),
  modalMode: document.getElementById('modal-mode'),
  modalQR: document.getElementById('modal-qr'),
  modalQRSection: document.getElementById('modal-qr-section'),
  modalConfirm: document.getElementById('modal-confirm'),
  modalGenerateSecret: document.getElementById('modal-generate-secret')
};

// 发送消息到 background
function sendMessage(action, data = {}) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage({ action, data }, resolve);
  });
}

// 初始化
async function init() {
  // 检查初始化状态
  const response = await sendMessage('CHECK_INITIALIZED');
  state.initialized = response.initialized;

  if (state.initialized) {
    // 检查会话状态
    const sessionResponse = await sendMessage('VALIDATE_SESSION');

    if (sessionResponse.valid) {
      // 会话有效，显示正常界面
      elements.setupWizard.style.display = 'none';
      elements.alreadyInitialized.style.display = 'block';
      await loadSites();
      await loadAuditLogs();
    } else {
      // 会话无效，显示登录界面
      showLoginModal();
    }
  }

  bindEvents();
  checkURLParams();
}

// 显示登录弹窗（需要主密码和TOTP）
function showLoginModal() {
  // 创建登录弹窗
  const modal = document.createElement('div');
  modal.id = 'login-modal';
  modal.innerHTML = `
    <div class="modal-overlay" style="
      position: fixed;
      top: 0;
      left: 0;
      width: 100%;
      height: 100%;
      background: rgba(0,0,0,0.5);
      display: flex;
      align-items: center;
      justify-content: center;
      z-index: 10000;
    ">
      <div class="modal-content" style="
        background: white;
        padding: 32px;
        border-radius: 16px;
        width: 400px;
        box-shadow: 0 20px 60px rgba(0,0,0,0.3);
      ">
        <h2 style="margin: 0 0 24px; font-size: 20px;">需要验证</h2>
        <p style="margin: 0 0 16px; color: #666;">请输入主密码和Google Authenticator验证码以继续</p>
        <input type="password" id="login-password" placeholder="主密码" style="
          width: 100%;
          padding: 12px;
          border: 2px solid #e0e0e0;
          border-radius: 8px;
          margin-bottom: 12px;
          font-size: 14px;
          box-sizing: border-box;
        ">
        <input type="text" id="login-totp" placeholder="Google Authenticator 验证码" maxlength="6" style="
          width: 100%;
          padding: 12px;
          border: 2px solid #e0e0e0;
          border-radius: 8px;
          margin-bottom: 16px;
          font-size: 14px;
          box-sizing: border-box;
          letter-spacing: 4px;
        ">
        <div id="login-error" style="
          color: #ff4d4f;
          font-size: 13px;
          margin-bottom: 16px;
          display: none;
        "></div>
        <button id="login-submit" style="
          width: 100%;
          padding: 12px;
          background: linear-gradient(135deg, #1e90ff, #0077ea);
          color: white;
          border: none;
          border-radius: 8px;
          font-size: 14px;
          font-weight: 500;
          cursor: pointer;
        ">验证</button>
      </div>
    </div>
  `;
  document.body.appendChild(modal);

  // 绑定事件
  const passwordInput = document.getElementById('login-password');
  const totpInput = document.getElementById('login-totp');
  const submitBtn = document.getElementById('login-submit');
  const errorDiv = document.getElementById('login-error');

  // 自动聚焦到密码输入框
  passwordInput.focus();

  submitBtn.addEventListener('click', async () => {
    const password = passwordInput.value;
    const totpCode = totpInput.value.trim();

    if (!password) {
      errorDiv.textContent = '请输入密码';
      errorDiv.style.display = 'block';
      return;
    }

    if (!totpCode || totpCode.length !== 6 || !/^\d{6}$/.test(totpCode)) {
      errorDiv.textContent = '请输入6位数字验证码';
      errorDiv.style.display = 'block';
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = '验证中...';

    const response = await sendMessage('AUTHENTICATE', { password, totpCode });

    if (response.success) {
      modal.remove();
      elements.setupWizard.style.display = 'none';
      elements.alreadyInitialized.style.display = 'block';
      await loadSites();
      await loadAuditLogs();
    } else {
      errorDiv.textContent = response.error || '验证失败';
      errorDiv.style.display = 'block';
      submitBtn.disabled = false;
      submitBtn.textContent = '验证';
      // 清空验证码输入框
      totpInput.value = '';
      totpInput.focus();
    }
  });

  // 在密码框按回车跳转到验证码框
  passwordInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') {
      totpInput.focus();
    }
  });

  // 在验证码框按回车提交
  totpInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') submitBtn.click();
  });
}

// 检查URL参数
function checkURLParams() {
  const params = new URLSearchParams(window.location.search);
  if (params.get('setup') === 'true') {
    showSection('setup');
  }
}

// 绑定事件
function bindEvents() {
  // 导航
  elements.navItems.forEach(item => {
    item.addEventListener('click', (e) => {
      e.preventDefault();
      const section = item.dataset.section;
      showSection(section);
    });
  });

  // 设置向导
  document.getElementById('step-1-next')?.addEventListener('click', handleStep1);
  document.getElementById('step-2-back')?.addEventListener('click', () => showStep(1));
  document.getElementById('step-2-complete')?.addEventListener('click', handleStep2);
  document.getElementById('finish-setup')?.addEventListener('click', () => {
    window.location.reload();
  });
  document.getElementById('copy-secret-btn')?.addEventListener('click', copySecret);

  // 站点管理
  elements.addSiteBtn?.addEventListener('click', showAddSiteModal);
  elements.modalGenerateSecret?.addEventListener('click', handleModalGenerateSecret);
  elements.modalConfirm?.addEventListener('click', handleModalAddSite);

  // 弹窗关闭
  document.querySelectorAll('[data-close-modal]').forEach(btn => {
    btn.addEventListener('click', hideAddSiteModal);
  });

  // 审计日志
  elements.exportAuditBtn?.addEventListener('click', exportAuditLogs);
}

// 显示指定部分
function showSection(sectionName) {
  elements.navItems.forEach(item => {
    item.classList.toggle('active', item.dataset.section === sectionName);
  });

  elements.sections.forEach(section => {
    section.classList.remove('active');
  });

  const targetSection = document.getElementById(`${sectionName}-section`);
  if (targetSection) {
    targetSection.classList.add('active');
  }
}

// 显示步骤
function showStep(step) {
  state.currentStep = step;
  [elements.step1, elements.step2, elements.step3].forEach((el, i) => {
    el.classList.toggle('active', i + 1 === step);
  });
}

// 处理步骤1
function handleStep1() {
  const password = elements.setupPassword.value;
  const confirm = elements.setupPasswordConfirm.value;

  if (password.length < 8) {
    elements.step1Error.textContent = '主密码至少需要8位字符';
    return;
  }

  if (password !== confirm) {
    elements.step1Error.textContent = '两次输入的密码不一致';
    return;
  }

  elements.step1Error.textContent = '';

  try {
    // 生成密钥并显示二维码
    state.generatedSecret = generateTOTPSecret();
    console.log('[GuardAuth] Generated secret:', state.generatedSecret);

    elements.setupSecret.textContent = state.generatedSecret;

    const uri = generateTOTPUri({
      secret: state.generatedSecret,
      label: 'GuardAuth',
      issuer: 'GuardAuth'
    });
    console.log('[GuardAuth] TOTP URI:', uri);

    const qrUrl = generateQRCodeDataUrl(uri, 200);
    console.log('[GuardAuth] QR URL:', qrUrl);

    // 先显示步骤2，然后加载二维码
    showStep(2);

    // 加载二维码图片
    const qrLoading = document.getElementById('qr-loading');
    elements.setupQR.onload = () => {
      qrLoading.style.display = 'none';
      elements.setupQR.style.display = 'block';
    };
    elements.setupQR.onerror = () => {
      qrLoading.innerHTML = '<span style="color: #ff4d4f;">二维码加载失败，请刷新重试</span>';
    };
    elements.setupQR.src = qrUrl;

  } catch (error) {
    console.error('[GuardAuth] Error in step 1:', error);
    elements.step1Error.textContent = '生成密钥失败: ' + error.message;
  }
}

// 处理步骤2
async function handleStep2() {
  const code = elements.setupVerifyCode.value.trim();

  if (code.length !== 6) {
    elements.step2Error.textContent = '请输入6位验证码';
    return;
  }

  // 验证TOTP
  console.log('[GuardAuth] Verifying TOTP with secret:', state.generatedSecret);
  console.log('[GuardAuth] Secret length:', state.generatedSecret?.length);
  console.log('[GuardAuth] Input code:', code);

  // 先测试本地生成
  const localCode = await getCurrentTOTP(state.generatedSecret);
  console.log('[GuardAuth] Local generated code:', localCode);

  // 测试多个时间窗口
  for (let w = -2; w <= 2; w++) {
    const testCode = await getCurrentTOTP(state.generatedSecret, { timestamp: Date.now() + w * 30000 });
    console.log(`[GuardAuth] Window ${w}:`, testCode);
  }

  const result = await verifyTOTP(code, state.generatedSecret, { window: 2 });
  console.log('[GuardAuth] Verification result:', result);

  if (!result.valid) {
    elements.step2Error.textContent = '验证码错误，请检查Google Authenticator时间是否同步';
    return;
  }

  elements.step2Error.textContent = '';

  // 初始化 - 将生成的密钥传递给后台存储
  const password = elements.setupPassword.value;
  const response = await sendMessage('INIT_MASTER', {
    password,
    pluginTOTPSecret: state.generatedSecret
  });

  if (response.success) {
    // 初始化成功后，自动创建会话（用户已经输入了正确的密码和验证码）
    const authResponse = await sendMessage('AUTHENTICATE', {
      password,
      totpCode: code
    });

    if (authResponse.success) {
      showStep(3);
    } else {
      elements.step2Error.textContent = '初始化成功但自动登录失败: ' + (authResponse.error || '未知错误');
      showStep(3); // 仍然显示完成步骤，让用户手动登录
    }
  } else {
    elements.step2Error.textContent = response.error || '初始化失败';
  }
}

// 复制密钥
async function copySecret() {
  const secret = elements.setupSecret.textContent;
  await navigator.clipboard.writeText(secret);

  const btn = document.getElementById('copy-secret-btn');
  const originalHTML = btn.innerHTML;
  btn.innerHTML = `
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#52c41a" stroke-width="2">
      <polyline points="20 6 9 17 4 12"></polyline>
    </svg>
  `;
  setTimeout(() => {
    btn.innerHTML = originalHTML;
  }, 2000);
}

// 加载站点
async function loadSites() {
  const response = await sendMessage('GET_SITES');
  if (response.success) {
    state.sites = response.sites;
    renderSites();
  }
}

// 渲染站点列表
function renderSites() {
  if (state.sites.length === 0) {
    elements.sitesList.innerHTML = `
      <div class="empty-state">
        <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="#ccc" stroke-width="1.5">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
          <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
        </svg>
        <p>暂无受保护站点</p>
        <span>点击右上角按钮添加需要保护的网站</span>
      </div>
    `;
    return;
  }

  elements.sitesList.innerHTML = state.sites.map(site => `
    <div class="site-card" data-id="${site.id}">
      <div class="site-card-icon">${site.domain.charAt(0).toUpperCase()}</div>
      <div class="site-card-info">
        <div class="site-card-domain">${escapeHtml(site.domain)}</div>
        <div class="site-card-meta">
          ${site.account_hint ? escapeHtml(site.account_hint) + ' · ' : ''}
          添加于 ${formatDate(site.created_at)}
        </div>
      </div>
      <span class="site-card-badge ${site.mode.toLowerCase()}">${site.mode === 'BLOCK' ? '强制' : '警告'}</span>
      <div class="site-card-actions">
        <button class="btn-icon delete-site" data-id="${site.id}" title="删除">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <polyline points="3 6 5 6 21 6"></polyline>
            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
          </svg>
        </button>
      </div>
    </div>
  `).join('');

  // 绑定删除事件
  document.querySelectorAll('.delete-site').forEach(btn => {
    btn.addEventListener('click', async (e) => {
      const id = parseInt(e.currentTarget.dataset.id);
      if (confirm('确定要删除此站点吗？')) {
        await sendMessage('DELETE_SITE', { id });
        await loadSites();
      }
    });
  });
}

// 显示添加站点弹窗
function showAddSiteModal() {
  elements.addSiteModal.style.display = 'flex';
  elements.modalDomain.value = '';
  elements.modalAccount.value = '';
  elements.modalSecret.value = '';
  elements.modalQRSection.style.display = 'none';
  elements.modalDomain.focus();
}

// 隐藏添加站点弹窗
function hideAddSiteModal() {
  elements.addSiteModal.style.display = 'none';
}

// 生成弹窗密钥
function handleModalGenerateSecret() {
  const secret = generateTOTPSecret();
  elements.modalSecret.value = secret;

  const domain = elements.modalDomain.value || 'example.com';
  const uri = generateTOTPUri({
    secret,
    label: `GuardAuth:${domain}`,
    issuer: 'GuardAuth'
  });

  elements.modalQR.src = generateQRCodeDataUrl(uri, 160);
  elements.modalQRSection.style.display = 'block';
}

// 处理添加站点
async function handleModalAddSite() {
  const domain = elements.modalDomain.value.trim();
  const account = elements.modalAccount.value.trim();
  const secret = elements.modalSecret.value.trim();
  const mode = elements.modalMode.value;

  if (!domain) {
    alert('请输入站点域名');
    return;
  }
  if (!secret) {
    alert('请输入TOTP密钥');
    return;
  }

  elements.modalConfirm.disabled = true;
  elements.modalConfirm.textContent = '添加中...';

  const response = await sendMessage('ADD_SITE', {
    domain,
    accountHint: account,
    totpSecret: secret,
    mode
  });

  elements.modalConfirm.disabled = false;
  elements.modalConfirm.textContent = '添加';

  if (response.success) {
    hideAddSiteModal();
    await loadSites();
  } else {
    alert(response.error || '添加失败');
  }
}

// 加载审计日志
async function loadAuditLogs() {
  const response = await sendMessage('GET_AUDIT_LOGS', { count: 100 });
  if (response.success) {
    state.auditLogs = response.logs;
    renderAuditLogs();
  }
}

// 渲染审计日志
function renderAuditLogs() {
  if (state.auditLogs.length === 0) {
    elements.auditList.innerHTML = `
      <div class="empty-state">
        <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="#ccc" stroke-width="1.5">
          <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
          <polyline points="14 2 14 8 20 8"></polyline>
        </svg>
        <p>暂无审计日志</p>
      </div>
    `;
    return;
  }

  elements.auditList.innerHTML = state.auditLogs.map(log => `
    <div class="audit-item">
      <div class="audit-icon ${log.result.toLowerCase()}">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          ${log.result === 'SUCCESS'
      ? '<polyline points="20 6 9 17 4 12"></polyline>'
      : '<line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line>'}
        </svg>
      </div>
      <div class="audit-info">
        <div class="audit-action">${formatAction(log.action)}</div>
        <div class="audit-domain">${log.domain}</div>
      </div>
      <div class="audit-time">${formatTime(log.timestamp)}</div>
    </div>
  `).join('');
}

// 导出审计日志
function exportAuditLogs() {
  const csv = [
    ['时间', '操作', '域名', '结果', '详情'].join(','),
    ...state.auditLogs.map(log => [
      new Date(log.timestamp).toLocaleString(),
      log.action,
      log.domain,
      log.result,
      log.details
    ].join(','))
  ].join('\n');

  const blob = new Blob(['\ufeff' + csv], { type: 'text/csv;charset=utf-8;' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = `guardauth_audit_${new Date().toISOString().slice(0, 10)}.csv`;
  link.click();
}

// 格式化操作名称
function formatAction(action) {
  const map = {
    'SESSION_CREATED': '创建会话',
    'SITE_ADDED': '添加站点',
    '2FA_VERIFIED': '2FA验证',
    'LOGIN_BLOCKED': '拦截登录',
    'LOGIN_ALLOWED': '允许登录'
  };
  return map[action] || action;
}

// 格式化日期
function formatDate(dateStr) {
  const date = new Date(dateStr);
  return date.toLocaleDateString('zh-CN');
}

// 格式化时间
function formatTime(timestamp) {
  const date = new Date(timestamp);
  const now = new Date();
  const diff = now - date;

  if (diff < 60000) return '刚刚';
  if (diff < 3600000) return `${Math.floor(diff / 60000)}分钟前`;
  if (diff < 86400000) return `${Math.floor(diff / 3600000)}小时前`;
  return date.toLocaleDateString('zh-CN');
}

// HTML转义
function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

// 启动
init();
