/**
 * GuardAuth - Content Script
 * 在登录页面弹出2FA验证遮罩层，验证通过后才能继续操作
 * 
 * 重要：此脚本在 document_start 阶段注入
 */

(function () {
  'use strict';

  console.log('[GuardAuth] Content script loaded at', window.location.href, 'readyState:', document.readyState);

  // 状态
  let shouldInterceptFlag = false;
  let isVerified = false;
  let overlayElement = null;
  let observer = null;

  // 获取当前域名
  function getCurrentDomain() {
    return window.location.hostname;
  }

  // 检查是否需要拦截
  async function shouldIntercept() {
    try {
      const domain = getCurrentDomain();
      console.log('[GuardAuth] Checking intercept for domain:', domain);
      const response = await chrome.runtime.sendMessage({
        action: 'CHECK_LOGIN_INTERCEPT',
        data: { domain }
      });
      console.log('[GuardAuth] Intercept check response:', response);
      return response.intercept === true;
    } catch (error) {
      console.error('[GuardAuth] Failed to check intercept:', error);
      return false;
    }
  }

  // 检测是否是登录页面
  function isLoginPage() {
    // 检查URL
    const url = window.location.href.toLowerCase();
    const urlPatterns = ['login', 'signin', 'auth', 'verify', 'account', 'passport'];
    if (urlPatterns.some(pattern => url.includes(pattern))) {
      return true;
    }

    // 检查页面内容
    const bodyText = document.body?.innerText?.toLowerCase() || '';
    const contentPatterns = ['登录', '登錄', 'login', 'sign in', 'signin', '账号登录', '用户登录'];
    if (contentPatterns.some(pattern => bodyText.includes(pattern))) {
      return true;
    }

    // 检查表单元素
    const hasLoginForm = document.querySelector('input[type="password"]') ||
      document.querySelector('[class*="login" i]') ||
      document.querySelector('[class*="auth" i]') ||
      document.querySelector('[class*="signin" i]');

    return !!hasLoginForm;
  }

  // 创建防删除的遮罩层
  function createOverlay() {
    // 移除已存在的遮罩层
    if (overlayElement) {
      overlayElement.remove();
    }

    // 创建遮罩层
    const overlay = document.createElement('div');
    overlay.id = 'guardauth-overlay-' + Date.now();
    overlay.setAttribute('data-guardauth', 'true');

    // 使用内联样式，确保最高优先级
    overlay.style.cssText = `
      position: fixed !important;
      top: 0 !important;
      left: 0 !important;
      width: 100vw !important;
      height: 100vh !important;
      background: rgba(0, 0, 0, 0.9) !important;
      z-index: 2147483647 !important;
      display: flex !important;
      align-items: center !important;
      justify-content: center !important;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif !important;
    `;

    // 创建内容容器
    const content = document.createElement('div');
    content.style.cssText = `
      background: white !important;
      border-radius: 16px !important;
      padding: 40px !important;
      width: 400px !important;
      max-width: 90vw !important;
      box-shadow: 0 20px 60px rgba(0, 0, 0, 0.5) !important;
      text-align: center !important;
    `;

    content.innerHTML = `
      <div style="margin-bottom: 24px;">
        <svg width="64" height="64" viewBox="0 0 24 24" fill="none" style="margin: 0 auto;">
          <circle cx="12" cy="12" r="10" stroke="#1e90ff" stroke-width="2"/>
          <path d="M12 6v6l4 2" stroke="#1e90ff" stroke-width="2" stroke-linecap="round"/>
        </svg>
      </div>
      <h2 style="margin: 0 0 12px; font-size: 24px; color: #1a1a1a;">安全验证</h2>
      <p style="margin: 0 0 24px; color: #666; font-size: 14px;">请输入 Google Authenticator 验证码以继续访问此页面</p>
      <input type="text" id="guardauth-totp-input" placeholder="6位验证码" maxlength="6" style="
        width: 100%;
        padding: 16px;
        border: 2px solid #e0e0e0;
        border-radius: 8px;
        font-size: 24px;
        text-align: center;
        letter-spacing: 8px;
        box-sizing: border-box;
        margin-bottom: 16px;
        outline: none;
      " autocomplete="off">
      <div id="guardauth-error" style="
        color: #ff4d4f;
        font-size: 13px;
        margin-bottom: 16px;
        min-height: 18px;
      "></div>
      <button id="guardauth-verify-btn" style="
        width: 100%;
        padding: 14px;
        background: linear-gradient(135deg, #1e90ff, #0077ea);
        color: white;
        border: none;
        border-radius: 8px;
        font-size: 16px;
        font-weight: 500;
        cursor: pointer;
        transition: transform 0.1s;
      ">验证</button>
      <p style="margin: 16px 0 0; color: #999; font-size: 12px;">此页面需要二次验证才能访问</p>
    `;

    overlay.appendChild(content);
    document.body.appendChild(overlay);

    overlayElement = overlay;

    // 绑定事件
    const input = document.getElementById('guardauth-totp-input');
    const btn = document.getElementById('guardauth-verify-btn');
    const errorDiv = document.getElementById('guardauth-error');

    // 自动聚焦
    setTimeout(() => input.focus(), 100);

    // 验证函数
    const verify = async () => {
      const code = input.value.trim();

      if (!code || code.length !== 6 || !/^\d{6}$/.test(code)) {
        errorDiv.textContent = '请输入6位数字验证码';
        return;
      }

      btn.disabled = true;
      btn.textContent = '验证中...';
      errorDiv.textContent = '';

      try {
        const response = await chrome.runtime.sendMessage({
          action: 'VERIFY_PAGE_ACCESS',
          data: { code, domain: getCurrentDomain() }
        });

        if (response.success) {
          isVerified = true;
          removeOverlay();
          console.log('[GuardAuth] Page access verified');
        } else {
          errorDiv.textContent = response.error || '验证码错误，请重试';
          input.value = '';
          input.focus();
          btn.disabled = false;
          btn.textContent = '验证';
        }
      } catch (error) {
        console.error('[GuardAuth] Verify error:', error);
        errorDiv.textContent = '验证失败，请重试';
        btn.disabled = false;
        btn.textContent = '验证';
      }
    };

    btn.addEventListener('click', verify);
    input.addEventListener('keypress', (e) => {
      if (e.key === 'Enter') verify();
    });

    // 阻止所有键盘事件冒泡
    overlay.addEventListener('keydown', (e) => {
      e.stopPropagation();
    }, true);

    overlay.addEventListener('keyup', (e) => {
      e.stopPropagation();
    }, true);

    // 启动防删除监控
    startProtectionObserver();

    return overlay;
  }

  // 防删除监控
  function startProtectionObserver() {
    if (observer) {
      observer.disconnect();
    }

    observer = new MutationObserver((mutations) => {
      // 检查遮罩层是否被删除
      if (!document.body.contains(overlayElement)) {
        console.log('[GuardAuth] Overlay removed, recreating...');
        createOverlay();
      }
    });

    observer.observe(document.body, {
      childList: true,
      subtree: false
    });

    // 同时监控整个文档
    const docObserver = new MutationObserver((mutations) => {
      if (!isVerified && shouldInterceptFlag) {
        for (const mutation of mutations) {
          for (const node of mutation.removedNodes) {
            if (node === overlayElement || (node.contains && node.contains(overlayElement))) {
              console.log('[GuardAuth] Overlay removed by script, recreating...');
              setTimeout(createOverlay, 0);
              return;
            }
          }
        }
      }
    });

    docObserver.observe(document.documentElement, {
      childList: true,
      subtree: true
    });
  }

  // 移除遮罩层
  function removeOverlay() {
    if (observer) {
      observer.disconnect();
      observer = null;
    }

    if (overlayElement) {
      overlayElement.remove();
      overlayElement = null;
    }
  }

  // 阻止页面交互（在遮罩层显示时）
  function blockPageInteraction() {
    // 拦截所有点击事件
    document.addEventListener('click', (e) => {
      if (!isVerified && shouldInterceptFlag) {
        if (!e.target.closest('[data-guardauth="true"]')) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          return false;
        }
      }
    }, true);

    // 拦截所有键盘事件
    document.addEventListener('keydown', (e) => {
      if (!isVerified && shouldInterceptFlag) {
        // 允许在验证码输入框内输入
        if (e.target.id === 'guardauth-totp-input') {
          return true;
        }
        // 阻止其他键盘操作
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        return false;
      }
    }, true);

    // 拦截表单提交
    document.addEventListener('submit', (e) => {
      if (!isVerified && shouldInterceptFlag) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        return false;
      }
    }, true);
  }

  // 初始化
  async function init() {
    console.log('[GuardAuth] Initializing...');

    shouldInterceptFlag = await shouldIntercept();
    console.log('[GuardAuth] Should intercept:', shouldInterceptFlag);

    if (!shouldInterceptFlag) {
      console.log('[GuardAuth] No interception needed for this site');
      return;
    }

    console.log('[GuardAuth] Interception enabled for', getCurrentDomain());

    // 立即阻止页面交互
    blockPageInteraction();

    // 等待 body 可用
    const showOverlay = () => {
      if (document.body) {
        // 检查是否是登录页面
        if (isLoginPage()) {
          console.log('[GuardAuth] Login page detected, showing overlay');
          createOverlay();
        } else {
          console.log('[GuardAuth] Not a login page, monitoring...');
          // 持续监控，以防页面动态加载登录表单
          const checkInterval = setInterval(() => {
            if (isLoginPage() && !isVerified) {
              console.log('[GuardAuth] Login form detected, showing overlay');
              clearInterval(checkInterval);
              createOverlay();
            }
          }, 1000);

          // 30秒后停止检查
          setTimeout(() => clearInterval(checkInterval), 30000);
        }
      } else {
        // body 还不可用，等待
        setTimeout(showOverlay, 100);
      }
    };

    showOverlay();
  }

  // 在 document_start 阶段就开始初始化
  if (document.readyState === 'loading') {
    // DOM 还未加载完成，等待 DOMContentLoaded
    document.addEventListener('DOMContentLoaded', init);
    // 但也要立即尝试阻止交互
    blockPageInteraction();
  } else {
    init();
  }

  // 监听来自 background 的消息
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action === 'PING') {
      sendResponse({ success: true });
    } else if (message.action === 'CHECK_VERIFIED') {
      sendResponse({ verified: isVerified });
    }
    return true;
  });
})();
