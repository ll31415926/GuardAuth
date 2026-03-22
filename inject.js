/**
 * GuardAuth - Inject Script
 * 用于在页面中注入的辅助脚本
 */

(function () {
  'use strict';

  // 与content script通信
  window.addEventListener('message', async (event) => {
    if (event.source !== window) return;
    if (!event.data || event.data.source !== 'GuardAuth') return;

    const { type, data } = event.data;

    switch (type) {
      case 'CHECK_INTERCEPT':
        // 转发到background
        try {
          const response = await chrome.runtime.sendMessage({
            action: 'CHECK_LOGIN_INTERCEPT',
            data: { domain: window.location.hostname }
          });
          window.postMessage({
            source: 'GuardAuth',
            type: 'INTERCEPT_RESULT',
            data: response
          }, '*');
        } catch (error) {
          console.error('[GuardAuth] Check intercept error:', error);
        }
        break;
    }
  });

  // 通知content script已加载
  window.postMessage({
    source: 'GuardAuth',
    type: 'INJECT_LOADED'
  }, '*');
})();
