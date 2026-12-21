/* 象限造物 · 共享 UI 工具（Toast 与统一卡密激活弹窗） */
(function (root) {
  'use strict';

  function toast(msg, ms) {
    var el = document.getElementById('qc-toast');
    if (!el) {
      el = document.createElement('div');
      el.id = 'qc-toast';
      el.className = 'qc-toast';
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(el._timer);
    el._timer = setTimeout(function () {
      el.classList.remove('show');
    }, ms || 2400);
  }

  function escapeHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function openLicenseModal(opts) {
    var id = 'qc-license-modal-backdrop';
    var bd = document.getElementById(id);
    if (!bd) {
      bd = document.createElement('div');
      bd.id = id;
      bd.className = 'qc-modal-backdrop';
      bd.innerHTML =
        '<div class="qc-modal" role="dialog" aria-modal="true">' +
        '  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">' +
        '    <h3 id="qc-lm-title" style="margin:0;">输入专属卡密激活完整版</h3>' +
        '    <button class="qc-btn qc-btn-sm" id="qc-lm-close" type="button">关闭</button>' +
        '  </div>' +
        '  <p id="qc-lm-desc"></p>' +
        '  <input id="qc-lm-input" class="qc-input mono" type="text" placeholder="XXXX-XXXX-XXXX-XXXX" autocomplete="off" />' +
        '  <div id="qc-lm-msg" class="qc-msg"></div>' +
        '  <div style="display:flex;gap:10px;margin-top:14px;">' +
        '    <button id="qc-lm-submit" class="qc-btn qc-btn-accent" style="flex:1;" type="button">立即验证激活</button>' +
        '    <button id="qc-lm-clear" class="qc-btn" style="display:none;" type="button">切换卡密</button>' +
        '  </div>' +
        '  <div style="margin-top:16px;padding-top:12px;border-top:1px solid var(--line);font-size:12px;color:var(--ink-3);line-height:1.5;">' +
        '    激活信息仅保存在当前浏览器本地，无账号泄露风险。尚未获取卡密？可在淘宝搜索「<strong>象限造物</strong>」拍下对应工具，24 小时自动发卡即刻解锁。' +
        '  </div>' +
        '</div>';
      document.body.appendChild(bd);
      bd.addEventListener('click', function (ev) {
        if (ev.target === bd) bd.classList.remove('open');
      });
      document.getElementById('qc-lm-close').addEventListener('click', function () {
        bd.classList.remove('open');
      });
    }

    var titleEl = document.getElementById('qc-lm-title');
    var descEl = document.getElementById('qc-lm-desc');
    var inputEl = document.getElementById('qc-lm-input');
    var msgEl = document.getElementById('qc-lm-msg');
    var submitBtn = document.getElementById('qc-lm-submit');
    var clearBtn = document.getElementById('qc-lm-clear');

    titleEl.textContent = opts.title || '输入专属卡密激活';
    descEl.textContent = opts.desc || '请输入订单收到的 16 位专属卡密（忽略大小写与短横线）。';
    msgEl.textContent = '';
    msgEl.className = 'qc-msg';
    inputEl.value = '';

    var existing = root.QuadrantCDK && root.QuadrantCDK.getStoredLicense(opts.productId);
    if (existing) {
      msgEl.textContent = '当前已激活：' + (existing.tier === 'pro' ? '旗舰/典藏永久版' : '标准版') + ' · ' + existing.cdkMasked + ' · 设备尾号 ' + existing.deviceTail;
      msgEl.className = 'qc-msg ok';
      clearBtn.style.display = 'inline-flex';
      clearBtn.onclick = function () {
        root.QuadrantCDK.clearLicense(opts.productId);
        if (opts.onChange) opts.onChange(null);
        msgEl.textContent = '已清除当前激活信息，可输入新卡密。';
        msgEl.className = 'qc-msg';
        clearBtn.style.display = 'none';
      };
    } else {
      clearBtn.style.display = 'none';
    }

    submitBtn.onclick = function () {
      var val = inputEl.value.trim();
      if (!val) {
        msgEl.textContent = '请先粘贴 16 位专属卡密';
        msgEl.className = 'qc-msg err';
        return;
      }
      var res = root.QuadrantCDK.activateCdk(opts.productId, val);
      if (!res.valid) {
        msgEl.textContent = res.reason || '卡密无效，请检查是否输入正确';
        msgEl.className = 'qc-msg err';
        return;
      }
      msgEl.textContent = '激活成功！已解锁 ' + (res.tier === 'pro' ? '旗舰/典藏永久版' : '标准版') + '（设备尾号 ' + res.deviceTail + '）';
      msgEl.className = 'qc-msg ok';
      toast('激活成功，全部对应权限已解锁');
      if (opts.onChange) opts.onChange(res);
      setTimeout(function () {
        bd.classList.remove('open');
      }, 650);
    };

    inputEl.onkeydown = function (ev) {
      if (ev.key === 'Enter') submitBtn.click();
    };

    bd.classList.add('open');
    setTimeout(function () { inputEl.focus(); }, 60);
  }

  function downloadDataUrl(dataUrl, filename) {
    var a = document.createElement('a');
    a.href = dataUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  }

  function downloadBlob(blob, filename) {
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 3000);
  }

  root.QuadrantUI = {
    toast: toast,
    escapeHtml: escapeHtml,
    openLicenseModal: openLicenseModal,
    downloadDataUrl: downloadDataUrl,
    downloadBlob: downloadBlob
  };
})(typeof window !== 'undefined' ? window : globalThis);
