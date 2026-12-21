/* 象限造物 · 跨环境零后端防伪造卡密校验与信封解密引擎
 * 兼容：https:// GitHub Pages、file:// 双击离线、Node.js 单元测试
 * 严禁使用 ES module 或 crypto.subtle，保证 file:// 下 100% 一致可用
 */
(function (root) {
  'use strict';

  // ---- Pure JS UTF-8 encoding ----
  function utf8ToBytes(str) {
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 0x80) {
        out.push(c);
      } else if (c < 0x800) {
        out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
        var c2 = str.charCodeAt(++i);
        var cp = 0x10000 + (((c & 0x3ff) << 10) | (c2 & 0x3ff));
        out.push(
          0xf0 | (cp >> 18),
          0x80 | ((cp >> 12) & 0x3f),
          0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f)
        );
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      }
    }
    return new Uint8Array(out);
  }

  function bytesToHex(bytes) {
    var hex = '';
    for (var i = 0; i < bytes.length; i++) {
      var b = bytes[i];
      hex += (b < 16 ? '0' : '') + b.toString(16);
    }
    return hex;
  }

  function hexToBytes(hex) {
    var clean = String(hex).trim();
    var out = new Uint8Array(clean.length >> 1);
    for (var i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.substr(i * 2, 2), 16);
    }
    return out;
  }

  function base64ToBytes(b64) {
    if (typeof atob === 'function') {
      var bin = atob(b64);
      var out = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    }
    if (typeof Buffer !== 'undefined') {
      return new Uint8Array(Buffer.from(b64, 'base64'));
    }
    throw new Error('Base64 decoder unavailable');
  }

  function bytesToBase64(bytes) {
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(bytes).toString('base64');
    }
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  // ---- Pure JS SHA-256 ----
  var SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function sha256Bytes(msgBytes) {
    var len = msgBytes.length;
    var bitLenHi = Math.floor((len * 8) / 0x100000000);
    var bitLenLo = (len * 8) >>> 0;
    var paddedLen = Math.ceil((len + 9) / 64) * 64;
    var padded = new Uint8Array(paddedLen);
    padded.set(msgBytes);
    padded[len] = 0x80;
    var dv = new DataView(padded.buffer);
    dv.setUint32(paddedLen - 8, bitLenHi, false);
    dv.setUint32(paddedLen - 4, bitLenLo, false);

    var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    var w = new Uint32Array(64);

    for (var offset = 0; offset < paddedLen; offset += 64) {
      for (var i = 0; i < 16; i++) {
        w[i] = dv.getUint32(offset + i * 4, false);
      }
      for (var j = 16; j < 64; j++) {
        var x = w[j - 15];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        var y = w[j - 2];
        var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
      }

      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (var t = 0; t < 64; t++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var ch = (e & f) ^ (~e & g);
        var temp1 = (h + S1 + ch + SHA256_K[t] + w[t]) >>> 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) >>> 0;

        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }

      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    var out = new Uint8Array(32);
    var odv = new DataView(out.buffer);
    odv.setUint32(0, h0, false); odv.setUint32(4, h1, false);
    odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
    odv.setUint32(16, h4, false); odv.setUint32(20, h5, false);
    odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
    return out;
  }

  function sha256Hex(str) {
    return bytesToHex(sha256Bytes(typeof str === 'string' ? utf8ToBytes(str) : str));
  }

  function hmacSha256Bytes(keyBytes, msgBytes) {
    var k = keyBytes;
    if (k.length > 64) k = sha256Bytes(k);
    var ipad = new Uint8Array(64 + msgBytes.length);
    var opad = new Uint8Array(64 + 32);
    for (var i = 0; i < 64; i++) {
      var kb = i < k.length ? k[i] : 0;
      ipad[i] = kb ^ 0x36;
      opad[i] = kb ^ 0x5c;
    }
    ipad.set(msgBytes, 64);
    var inner = sha256Bytes(ipad);
    opad.set(inner, 64);
    return sha256Bytes(opad);
  }

  function hmacCtrXor(keyBytes, nonceBytes, dataBytes) {
    var out = new Uint8Array(dataBytes.length);
    var counterInput = new Uint8Array(nonceBytes.length + 4);
    counterInput.set(nonceBytes, 0);
    var dv = new DataView(counterInput.buffer);
    var blocks = Math.ceil(dataBytes.length / 32);
    for (var b = 0; b < blocks; b++) {
      dv.setUint32(nonceBytes.length, b, false);
      var ks = hmacSha256Bytes(keyBytes, counterInput);
      var start = b * 32;
      var end = Math.min(start + 32, dataBytes.length);
      for (var i = start; i < end; i++) {
        out[i] = dataBytes[i] ^ ks[i - start];
      }
    }
    return out;
  }

  function constantTimeEq(a, b) {
    if (a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  function envelopeEncrypt(masterKeyBytes, plainBytes, nonceBytes) {
    var encKey = hmacSha256Bytes(masterKeyBytes, utf8ToBytes('ENC_KEY_V1'));
    var macKey = hmacSha256Bytes(masterKeyBytes, utf8ToBytes('MAC_KEY_V1'));
    var ct = hmacCtrXor(encKey, nonceBytes, plainBytes);
    var macInput = new Uint8Array(nonceBytes.length + ct.length);
    macInput.set(nonceBytes, 0);
    macInput.set(ct, nonceBytes.length);
    var tag = hmacSha256Bytes(macKey, macInput).slice(0, 16);
    return {
      v: 1,
      n: bytesToBase64(nonceBytes),
      t: bytesToBase64(tag),
      c: bytesToBase64(ct)
    };
  }

  function envelopeDecrypt(masterKeyBytes, envelope) {
    if (!envelope || !envelope.n || !envelope.t || !envelope.c) {
      throw new Error('加密载荷格式损坏');
    }
    var nonceBytes = base64ToBytes(envelope.n);
    var tagBytes = base64ToBytes(envelope.t);
    var ctBytes = base64ToBytes(envelope.c);
    var encKey = hmacSha256Bytes(masterKeyBytes, utf8ToBytes('ENC_KEY_V1'));
    var macKey = hmacSha256Bytes(masterKeyBytes, utf8ToBytes('MAC_KEY_V1'));
    var macInput = new Uint8Array(nonceBytes.length + ctBytes.length);
    macInput.set(nonceBytes, 0);
    macInput.set(ctBytes, nonceBytes.length);
    var expectedTag = hmacSha256Bytes(macKey, macInput).slice(0, 16);
    if (!constantTimeEq(tagBytes, expectedTag)) {
      throw new Error('完整性校验失败（MAC 不匹配）');
    }
    return hmacCtrXor(encKey, nonceBytes, ctBytes);
  }

  function normalizeCdk(input) {
    return String(input || '')
      .toUpperCase()
      .replace(/[^A-Z0-9]/g, '');
  }

  function digestFor(cdk, productId) {
    return sha256Hex(normalizeCdk(cdk) + '::' + productId + '::VERIFY_V1').slice(0, 20);
  }

  function getDeviceTail() {
    try {
      var key = 'qc_device_id_v1';
      var id = root.localStorage && root.localStorage.getItem(key);
      if (!id) {
        id = sha256Hex(
          (root.navigator ? root.navigator.userAgent : 'node') +
          '::' + (root.screen ? root.screen.width + 'x' + root.screen.height : '0') +
          '::' + Date.now() + '::' + Math.random()
        ).slice(0, 8).toUpperCase();
        if (root.localStorage) root.localStorage.setItem(key, id);
      }
      return id.slice(-4);
    } catch (e) {
      return 'LOCAL';
    }
  }

  function buildDigestSet(arr) {
    var s = Object.create(null);
    if (Array.isArray(arr)) {
      for (var i = 0; i < arr.length; i++) s[arr[i]] = true;
    }
    return s;
  }

  var _digestCache = {};

  function verifyCdk(productId, rawCdk) {
    var norm = normalizeCdk(rawCdk);
    if (norm.length < 12) return { valid: false, tier: null, reason: '卡密长度不足' };
    var db = root.QUADRANT_CDK_DIGESTS;
    if (!db || !db[productId]) {
      return { valid: false, tier: null, reason: '验证库未加载' };
    }
    if (!_digestCache[productId]) {
      _digestCache[productId] = {
        std: buildDigestSet(db[productId].std),
        pro: buildDigestSet(db[productId].pro)
      };
    }
    var dig = digestFor(norm, productId);
    if (_digestCache[productId].pro[dig]) {
      return { valid: true, tier: 'pro', normalized: norm, deviceTail: getDeviceTail() };
    }
    if (_digestCache[productId].std[dig]) {
      return { valid: true, tier: 'std', normalized: norm, deviceTail: getDeviceTail() };
    }
    return { valid: false, tier: null, reason: '卡密无效或与当前工具不匹配' };
  }

  function storageKey(productId) {
    return 'qc_license_' + productId + '_v1';
  }

  function getStoredLicense(productId) {
    try {
      if (!root.localStorage) return null;
      var raw = root.localStorage.getItem(storageKey(productId));
      if (!raw) return null;
      var parsed = JSON.parse(raw);
      if (!parsed || !parsed.cdk) return null;
      var check = verifyCdk(productId, parsed.cdk);
      if (!check.valid) return null;
      return {
        tier: check.tier,
        cdkMasked: parsed.cdk.slice(0, 4) + '-••••-••••-' + parsed.cdk.slice(-4),
        deviceTail: parsed.deviceTail || getDeviceTail(),
        activatedAt: parsed.activatedAt || ''
      };
    } catch (e) {
      return null;
    }
  }

  function activateCdk(productId, rawCdk) {
    var check = verifyCdk(productId, rawCdk);
    if (!check.valid) return check;
    var formatted = check.normalized.replace(/(.{4})(?=.)/g, '$1-');
    try {
      if (root.localStorage) {
        root.localStorage.setItem(storageKey(productId), JSON.stringify({
          cdk: check.normalized,
          tier: check.tier,
          deviceTail: check.deviceTail,
          activatedAt: new Date().toISOString().slice(0, 10)
        }));
      }
    } catch (e) {}
    return {
      valid: true,
      tier: check.tier,
      cdkMasked: formatted.slice(0, 4) + '-••••-••••-' + formatted.slice(-4),
      deviceTail: check.deviceTail
    };
  }

  function clearLicense(productId) {
    try {
      if (root.localStorage) root.localStorage.removeItem(storageKey(productId));
    } catch (e) {}
  }

  // ---- Skill Vault key unwrapping ----
  function unwrapMasterKey(rawCdk, keymap) {
    var norm = normalizeCdk(rawCdk);
    if (!keymap) throw new Error('密钥映射表未加载');
    var keyId = sha256Hex('ID::' + norm).slice(0, 16);
    var entry = keymap[keyId];
    if (!entry) throw new Error('卡密无效或未授权下载档案');
    var kek = sha256Bytes(utf8ToBytes('WRAP::' + norm));
    var wrapped = hexToBytes(entry.w);
    if (wrapped.length !== 40) throw new Error('密钥封装格式错误');
    var mk = new Uint8Array(32);
    for (var i = 0; i < 32; i++) mk[i] = wrapped[i] ^ kek[i];
    var expectedTag = sha256Bytes(mk).slice(0, 8);
    var gotTag = wrapped.slice(32, 40);
    if (!constantTimeEq(expectedTag, gotTag)) {
      throw new Error('卡密校验失败，请检查是否输入正确');
    }
    return { tier: entry.t, masterKey: mk };
  }

  var api = {
    utf8ToBytes: utf8ToBytes,
    bytesToHex: bytesToHex,
    hexToBytes: hexToBytes,
    base64ToBytes: base64ToBytes,
    bytesToBase64: bytesToBase64,
    sha256Bytes: sha256Bytes,
    sha256Hex: sha256Hex,
    hmacSha256Bytes: hmacSha256Bytes,
    envelopeEncrypt: envelopeEncrypt,
    envelopeDecrypt: envelopeDecrypt,
    normalizeCdk: normalizeCdk,
    digestFor: digestFor,
    verifyCdk: verifyCdk,
    getStoredLicense: getStoredLicense,
    activateCdk: activateCdk,
    clearLicense: clearLicense,
    unwrapMasterKey: unwrapMasterKey,
    getDeviceTail: getDeviceTail
  };

  root.QuadrantCDK = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof window !== 'undefined' ? window : globalThis);
