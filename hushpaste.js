/* hushpaste core: find secrets and personal data in text, mask them, restore later. MIT. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Hushpaste = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  function luhn(s) {
    var d = s.replace(/\D/g, '');
    if (d.length < 13 || d.length > 19) return false;
    var sum = 0, alt = false;
    for (var i = d.length - 1; i >= 0; i--) {
      var n = +d[i];
      if (alt) { n *= 2; if (n > 9) n -= 9; }
      sum += n; alt = !alt;
    }
    return sum % 10 === 0;
  }
  function validIPv4(s) {
    var p = s.split('.');
    return p.length === 4 && p.every(function (x) { return +x <= 255 && String(+x) === x; });
  }
  function digits(s) { return s.replace(/\D/g, '').length; }

  // Order matters: earlier detectors win when matches overlap.
  var DETECTORS = [
    { type: 'PRIVATE_KEY', label: 'Private key', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g },
    { type: 'URL_CREDENTIALS', label: 'URL with password', re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@\/]+:[^\s@\/]+@[^\s'"<>]+/gi },
    { type: 'JWT', label: 'JWT', re: /\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}/g },
    { type: 'AWS_KEY', label: 'AWS key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
    { type: 'GITHUB_TOKEN', label: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/g },
    { type: 'API_KEY', label: 'API key', re: /\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{36}|glpat-[A-Za-z0-9_-]{20,}|whsec_[A-Za-z0-9]{16,}|pypi-[A-Za-z0-9_-]{40,}|ya29\.[A-Za-z0-9_-]{20,}|\d{8,10}:[A-Za-z0-9_-]{30,})/g },
    { type: 'SECRET', label: 'Secret value', re: /(?<![A-Za-z])(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|auth(?:orization)?|bearer)["']?\s*[:=]\s*["']?(?:Bearer\s+)?([^\s"',;]{6,})/gi, group: 1,
      skip: function (v) { return /[)]$/.test(v) || /^(?:string|number|boolean|object|undefined|null|true|false|void|any|unknown)$/.test(v); } },
    { type: 'EMAIL', label: 'Email', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/g,
      skip: function (v, start, text) { return start > 0 && text[start - 1] === '/'; } },
    { type: 'CARD', label: 'Card number', re: /\b\d(?:[ -]?\d){12,18}\b/g, test: luhn },
    { type: 'IP', label: 'IP address', re: /\b\d{1,3}(?:\.\d{1,3}){3}\b/g, test: validIPv4 },
    { type: 'PHONE', label: 'Phone', re: /(?:\+\d{1,3}[\s.-]?\d[\d\s.-]{6,13}\d|\(\d{2,4}\)[\s.-]?\d{3,4}[\s.-]?\d{3,4}|\b\d{2,4}[.-]\d{3,4}[.-]\d{3,4})\b/g, test: function (s) { var n = digits(s); return n >= 9 && n <= 15; } },
    { type: 'IBAN', label: 'IBAN', re: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b/g, test: function (s) { return digits(s) >= 8 && s.replace(/ /g, '').length >= 15; } }
  ];

  var TYPES = DETECTORS.map(function (d) { return { type: d.type, label: d.label }; })
    .concat([{ type: 'CUSTOM', label: 'Your words' }]);

  function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

  // Returns sorted, non-overlapping findings: {start, end, type, value}
  function detect(text, opts) {
    opts = opts || {};
    var off = opts.disabled || {};
    var found = [];
    var order = 0;
    DETECTORS.forEach(function (d) {
      if (off[d.type]) { order++; return; }
      var re = new RegExp(d.re.source, d.re.flags);
      var m;
      while ((m = re.exec(text))) {
        if (m[0] === '') { re.lastIndex++; continue; }
        var val = m[0], start = m.index;
        if (d.group) {
          val = m[d.group];
          start = m.index + m[0].lastIndexOf(val);
        }
        if (!val || (d.test && !d.test(val))) continue;
        if (d.skip && d.skip(val, start, text)) continue;
        if (/^\[[A-Z_]+_\d+\]$/.test(val)) continue;
        found.push({ start: start, end: start + val.length, type: d.type, value: val, rank: order });
      }
      order++;
    });
    if (!off.CUSTOM && opts.custom && opts.custom.length) {
      opts.custom.filter(Boolean).forEach(function (w) {
        var re = new RegExp(escapeRe(w), 'gi'), m;
        while ((m = re.exec(text))) found.push({ start: m.index, end: m.index + m[0].length, type: 'CUSTOM', value: m[0], rank: -1 });
      });
    }
    found.sort(function (a, b) { return a.start - b.start || (b.end - b.start) - (a.end - a.start) || a.rank - b.rank; });
    var out = [], last = -1;
    found.forEach(function (f) {
      if (f.start >= last) { out.push(f); last = f.end; }
    });
    return out;
  }

  // Mask text. Same value gets the same placeholder. Returns {text, map, findings}.
  function mask(text, opts) {
    var findings = detect(text, opts);
    var counters = {}, byValue = {}, map = {};
    var out = '', pos = 0;
    findings.forEach(function (f) {
      var key = f.type + '\u0000' + (f.type === 'CUSTOM' || f.type === 'EMAIL' ? f.value.toLowerCase() : f.value);
      if (!byValue[key]) {
        counters[f.type] = (counters[f.type] || 0) + 1;
        byValue[key] = '[' + f.type + '_' + counters[f.type] + ']';
        map[byValue[key]] = f.value;
      }
      f.placeholder = byValue[key];
      out += text.slice(pos, f.start) + f.placeholder;
      pos = f.end;
    });
    out += text.slice(pos);
    return { text: out, map: map, findings: findings };
  }

  // Put the real values back into any text (for example the AI's answer).
  function restore(text, map) {
    var lower = {};
    Object.keys(map).forEach(function (k) { lower[k.toLowerCase()] = map[k]; });
    var count = 0;
    var res = text.replace(/\[([A-Za-z_]+_\d+)\]/g, function (all) {
      var v = lower[all.toLowerCase()];
      if (v === undefined) return all;
      count++;
      return v;
    });
    return { text: res, count: count };
  }

  return { detect: detect, mask: mask, restore: restore, TYPES: TYPES, luhn: luhn };
});
