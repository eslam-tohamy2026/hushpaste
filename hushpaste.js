/* hushpaste core: find secrets and personal data in text, mask them, restore later. MIT. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Hushpaste = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var VERSION = '2.0.0';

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

  // IBAN check digits (ISO 13616 mod-97). Kills made-up IBANs like ZZ99...
  function validIBAN(s) {
    var c = s.replace(/ /g, '');
    if (c.length < 15 || c.length > 34) return false;
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(c)) return false;
    var r = (c.slice(4) + c.slice(0, 4)).replace(/[A-Z]/g, function (ch) { return String(ch.charCodeAt(0) - 55); });
    var mod = 0;
    for (var i = 0; i < r.length; i++) mod = (mod * 10 + (+r[i])) % 97;
    return mod === 1;
  }

  // IPv6 validation: at most one '::', every group 1-4 hex digits, at most 8 groups.
  function validIPv6(s) {
    if (s.indexOf(':::') !== -1) return false;
    var parts = s.split('::');
    if (parts.length > 2) return false;
    var groups = [];
    parts.forEach(function (p) { if (p) groups = groups.concat(p.split(':')); });
    if (groups.length === 0 || groups.length > 8) return false;
    if (parts.length === 1 && groups.length !== 8) return false;
    if (parts.length === 2 && groups.length > 7) return false;
    return groups.every(function (g) { return /^[0-9A-Fa-f]{1,4}$/.test(g); });
  }

  // US Social Security Number: area 001-899 except 666, group 01-99, serial 0001-9999.
  function validSSN(s) {
    var p = s.split('-');
    var area = +p[0], group = +p[1], serial = +p[2];
    return area >= 1 && area <= 899 && area !== 666 && group >= 1 && serial >= 1;
  }

  // Shannon entropy in bits per character. Random tokens score ~5-6; English ~4.
  function entropy(s) {
    var counts = {}, i, c;
    for (i = 0; i < s.length; i++) { c = s[i]; counts[c] = (counts[c] || 0) + 1; }
    var e = 0;
    for (c in counts) { var p = counts[c] / s.length; e -= p * (Math.log(p) / Math.LN2); }
    return e;
  }

  // A long random-looking run: mixed case plus a digit, high entropy, and not
  // just hex (git hashes and SHA sums are hex, and masking every hash would
  // drown real findings). Catches bare high-entropy tokens no named
  // detector knows, e.g. a 40-character secret pasted without a label.
  // Two ways in: genuinely high entropy, or moderate entropy with no long
  // lowercase run — which is what separates a random token from a long
  // camelCase identifier (same entropy, long lowercase runs like "ariable").
  function maxLowerRun(s) {
    var best = 0, run = 0;
    for (var i = 0; i < s.length; i++) {
      if (s[i] >= 'a' && s[i] <= 'z') { run++; if (run > best) best = run; }
      else run = 0;
    }
    return best;
  }
  function looksRandom(s) {
    if (s.length < 32) return false;
    if (/^[0-9a-fA-F]+$/.test(s)) return false; // hash, not a secret
    if (!/[a-z]/.test(s) || !/[A-Z]/.test(s) || !/[0-9]/.test(s)) return false;
    var e = entropy(s);
    if (e >= 4.7) return true;
    return e >= 4.0 && maxLowerRun(s) <= 3;
  }

  function digits(s) { return s.replace(/\D/g, '').length; }

  // Words that follow a secret keyword in prose but are not a secret value.
  var NOT_A_SECRET = /^(?:string|number|boolean|object|undefined|null|true|false|void|any|unknown|required|incorrect|expired|missing|invalid|empty|changed|reset|updated|provided|supplied|is|was|should|must|here|redacted)$/i;

  // Order matters: earlier detectors win when matches overlap.
  var DETECTORS = [
    { type: 'PRIVATE_KEY', label: 'Private key', re: /-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)/g,
      fixup: function (v) {
        // An unterminated key (truncated paste) must not swallow the whole log.
        if (v.indexOf('-----END') !== -1) return v;
        var cut = v.indexOf('\n\n');
        if (cut !== -1) return v.slice(0, cut);
        return v.slice(0, 2000);
      } },
    { type: 'WEBHOOK', label: 'Webhook URL', re: /https?:\/\/(?:hooks\.slack\.com\/services\/[A-Za-z0-9\/_-]+|discord(?:app)?\.com\/api\/webhooks\/[A-Za-z0-9\/_.-]+|[A-Za-z0-9-]+\.webhook\.office\.com\/webhookb2\/[A-Za-z0-9\/_@.-]+)/gi },
    { type: 'URL_CREDENTIALS', label: 'URL with password', re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@\/]+:[^\s@\/]+@[^\s'"<>]+/gi },
    { type: 'JWT', label: 'JWT', re: /\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}/g },
    { type: 'AWS_KEY', label: 'AWS key', re: /\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA)[0-9A-Z]{16}\b/g },
    { type: 'GITHUB_TOKEN', label: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/g },
    { type: 'API_KEY', label: 'API key', re: /\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|sk-ant-api03-[A-Za-z0-9_-]{20,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{36}|glpat-[A-Za-z0-9_-]{20,}|whsec_[A-Za-z0-9]{16,}|pypi-[A-Za-z0-9_-]{40,}|ya29\.[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{20,}|dop_v1_[a-f0-9]{64}|shpat_[a-f0-9]{32}|sq0atp-[A-Za-z0-9_-]{20,}|xai-[A-Za-z0-9]{20,}|\d{8,10}:[A-Za-z0-9_-]{30,})/g },
    { type: 'BASIC_AUTH', label: 'Basic auth', re: /Authorization\s*:\s*Basic\s+([A-Za-z0-9+/]{16,}={0,2})/gi, group: 1 },
    { type: 'SECRET', label: 'Secret value', re: /(?<![A-Za-z])(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|auth(?:orization)?|bearer|client[_-]?secret|private[_-]?key)["']?\s*(?:[:=]|\s+is\s+)\s*["']?(?:Bearer\s+)?([^\s"',;]{6,})/gi, group: 1,
      fixup: function (v) { return v.replace(/[)\]}.]+$/, ''); },
      skip: function (v) { return v.indexOf('(') !== -1 || NOT_A_SECRET.test(v); } },
    { type: 'EMAIL', label: 'Email', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/g,
      skip: function (v, start, text) {
        if (start > 0 && text[start - 1] === '/') return true; // logo@2x.png in a path
        if (/@\d+x\.[A-Za-z]{2,}$/i.test(v)) return true; // retina image suffix, not a mailbox
        return false;
      } },
    { type: 'SSN', label: 'SSN', re: /\b\d{3}-\d{2}-\d{4}\b/g, test: validSSN },
    { type: 'UUID', label: 'UUID', re: /\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b/g },
    { type: 'CARD', label: 'Card number', re: /\b\d(?:[ -]?\d){12,18}\b/g, test: luhn,
      skip: function (v, start, text) {
        // A bare 16-digit number after "order"/"invoice"/"account" is an
        // order or account number that happens to pass Luhn, not a card.
        if (/[ -]/.test(v)) return false;
        return /\b(order|invoice|ticket|receipt|reference|tracking|account)\s*#?\s*$/i.test(text.slice(Math.max(0, start - 24), start));
      } },
    { type: 'IP', label: 'IP address', re: /\b\d{1,3}(?:\.\d{1,3}){3}\b/g, test: validIPv4,
      skip: function (v, start, text) {
        if (/version\s+$/i.test(text.slice(0, start))) return true; // "Version 1.2.3.4"
        if (/^\.\d/.test(text.slice(start + v.length, start + v.length + 2))) return true; // longer dotted run
        return false;
      } },
    { type: 'IPV6', label: 'IPv6 address', re: /(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{1,4})*::(?:[0-9A-Fa-f]{1,4}:)*[0-9A-Fa-f]{0,4}/g, test: validIPv6 },
    { type: 'MAC', label: 'MAC address', re: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g },
    { type: 'PHONE', label: 'Phone', re: /(?:\+\d{1,3}[\s.-]?\d[\d\s.-]{6,13}\d|\(\d{2,4}\)[\s.-]?\d{3,4}[\s.-]?\d{3,4}|\b\d{2,4}[.-]\d{3,4}[.-]\d{3,4})\b/g, test: function (s) { var n = digits(s); return n >= 9 && n <= 15; } },
    { type: 'IBAN', label: 'IBAN', re: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b/g, test: validIBAN },
    { type: 'UK_POSTCODE', label: 'UK postcode', re: /\b[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}\b/g,
      test: function (s) { return /^[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-HJ-NP-Z]{2}$/.test(s); } },
    { type: 'INTERNAL_HOST', label: 'Internal hostname', re: /\b(?:[A-Za-z0-9-]+\.)+(?:internal|local|lan|corp|intranet|home\.arpa)(?:\.[A-Za-z0-9-]+)*\b/gi },
    { type: 'ENTROPY', label: 'Random-looking string', re: /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{32,}(?![A-Za-z0-9+/=_-])/g, test: looksRandom }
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
        if (d.fixup) {
          val = d.fixup(val);
          if (!val) continue;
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
        // Whole-word matching: "Sara" must not mask the Sara in "Sarasota",
        // and "C++" must not mask the C++ in "C++20". The leading guard
        // applies only where the word itself starts with a word character,
        // so ".NET" still matches inside "ASP.NET"; the trailing guard
        // always applies.
        var pat = (/^\w/.test(w) ? '(?<!\\w)' : '') + escapeRe(w) + '(?!\\w)';
        var re = new RegExp(pat, 'gi'), m;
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
    // Never reuse a placeholder that already appears in the input: if the
    // text literally contains [EMAIL_1] and also a real email, the email
    // must become [EMAIL_2], or restoring would corrupt the original text.
    var taken = {};
    var pre = /\[(?:[A-Za-z_]+)_(\d+)\]/g, pm;
    while ((pm = pre.exec(text))) {
      var t = pm[0].slice(1, pm[0].lastIndexOf('_'));
      (taken[t] = taken[t] || {})[+pm[1]] = true;
    }
    var counters = {}, byValue = {}, map = {};
    var out = '', pos = 0;
    findings.forEach(function (f) {
      var key = f.type + '\u0000' + (f.type === 'CUSTOM' || f.type === 'EMAIL' ? f.value.toLowerCase() : f.value);
      if (!byValue[key]) {
        counters[f.type] = (counters[f.type] || 0) + 1;
        while (taken[f.type] && taken[f.type][counters[f.type]]) counters[f.type]++;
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
  // Tolerates the ways chatbots rewrite placeholders: \[EMAIL_1\],
  // [EMAIL 1], [ EMAIL_1 ], [email_1]. Placeholders that are not in the
  // map are left alone and reported in `unmatched`, so a typo or a
  // placeholder from another session is visible instead of silently lost.
  // Returns {text, count, unmatched}.
  function restore(text, map) {
    var lower = {};
    Object.keys(map).forEach(function (k) { lower[k.toLowerCase()] = map[k]; });
    var count = 0, unmatched = [];
    var seen = {};
    var res = text.replace(/\\?\[\\?\s*([A-Za-z_]+)[ _-]+(\d+)\s*\\?\]/g, function (all, type, num) {
      var key = '[' + type.toUpperCase() + '_' + (+num) + ']';
      var v = lower[key.toLowerCase()];
      if (v === undefined) {
        if (!seen[key]) { seen[key] = true; unmatched.push(key); }
        return all;
      }
      count++;
      return v;
    });
    return { text: res, count: count, unmatched: unmatched };
  }

  return { detect: detect, mask: mask, restore: restore, TYPES: TYPES, luhn: luhn, version: VERSION };
});
