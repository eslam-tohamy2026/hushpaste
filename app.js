(function () {
  var $ = function (id) { return document.getElementById(id); };
  var input = $('input'), masked = $('masked'), chips = $('chips'), sum = $('sum');
  var disabled = {}, current = { text: '', map: {}, findings: [] };
  var SAMPLE = [
    'Hi team, deploy failed on prod. Logs below.',
    '',
    '2026-11-26 09:14:02 ERROR connect ECONNREFUSED 10.20.30.41:5432',
    'DATABASE_URL=postgres://admin:S3cr3tPass@db.internal.acme.io:5432/orders',
    'STRIPE_KEY=sk_live_51NfakeFAKEfakeFAKE0000',
    'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
    'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r',
    '',
    'Customer: Sara Mahmoud <sara.mahmoud@example.com>, +20 100 123 4567',
    'Card on file: 4242 4242 4242 4242',
    'Please tell me why it fails and draft a reply to Sara.'
  ].join('\n');

  function esc(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
  function customWords() { return $('custom').value.split(',').map(function (s) { return s.trim(); }).filter(Boolean); }

  function render() {
    var text = input.value;
    current = Hushpaste.mask(text, { disabled: disabled, custom: customWords() });
    // masked output with highlighted placeholders
    var html = '', pos = 0, ph = {};
    current.findings.forEach(function (f) { ph[f.type] = (ph[f.type] || 0) + 1; });
    var out = current.text;
    html = esc(out).replace(/\[([A-Z_]+_\d+)\]/g, function (m, k) { return current.map['[' + k + ']'] !== undefined ? '<mark>' + m + '</mark>' : m; });
    masked.innerHTML = html || '<span style="color:var(--mut)">Masked text appears here.</span>';
    var n = current.findings.length;
    if (!text.trim()) { sum.className = 'sum'; sum.textContent = 'Waiting for text.'; }
    else if (!n) { sum.className = 'sum clean'; sum.innerHTML = '<strong>Nothing found.</strong> Still skim it yourself before sending.'; }
    else {
      var uniq = Object.keys(current.map).length;
      sum.className = 'sum';
      sum.innerHTML = '<strong>' + n + ' item' + (n > 1 ? 's' : '') + ' masked</strong> (' + uniq + ' unique). Click a type to turn it off.';
    }
    chips.innerHTML = '';
    Hushpaste.TYPES.forEach(function (t) {
      var c = document.createElement('span');
      var off = !!disabled[t.type];
      c.className = 'chip ' + (off ? 'off' : 'on');
      c.innerHTML = t.label + ' <b>' + (ph[t.type] || 0) + '</b>';
      c.onclick = function () { disabled[t.type] = !disabled[t.type]; render(); };
      chips.appendChild(c);
    });
    doRestore();
  }

  function doRestore() {
    var r = Hushpaste.restore($('reply').value, current.map);
    var html = esc(r.text);
    Object.keys(current.map).forEach(function (k) {
      var v = esc(current.map[k]);
      if (v) html = html.split(v).join('\u0001' + v + '\u0002');
    });
    html = html.replace(/\u0001/g, '<mark class="restored">').replace(/\u0002/g, '</mark>');
    $('restored').innerHTML = html || '<span style="color:var(--mut)">Restored answer appears here.</span>';
    $('rsum').textContent = $('reply').value ? r.count + ' value' + (r.count === 1 ? '' : 's') + ' restored' : '';
    $('restored').dataset.plain = r.text;
  }

  function copy(text, btn) {
    var show = function (msg) { var o = btn.dataset.label || (btn.dataset.label = btn.textContent); btn.textContent = msg; setTimeout(function () { btn.textContent = o; }, 1500); };
    var fallback = function () {
      try {
        var t = document.createElement('textarea'); t.value = text; t.style.position = 'fixed'; t.style.opacity = '0';
        document.body.appendChild(t); t.select();
        var ok = document.execCommand('copy');
        t.remove();
        show(ok ? 'Copied' : 'Copy failed, select the text and copy it yourself');
      } catch (e) { show('Copy failed, select the text and copy it yourself'); }
    };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(function () { show('Copied'); }, fallback);
    else fallback();
  }

  input.addEventListener('input', render);
  $('custom').addEventListener('input', render);
  $('reply').addEventListener('input', doRestore);
  $('restore').onclick = doRestore;
  $('sample').onclick = function () {
    input.value = SAMPLE;
    $('reply').value = 'The failure is ECONNREFUSED on [IP_1]. Rotate [API_KEY_1] soon; it is a live key. Draft: "Hi [CUSTOM_1], sorry for the trouble with your card ending in 4242..." Email: [EMAIL_1]';
    $('custom').value = 'Sara Mahmoud, Sara';
    render();
  };
  $('clear').onclick = function () { input.value = ''; $('reply').value = ''; render(); };
  $('copy').onclick = function () { copy(current.text, $('copy')); };
  $('copyr').onclick = function () { copy($('restored').dataset.plain || '', $('copyr')); };
  render();
  if (location.hash === '#sample') $('sample').click();
})();
