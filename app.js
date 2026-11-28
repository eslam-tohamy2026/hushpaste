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
  function escRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
  function customWords() { return $('custom').value.split(',').map(function (s) { return s.trim(); }).filter(Boolean); }

  function render() {
    var text = input.value;
    current = Hushpaste.mask(text, { disabled: disabled, custom: customWords() });
    var out = current.text;
    var html = esc(out).replace(/\[([A-Z_]+_\d+)\]/g, function (m, k) { return current.map['[' + k + ']'] !== undefined ? '<mark>' + m + '</mark>' : m; });
    masked.innerHTML = html || '<span style="color:var(--mut)">Masked text appears here.</span>';
    var n = current.findings.length;
    var chars = text.length ? ' · ' + text.length.toLocaleString() + ' characters' : '';
    if (!text.trim()) { sum.className = 'sum'; sum.textContent = 'Waiting for text.'; }
    else if (!n) { sum.className = 'sum clean'; sum.innerHTML = '<strong>Nothing found.</strong> Still skim it yourself before sending.' + esc(chars); }
    else {
      var uniq = Object.keys(current.map).length;
      sum.className = 'sum';
      sum.innerHTML = '<strong>' + n + ' item' + (n > 1 ? 's' : '') + ' masked</strong> (' + uniq + ' unique)' + esc(chars) + '. Click a type to turn it off.';
    }
    // per-type counts
    var ph = {};
    current.findings.forEach(function (f) { ph[f.type] = (ph[f.type] || 0) + 1; });
    chips.innerHTML = '';
    Hushpaste.TYPES.forEach(function (t) {
      var c = document.createElement('button');
      c.type = 'button';
      var off = !!disabled[t.type];
      c.className = 'chip ' + (off ? 'off' : 'on');
      c.setAttribute('aria-pressed', off ? 'false' : 'true');
      c.title = (off ? 'Turn on ' : 'Turn off ') + t.label;
      c.innerHTML = esc(t.label) + ' <b>' + (ph[t.type] || 0) + '</b>';
      c.onclick = function () { disabled[t.type] = !disabled[t.type]; render(); };
      chips.appendChild(c);
    });
    renderMap();
    doRestore();
  }

  // What was masked, placeholder -> real value. This is your own data in
  // your own tab; showing it here lets you check every swap at a glance.
  function renderMap() {
    var box = $('maplist');
    var keys = Object.keys(current.map);
    $('mapwrap').style.display = keys.length ? '' : 'none';
    $('mapcount').textContent = keys.length + ' value' + (keys.length === 1 ? '' : 's');
    box.innerHTML = keys.map(function (k) {
      return '<tr><td><code>' + esc(k) + '</code></td><td><code>' + esc(current.map[k]) + '</code></td></tr>';
    }).join('');
  }

  function doRestore() {
    var r = Hushpaste.restore($('reply').value, current.map);
    var html = esc(r.text);
    // Highlight restored values in one pass, longest first, so "Sara" never
    // breaks the highlight of "Sara Mahmoud".
    var vals = Object.keys(current.map).map(function (k) { return esc(current.map[k]); })
      .filter(Boolean).sort(function (a, b) { return b.length - a.length; });
    if (vals.length && r.count) {
      var re = new RegExp(vals.map(escRe).join('|'), 'g');
      html = html.replace(re, function (m) { return '\u0001' + m + '\u0002'; });
      html = html.replace(/\u0001/g, '<mark class="restored">').replace(/\u0002/g, '</mark>');
    }
    $('restored').innerHTML = html || '<span style="color:var(--mut)">Restored answer appears here.</span>';
    $('rsum').textContent = $('reply').value ? r.count + ' value' + (r.count === 1 ? '' : 's') + ' restored' : '';
    var warn = $('rwarn');
    if (r.unmatched.length) {
      warn.style.display = '';
      warn.textContent = 'The answer still mentions placeholders I don\u2019t know: ' + r.unmatched.join(', ') +
        '. They may be typos, or from a different masking session — load the right mapping file below to restore them.';
    } else warn.style.display = 'none';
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

  // Debounce: big pastes re-run a dozen detectors, so wait for a pause.
  var timer = null;
  function scheduleRender() { clearTimeout(timer); timer = setTimeout(render, 150); }

  input.addEventListener('input', scheduleRender);
  $('custom').addEventListener('input', scheduleRender);
  $('reply').addEventListener('input', doRestore);
  $('restore').onclick = doRestore;
  $('sample').onclick = function () {
    input.value = SAMPLE;
    $('reply').value = 'The failure is ECONNREFUSED on [IP_1]. Rotate [API_KEY_1] soon; it is a live key. Draft: "Hi [CUSTOM_1], sorry for the trouble with your card on file." Email: [EMAIL_1]';
    $('custom').value = 'Sara Mahmoud, Sara';
    render();
  };
  $('clear').onclick = function () { input.value = ''; $('reply').value = ''; render(); };
  $('copy').onclick = function () { copy(current.text, $('copy')); };
  $('copyr').onclick = function () { copy($('restored').dataset.plain || '', $('copyr')); };

  // Mapping export/import. The mapping file contains your real secrets:
  // keep it somewhere safe, use it to restore in another tab, delete it
  // when you are done. Nothing is ever stored by this page itself.
  $('copymap').onclick = function () {
    if (!Object.keys(current.map).length) return;
    copy(JSON.stringify({ app: 'hushpaste', version: Hushpaste.version, map: current.map }, null, 2), $('copymap'));
  };
  $('loadmap').onchange = function () {
    var f = $('loadmap').files[0];
    if (!f) return;
    var rd = new FileReader();
    rd.onload = function () {
      try {
        var data = JSON.parse(rd.result);
        var map = data.map || data;
        if (!map || typeof map !== 'object' || !Object.keys(map).length) throw new Error('empty');
        var bad = Object.keys(map).some(function (k) { return !/^\[[A-Z_]+_\d+\]$/.test(k) || typeof map[k] !== 'string'; });
        if (bad) throw new Error('shape');
        current.map = map;
        renderMap();
        doRestore();
        $('mapmsg').textContent = 'Mapping loaded (' + Object.keys(map).length + ' values). Restoring now uses this mapping.';
      } catch (e) {
        $('mapmsg').textContent = 'That file is not a hushpaste mapping. Nothing changed.';
      }
    };
    rd.readAsText(f);
    $('loadmap').value = '';
  };

  render();
  if (location.hash === '#sample') $('sample').click();
})();
