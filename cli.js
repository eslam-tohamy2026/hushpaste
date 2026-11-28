#!/usr/bin/env node
/* hushpaste CLI: mask a file (or stdin) for pasting into AI, restore an answer later.
   The mapping is never printed to stdout: it goes to a file (--map-out) or
   stderr as JSON, so `hushpaste < log.txt` stays safe to pipe. MIT. */
'use strict';
const fs = require('fs');
const H = require('./hushpaste.js');

function usage() {
  return [
    'hushpaste v' + H.version + ' — mask secrets before pasting into AI, restore them after.',
    '',
    '  hushpaste [--mask] [file]                 mask stdin or a file, print masked text',
    '  hushpaste --restore --map map.json [file]  restore placeholders using a saved mapping',
    '',
    'Options:',
    '  --map-out FILE     write the placeholder mapping (JSON) to FILE',
    '  --map FILE         mapping file to restore with (or "-" to read it from stdin is not supported)',
    '  --custom a,b,c     also mask these words (comma separated)',
    '  --disable TYPE     turn off a detector, e.g. --disable PHONE (repeatable)',
    '  --list             print every finding as JSON instead of masked text',
    '  --help             this text',
    '',
    'Examples:',
    '  hushpaste app.log --map-out map.json | pbcopy   # mask, keep the mapping for later',
    '  hushpaste --restore --map map.json answer.txt   # put the real values back',
    '  cat .env | hushpaste --disable SECRET           # mask, but leave secret= values alone',
    ''
  ].join('\n');
}

function fail(msg) { process.stderr.write('hushpaste: ' + msg + '\n'); process.exit(1); }

function main(argv) {
  const opts = { mask: true, custom: [], disabled: {}, mapOut: null, mapFile: null, list: false, file: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--help' || a === '-h') { process.stdout.write(usage()); return; }
    else if (a === '--mask') opts.mask = true;
    else if (a === '--restore') opts.mask = false;
    else if (a === '--list') opts.list = true;
    else if (a === '--custom') { const v = argv[++i]; if (!v) fail('--custom needs a value'); opts.custom = v.split(',').map(s => s.trim()).filter(Boolean); }
    else if (a === '--disable') { const v = argv[++i]; if (!v) fail('--disable needs a detector type'); opts.disabled[v.toUpperCase()] = true; }
    else if (a === '--map-out') { opts.mapOut = argv[++i]; if (!opts.mapOut) fail('--map-out needs a file'); }
    else if (a === '--map') { opts.mapFile = argv[++i]; if (!opts.mapFile) fail('--map needs a file'); }
    else if (a.startsWith('--')) fail('unknown option ' + a + ' (see --help)');
    else if (opts.file) fail('only one input file, got ' + a);
    else opts.file = a;
  }
  if (!opts.mask && !opts.mapFile) fail('--restore needs --map FILE');

  let text;
  try {
    text = opts.file ? fs.readFileSync(opts.file, 'utf8') : fs.readFileSync(0, 'utf8');
  } catch (e) { fail('cannot read ' + (opts.file || 'stdin') + ': ' + e.message); }

  if (!opts.mask) {
    let map;
    try { map = JSON.parse(fs.readFileSync(opts.mapFile, 'utf8')); }
    catch (e) { fail('cannot read mapping ' + opts.mapFile + ': ' + e.message); }
    map = map.map || map;
    const r = H.restore(text, map);
    process.stdout.write(r.text);
    if (!r.text.endsWith('\n')) process.stdout.write('\n');
    process.stderr.write('hushpaste: restored ' + r.count + ' value' + (r.count === 1 ? '' : 's') +
      (r.unmatched.length ? '; unknown placeholders left alone: ' + r.unmatched.join(', ') : '') + '\n');
    return;
  }

  const r = H.mask(text, { custom: opts.custom, disabled: opts.disabled });
  if (opts.list) {
    process.stdout.write(JSON.stringify(r.findings.map(f => ({ type: f.type, value: f.value, placeholder: f.placeholder })), null, 2) + '\n');
  } else {
    process.stdout.write(r.text);
    if (r.text && !r.text.endsWith('\n')) process.stdout.write('\n');
  }
  if (opts.mapOut) {
    try { fs.writeFileSync(opts.mapOut, JSON.stringify({ app: 'hushpaste', version: H.version, map: r.map }, null, 2) + '\n'); }
    catch (e) { fail('cannot write mapping ' + opts.mapOut + ': ' + e.message); }
  }
  const n = Object.keys(r.map).length;
  process.stderr.write('hushpaste: masked ' + r.findings.length + ' item' + (r.findings.length === 1 ? '' : 's') +
    ' (' + n + ' unique)' + (opts.mapOut ? ', mapping saved to ' + opts.mapOut : ', mapping NOT saved — restore will be impossible') + '\n');
}

main(process.argv.slice(2));
