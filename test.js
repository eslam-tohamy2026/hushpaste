const H = require('./hushpaste.js');
const assert = require('assert');
let n = 0;
function t(name, fn) { fn(); n++; console.log('ok', name); }
const types = (s, o) => H.detect(s, o).map(f => f.type + ':' + f.value);

t('email', () => assert.deepStrictEqual(types('mail bob@acme.io now'), ['EMAIL:bob@acme.io']));
t('same value same placeholder', () => {
  const r = H.mask('a@x.com b@x.com a@x.com');
  assert.strictEqual(r.text, '[EMAIL_1] [EMAIL_2] [EMAIL_1]');
});
t('github token', () => assert.strictEqual(H.detect('t ghp_' + 'a'.repeat(36))[0].type, 'GITHUB_TOKEN'));
t('aws', () => assert.strictEqual(H.detect('AKIAIOSFODNN7EXAMPLE')[0].type, 'AWS_KEY'));
t('openai style', () => assert.strictEqual(H.detect('sk-proj-' + 'Ab1_'.repeat(8))[0].type, 'API_KEY'));
t('jwt', () => assert.strictEqual(H.detect('eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk')[0].type, 'JWT'));
t('card luhn valid', () => assert.strictEqual(H.detect('card 4242 4242 4242 4242')[0].type, 'CARD'));
t('card luhn invalid ignored', () => assert.deepStrictEqual(types('id 1234 5678 9012 3456'), []));
t('ip valid', () => assert.deepStrictEqual(types('host 192.168.1.20 up'), ['IP:192.168.1.20']));
t('ip invalid/version ignored', () => assert.deepStrictEqual(types('v 999.1.1.1'), []));
t('phone', () => assert.strictEqual(H.detect('call +20 100 123 4567')[0].type, 'PHONE'));
t('date not phone', () => assert.deepStrictEqual(types('on 2026-11-26'), []));
t('secret assignment masks value only', () => {
  const r = H.mask('DB_PASSWORD=hunter2hunter2\nname=x');
  assert.strictEqual(r.text, 'DB_PASSWORD=[SECRET_1]\nname=x');
});
t('bearer header', () => {
  const r = H.mask('Authorization: Bearer abcDEF123456xyz');
  assert.ok(!r.text.includes('abcDEF123456xyz'), r.text);
});
t('url credentials', () => assert.strictEqual(H.detect('postgres://admin:pw123@db.local/app')[0].type, 'URL_CREDENTIALS'));
t('private key block', () => {
  const k = '-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----';
  assert.strictEqual(H.mask('x\n' + k + '\ny').text, 'x\n[PRIVATE_KEY_1]\ny');
});
t('custom words case-insensitive', () => {
  const r = H.mask('Acme Corp and acme corp', { custom: ['acme corp'] });
  assert.strictEqual(r.text, '[CUSTOM_1] and [CUSTOM_1]');
});
t('custom word inside an email does not split it', () => {
  const r = H.mask('sara.m@example.com and Sara', { custom: ['Sara'] });
  assert.strictEqual(r.text, '[EMAIL_1] and [CUSTOM_1]');
});
t('disabled type', () => assert.deepStrictEqual(types('a@b.co', { disabled: { EMAIL: true } }), []));
t('round trip', () => {
  const src = 'Hi bob@acme.io, key AKIAIOSFODNN7EXAMPLE, ip 10.0.0.5';
  const m = H.mask(src);
  const ai = 'Rotate [AWS_KEY_1] and email [EMAIL_1] about [IP_1]. [UNKNOWN_9] stays.';
  const r = H.restore(ai, m.map);
  assert.strictEqual(r.text, 'Rotate AKIAIOSFODNN7EXAMPLE and email bob@acme.io about 10.0.0.5. [UNKNOWN_9] stays.');
  assert.strictEqual(r.count, 3);
});
t('restore tolerates lowercase', () => assert.strictEqual(H.restore('[email_1]', { '[EMAIL_1]': 'a@b.co' }).text, 'a@b.co'));
t('idempotent on placeholders', () => assert.strictEqual(H.mask('[EMAIL_1] ok').text, '[EMAIL_1] ok'));
t('clean text untouched', () => { const s = 'Just a normal sentence, with 3 items.'; assert.strictEqual(H.mask(s).text, s); });
t('function call is not a secret', () => assert.deepStrictEqual(types('const token = getToken()'), []));
t('typescript type is not a secret', () => assert.deepStrictEqual(types('interface C { password: string; }'), []));
t('real secret still caught next to code', () => assert.strictEqual(H.detect('password = "x9Qm4vB2kL"')[0].type, 'SECRET'));
t('email inside a file path is not an email', () => assert.deepStrictEqual(types('![logo](assets/logo@2x.png)'), []));
t('plain email still caught', () => assert.deepStrictEqual(types('write to sara.m@example.com please'), ['EMAIL:sara.m@example.com']));
t('gitlab token', () => assert.strictEqual(H.detect('glpat-' + 'xY7abC12dEfGh34JkLmN')[0].type, 'API_KEY'));
t('stripe webhook secret', () => assert.strictEqual(H.detect('whsec_' + 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4')[0].type, 'API_KEY'));
t('telegram bot token', () => assert.strictEqual(H.detect('bot ' + '110201543:' + 'AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw here')[0].type, 'API_KEY'));
t('google oauth token', () => assert.strictEqual(H.detect('ya29.' + 'a0AfB_byC'.repeat(6))[0].type, 'API_KEY'));
t('slack app token', () => assert.strictEqual(H.detect('xapp-1-' + 'A01B2C3D4E5-1234567890123-abcdefabcdef')[0].type, 'API_KEY'));

// ---- v2.0.0 ----
t('version exported', () => assert.strictEqual(H.version, '2.0.0'));
t('ssn', () => assert.strictEqual(H.detect('my ssn is 078-05-1120')[0].type, 'SSN'));
t('ssn invalid area ignored', () => assert.deepStrictEqual(types('ssn 900-80-1234'), []));
t('ssn zeros ignored', () => assert.deepStrictEqual(types('ssn 000-12-3456'), []));
t('uuid', () => assert.strictEqual(H.detect('id 550e8400-e29b-41d4-a716-446655440000')[0].type, 'UUID'));
t('uuid is not split into mac', () => assert.deepStrictEqual(types('id 550e8400-e29b-41d4-a716-446655440000'), ['UUID:550e8400-e29b-41d4-a716-446655440000']));
t('ipv6 full', () => assert.strictEqual(H.detect('host 2001:0db8:85a3:0000:0000:8a2e:0370:7334')[0].type, 'IPV6'));
t('ipv6 compressed', () => assert.strictEqual(H.detect('host 2001:db8:85a3::8a2e:370:7334')[0].type, 'IPV6'));
t('ipv6 loopback', () => assert.strictEqual(H.detect('loopback ::1 ok')[0].type, 'IPV6'));
t('time is not ipv6', () => assert.deepStrictEqual(types('at 09:14:02 call me'), []));
t('bare colons are not ipv6', () => assert.deepStrictEqual(types('note :: here'), []));
t('mac colon', () => assert.strictEqual(H.detect('mac 00:1A:2B:3C:4D:5E')[0].type, 'MAC'));
t('mac dash', () => assert.strictEqual(H.detect('mac 00-1A-2B-3C-4D-5E')[0].type, 'MAC'));
t('slack webhook', () => assert.strictEqual(H.detect('https://hooks.slack.com/services/' + 'T00000000/B00000000/' + 'X'.repeat(24))[0].type, 'WEBHOOK'));
t('discord webhook', () => assert.strictEqual(H.detect('https://discord.com/api/webhooks/' + '123456789012345678/abcdefghijklmnopqrstuvwxyz0123456789ABCD')[0].type, 'WEBHOOK'));
t('basic auth masks token only', () => {
  const r = H.mask('Authorization: Basic YWRtaW46UzNjcjN0UGFzczEyMw==');
  assert.strictEqual(r.text, 'Authorization: Basic [BASIC_AUTH_1]');
  assert.strictEqual(r.map['[BASIC_AUTH_1]'], 'YWRtaW46UzNjcjN0UGFzczEyMw==');
});
t('pgp private key block', () => {
  const k = '-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc\n-----END PGP PRIVATE KEY BLOCK-----';
  assert.strictEqual(H.mask('x\n' + k + '\ny').text, 'x\n[PRIVATE_KEY_1]\ny');
});
t('unterminated key does not swallow the log', () => {
  const r = H.mask('-----BEGIN RSA PRIVATE KEY-----\nMIIabc\nMIIdef\n\nrest of the log stays');
  assert.strictEqual(r.text, '[PRIVATE_KEY_1]\n\nrest of the log stays');
});
t('aws abia prefix', () => assert.strictEqual(H.detect('ABIAIOSFODNN7EXAMPLE')[0].type, 'AWS_KEY'));
t('hugging face token', () => assert.strictEqual(H.detect('hf_' + 'a'.repeat(34))[0].type, 'API_KEY'));
t('groq key', () => assert.strictEqual(H.detect('gsk_' + 'a'.repeat(40))[0].type, 'API_KEY'));
t('digitalocean token', () => assert.strictEqual(H.detect('dop_v1_' + 'a'.repeat(64))[0].type, 'API_KEY'));
t('shopify token', () => assert.strictEqual(H.detect('shpat_' + 'a'.repeat(32))[0].type, 'API_KEY'));
t('secret with is', () => {
  const r = H.mask('The password is hunter2hunter. Please help.');
  assert.strictEqual(r.text, 'The password is [SECRET_1]. Please help.');
  assert.strictEqual(r.map['[SECRET_1]'], 'hunter2hunter');
});
t('password is required is not a secret', () => assert.deepStrictEqual(types('The password is required for login.'), []));
t('secret keeps trailing bang', () => {
  const r = H.mask('password: Summer2026! done');
  assert.strictEqual(r.map['[SECRET_1]'], 'Summer2026!');
});
t('secret inside parens keeps the paren', () => {
  const r = H.mask('login(password="abc123def")');
  assert.strictEqual(r.text, 'login(password="[SECRET_1]")');
  assert.strictEqual(r.map['[SECRET_1]'], 'abc123def');
});
t('version number is not an ip', () => assert.deepStrictEqual(types('Version 1.2.3.4 released'), []));
t('longer dotted run is not an ip', () => assert.deepStrictEqual(types('build 1.2.3.4.5'), []));
t('real ip still caught', () => assert.strictEqual(H.detect('host 10.0.0.5 up')[0].type, 'IP'));
t('jwt with plain payload', () => assert.strictEqual(H.detect('eyJhbGciOiJIUzI1NiJ9.c3ViOjEyMw.abcDEF123456')[0].type, 'JWT'));
t('iban with bad check digits rejected', () => assert.deepStrictEqual(types('IBAN ZZ99 AAAA 1111 2222 3333 44'), []));
t('iban gb and de still pass mod-97', () => {
  assert.strictEqual(H.detect('IBAN GB29 NWBK 6016 1331 9268 19')[0].type, 'IBAN');
  assert.strictEqual(H.detect('IBAN DE89 3704 0044 0532 0130 00')[0].type, 'IBAN');
});
t('placeholder already in text is not reused', () => {
  const r = H.mask('note [EMAIL_1] then mail bob@acme.io');
  assert.strictEqual(r.text, 'note [EMAIL_1] then mail [EMAIL_2]');
  assert.strictEqual(H.restore(r.text, r.map).text, 'note [EMAIL_1] then mail bob@acme.io');
});
t('restore tolerates markdown escapes', () => assert.strictEqual(H.restore('mail \\[EMAIL_1\\]', { '[EMAIL_1]': 'a@b.co' }).text, 'mail a@b.co'));
t('restore tolerates spaces', () => assert.strictEqual(H.restore('mail [EMAIL 1]', { '[EMAIL_1]': 'a@b.co' }).text, 'mail a@b.co'));
t('restore reports unmatched placeholders', () => {
  const r = H.restore('mail [EMAIL_1] and [PHONE_2]', { '[EMAIL_1]': 'a@b.co' });
  assert.strictEqual(r.text, 'mail a@b.co and [PHONE_2]');
  assert.deepStrictEqual(r.unmatched, ['[PHONE_2]']);
  assert.strictEqual(r.count, 1);
});
t('custom word does not match inside another word', () => {
  const r = H.mask('Sarasota is nice, Sara is here', { custom: ['Sara'] });
  assert.strictEqual(r.text, 'Sarasota is nice, [CUSTOM_1] is here');
});
t('custom word with symbols does not eat the next version', () => {
  const r = H.mask('I love C++ and C++20.', { custom: ['C++'] });
  assert.strictEqual(r.text, 'I love [CUSTOM_1] and C++20.');
});
t('internal hostname fully masked', () => {
  assert.strictEqual(H.mask('connect to db.internal.acme.io:5432').text, 'connect to [INTERNAL_HOST_1]:5432');
});
t('public hostnames untouched', () => {
  const s = 'see github.com and example.com';
  assert.strictEqual(H.mask(s).text, s);
});
t('uk postcode', () => assert.strictEqual(H.detect('lives at SW1A 1AA London')[0].type, 'UK_POSTCODE'));
t('high-entropy bare token caught', () => assert.strictEqual(H.detect('token abcDEF1234567890xyzABCDEF1234567890xyz')[0].type, 'ENTROPY'));
t('random 40-char token caught', () => assert.strictEqual(H.detect('key Xk9mQ2vL8nR4tY7wP3sD6fG1hJ0aZ5cB4e')[0].type, 'ENTROPY'));
t('git sha is not an entropy hit', () => assert.deepStrictEqual(types('commit 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'), []));
t('long camelCase identifier is not an entropy hit', () => assert.deepStrictEqual(types('const myVeryLongVariableName1234567890 = 1;'), []));
t('order number passing luhn is not a card', () => assert.deepStrictEqual(types('order 4111111111111111 confirmed'), []));
t('real card still caught', () => assert.strictEqual(H.detect('card 4111111111111111 confirmed')[0].type, 'CARD'));
t('retina image suffix is not an email', () => assert.deepStrictEqual(types('img logo@2x.png here'), []));
t('cli mask + restore round trip', () => {
  const { execFileSync } = require('child_process');
  const fs = require('fs'), os = require('os'), path = require('path');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hushpaste-'));
  const mapFile = path.join(dir, 'map.json');
  const masked = execFileSync('node', ['cli.js', '--map-out', mapFile], { cwd: __dirname, input: 'Hi bob@acme.io, key AKIAIOSFODNN7EXAMPLE\n', encoding: 'utf8' });
  assert.strictEqual(masked, 'Hi [EMAIL_1], key [AWS_KEY_1]\n');
  const restored = execFileSync('node', ['cli.js', '--restore', '--map', mapFile], { cwd: __dirname, input: 'Email [EMAIL_1] about [AWS_KEY_1].\n', encoding: 'utf8' });
  assert.strictEqual(restored, 'Email bob@acme.io about AKIAIOSFODNN7EXAMPLE.\n');
  fs.rmSync(dir, { recursive: true, force: true });
});
t('cli --list prints findings as json', () => {
  const { execFileSync } = require('child_process');
  const out = execFileSync('node', ['cli.js', '--list'], { cwd: __dirname, input: 'call +20 100 123 4567\n', encoding: 'utf8' });
  assert.strictEqual(JSON.parse(out)[0].type, 'PHONE');
});
console.log(n + '/' + n + ' passed');
