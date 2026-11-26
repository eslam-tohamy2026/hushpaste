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
console.log(n + '/' + n + ' passed');
