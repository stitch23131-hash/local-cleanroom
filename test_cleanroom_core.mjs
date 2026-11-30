import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const require = createRequire(import.meta.url);
const { sanitizeText, restoreText } = require('./cleanroom_core.js');

test('masks PII and deduplicates rows', () => {
  const raw = [
    '1,alice@example.com,0912-345-678,4532-1122-3344-5566,sk-1234567890abcdef1234',
    '1,alice@example.com,0912-345-678,4532-1122-3344-5566,sk-1234567890abcdef1234',
    '   ',
    '2,safe row',
  ].join('\n');

  const { out, stats } = sanitizeText(raw);
  assert.equal(stats.rows, 2);
  assert.equal(stats.deduped, 1);
  assert.equal(stats.emails, 1);
  assert.equal(stats.phones, 1);
  assert.equal(stats.cards, 1);
  assert.equal(stats.secrets, 1);
  assert.ok(!out.includes('alice@example.com'));
  assert.ok(out.includes('[REDACTED_EMAIL]'));
  assert.ok(out.includes('[REDACTED_KEY]'));
});

test('consistent pseudonymization preserves entity links across rows', () => {
  const raw = [
    '2026-11-29 10:00 alice@example.com 203.0.113.10 login',
    '2026-11-29 10:01 bob@example.com 203.0.113.20 login',
    '2026-11-29 10:02 alice@example.com 203.0.113.10 purchase',
  ].join('\n');

  const { out, stats } = sanitizeText(raw, { consistent: true });
  assert.equal(stats.emails, 3);
  assert.equal(stats.ips, 3);
  const lines = out.trim().split('\n');
  assert.ok(lines[0].includes('[EMAIL_1]') && lines[0].includes('[IP_1]'));
  assert.ok(lines[1].includes('[EMAIL_2]') && lines[1].includes('[IP_2]'));
  assert.ok(lines[2].includes('[EMAIL_1]') && lines[2].includes('[IP_1]'));
  assert.ok(lines[0].includes('2026-11-29'));
});

test('avoids false positives on timestamps and semantic versions', () => {
  const raw =
    'ts=1732891234567 sec=1732891234 version=v1.2.3.4 card=4242424242424242 ' +
    'ip=192.168.1.55 tw_id=A123456789 ssn=123-45-6789 mobile=0912345678\n';

  const { out, stats } = sanitizeText(raw);
  assert.ok(out.includes('ts=1732891234567'));
  assert.ok(out.includes('sec=1732891234'));
  assert.ok(out.includes('version=v1.2.3.4'));
  assert.equal(stats.cards, 1);
  assert.equal(stats.ips, 1);
  assert.equal(stats.ids, 2);
  assert.equal(stats.phones, 1);
});

test('masks JWT, Bearer, URL query secrets, PEM keys, and custom terms', () => {
  const raw = [
    'Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456',
    'jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
    'https://api.example.com/v1/data?api_key=mySecretVal999&page=1',
    'Client=ProjectOrion',
    '-----BEGIN RSA PRIVATE KEY-----',
    'MIIEowIBAAKCAQEAtest',
    '-----END RSA PRIVATE KEY-----',
  ].join('\n');

  const { out, stats } = sanitizeText(raw, { customTerms: ['ProjectOrion'] });
  assert.equal(stats.secrets, 4);
  assert.equal(stats.custom, 1);
  assert.ok(out.includes('Authorization: Bearer [REDACTED_KEY]'));
  assert.ok(out.includes('api_key=[REDACTED_SECRET]&page=1'));
  assert.ok(out.includes('Client=[REDACTED_CUSTOM]'));
  assert.ok(out.includes('[REDACTED_PRIVATE_KEY]'));
});

test('masks DB URIs, .env secrets, and restores consistent pseudonyms locally', () => {
  const raw = [
    'DATABASE_URL=postgres://app_user:Sup3rS3cretPass@10.0.1.5:5432/prod_db',
    'STRIPE_WEBHOOK_SECRET=whsec_1234567890abcdef1234',
    'APP_PASSWORD="quotedSecretValue"',
    'user=alice@example.com',
  ].join('\n');

  const { out, stats, reverseMap } = sanitizeText(raw, { consistent: true });
  assert.equal(stats.secrets, 3);
  assert.equal(stats.emails, 1);
  assert.ok(!out.includes('Sup3rS3cretPass'));
  assert.ok(!out.includes('whsec_1234567890abcdef1234'));
  assert.ok(!out.includes('quotedSecretValue'));
  assert.ok(out.includes('postgres://app_user:[SECRET_1]@'));
  assert.ok(out.includes('STRIPE_WEBHOOK_SECRET=[KEY_1]'));
  assert.ok(out.includes('APP_PASSWORD="[SECRET_2]"'));

  const restored = restoreText('Check [EMAIL_1] with [KEY_1] and [SECRET_1].', reverseMap);
  assert.equal(
    restored,
    'Check alice@example.com with whsec_1234567890abcdef1234 and Sup3rS3cretPass.'
  );
});

test('masks IPv6, HTTP auth headers, and HTTPS auth URIs without false positives', () => {
  const raw = [
    'time=10:20:30 mac=00:11:22:33:44:55 ipv6=2001:db8::42 full=2001:0db8:85a3:0000:0000:8a2e:0370:7334',
    'git=https://oauth2:glpat-1234567890abcdefghij@gitlab.com/org/repo.git',
    'Cookie: session_id=secretCookie999',
    'Authorization: Basic dXNlcjpwYXNz',
    'X-Api-Key: customHeaderSecret123',
  ].join('\n');

  const { out, stats } = sanitizeText(raw, { consistent: true });
  assert.ok(out.includes('time=10:20:30'));
  assert.ok(out.includes('mac=00:11:22:33:44:55'));
  assert.equal(stats.ips, 2);
  assert.ok(stats.secrets >= 4);
  assert.ok(!out.includes('2001:db8::42'));
  assert.ok(!out.includes('secretCookie999'));
  assert.ok(!out.includes('dXNlcjpwYXNz'));
  assert.ok(!out.includes('customHeaderSecret123'));
  assert.ok(!out.includes('glpat-1234567890abcdefghij'));
});
