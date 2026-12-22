import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanText, scanSite, scanRepo, mask } from '../keyleak.mjs';

// Fake keys, built at run time so scanners don't flag this file.
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (role) => `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ iss: 'supabase', role })}.${'x'.repeat(43)}`;
const secret = ['sb', 'secret', 'a1B2'.repeat(8)].join('_');
const stripe = ['sk', 'live', 'Z9y8'.repeat(8)].join('_');

test('tells a service_role token from an anon token', () => {
  assert.deepEqual(scanText(jwt('service_role'), 'a').map((f) => [f.id, f.level]), [['supabase-service-role', 'secret']]);
  assert.deepEqual(scanText(jwt('anon'), 'a').map((f) => [f.id, f.level]), [['supabase-anon', 'public']]);
  assert.equal(scanText(jwt('authenticated'), 'a').length, 0);
});

test('masks keys', () => {
  assert.ok(!mask(secret).includes(secret.slice(20)));
});

test('follows chunks from the page and finds a key in a lazy one', async () => {
  const files = {
    '/': ['text/html', '<script type="module" src="/assets/index-1.js"></script>'],
    '/assets/index-1.js': ['text/javascript', `const k="${jwt('anon')}";import("./admin-2.js")`],
    '/assets/admin-2.js': ['text/javascript', `const s="${secret}"`],
  };
  const srv = http.createServer((q, r) => { const f = files[q.url]; if (!f) { r.writeHead(404); return r.end(); } r.writeHead(200, { 'content-type': f[0] }); r.end(f[1]); });
  await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));
  try {
    const r = await scanSite(`http://127.0.0.1:${srv.address().port}/`, { delay: 0 });
    assert.equal(r.files, 3);
    assert.deepEqual(r.findings.map((f) => f.id), ['supabase-secret', 'supabase-anon']);
  } finally { srv.close(); }
});

test('finds a key that was deleted in a later commit', () => {
  const dir = mkdtempSync(join(tmpdir(), 'keyleak-'));
  const git = (...a) => execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@example.com', ...a], { stdio: 'ignore' });
  git('init');
  writeFileSync(join(dir, 'pay.js'), `const k = "${stripe}"\n`); git('add', '.'); git('commit', '-m', 'one');
  writeFileSync(join(dir, 'pay.js'), 'const k = process.env.STRIPE_KEY\n'); git('add', '.'); git('commit', '-m', 'two');
  const r = scanRepo(dir);
  assert.equal(r.commits, 2);
  assert.deepEqual(r.findings.map((f) => f.id), ['stripe-live']);
  assert.match(r.findings[0].where[0], /^pay\.js/);
});

test('runs through a symlink, the way npx starts it', () => {
  const link = join(mkdtempSync(join(tmpdir(), 'keyleak-')), 'keyleak');
  symlinkSync(new URL('../keyleak.mjs', import.meta.url).pathname, link);
  let out = '';
  try { execFileSync(process.execPath, [link], { encoding: 'utf8' }); } catch (e) { out = e.stdout; }
  assert.match(out, /^usage:/);
});
