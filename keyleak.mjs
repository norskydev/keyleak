#!/usr/bin/env node
// keyleak: find secret keys that shipped to the browser, or that sit in a Git repo and its history.
// No dependencies. Reads only: it never calls an API with a key it finds.
import { execFileSync } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const RULES = [
  { id: 'supabase-secret', level: 'secret', re: /\bsb_secret_[A-Za-z0-9_-]{20,}/g, note: 'Supabase secret key. Skips Row Level Security. Rotate it.' },
  { id: 'stripe-live', level: 'secret', re: /\b[sr]k_live_[A-Za-z0-9]{20,}/g, note: 'Stripe live secret or restricted key. Roll it in the Stripe dashboard.' },
  { id: 'stripe-webhook', level: 'secret', re: /\bwhsec_[A-Za-z0-9+/=]{24,}/g, note: 'Webhook signing secret. Anyone holding it can fake events.' },
  { id: 'openai', level: 'secret', re: /\bsk-(?:proj-|svcacct-)[A-Za-z0-9_-]{30,}/g, note: 'OpenAI API key. Revoke it and set a spending limit.' },
  { id: 'aws-access-key', level: 'secret', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, note: 'AWS access key id. Look for the secret half nearby and deactivate the pair.' },
  { id: 'github-token', level: 'secret', re: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})/g, note: 'GitHub token. Revoke it.' },
  { id: 'resend', level: 'secret', re: /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}/g, note: 'Resend API key. Lets someone send email as you.' },
  { id: 'private-key', level: 'secret', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, note: 'Private key block.' },
  { id: 'supabase-publishable', level: 'public', re: /\bsb_publishable_[A-Za-z0-9_-]{20,}/g, note: 'Supabase publishable key. Meant to be public. Your RLS policies are what protect the data.' },
];
const JWT = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;

// Show enough to recognise a key, never enough to use it.
export const mask = (s) => (s.startsWith('-----') ? s : `${s.slice(0, Math.min(14, Math.floor(s.length / 3)))}...(${s.length} chars)`);

function jwtFinding(token) {
  let p;
  try { p = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8')); } catch { return null; }
  if (p.role === 'service_role') return { id: 'supabase-service-role', level: 'secret', note: 'Supabase service_role key. Skips Row Level Security. Move to the new keys, then deactivate the legacy pair.' };
  if (p.role === 'anon') return { id: 'supabase-anon', level: 'public', note: 'Supabase anon key. Meant to be public. Your RLS policies are what protect the data.' };
  return null;
}

export function scanText(text, where) {
  const out = [];
  for (const r of RULES) for (const m of text.matchAll(r.re)) out.push({ id: r.id, level: r.level, note: r.note, match: m[0], where });
  for (const m of text.matchAll(JWT)) { const f = jwtFinding(m[0]); if (f) out.push({ ...f, match: m[0], where }); }
  return out;
}

// One line per key, with every place it was seen.
export function dedupe(findings) {
  const by = new Map();
  for (const f of findings) {
    const k = f.id + f.match;
    if (!by.has(k)) by.set(k, { ...f, where: new Set() });
    by.get(k).where.add(f.where);
  }
  return [...by.values()].map((f) => ({ ...f, where: [...f.where] })).sort((a, b) => (a.level === b.level ? 0 : a.level === 'secret' ? -1 : 1));
}

export function assetUrls(text, base, origin) {
  const urls = new Set();
  const add = (u) => { try { const x = new URL(u, base); x.hash = ''; if (x.origin === origin) urls.add(x.href); } catch { /* not a URL */ } };
  for (const m of text.matchAll(/(?:src|href)=["']([^"']+\.m?js(?:\?[^"']*)?)["']/g)) add(m[1]);
  for (const m of text.matchAll(/["'`]((?:\.{0,2}\/)?[\w@./-]+\.m?js)["'`]/g)) add(m[1].startsWith('.') || m[1].startsWith('/') ? m[1] : `/${m[1]}`);
  return urls;
}

export async function scanSite(start, { max = 150, delay = 50 } = {}) {
  const first = await fetch(start, { signal: AbortSignal.timeout(20000) });
  if (!first.ok) throw new Error(`${start} answered ${first.status}`);
  const origin = new URL(first.url).origin;
  const html = await first.text();
  const findings = scanText(html, first.url);
  const queue = [...assetUrls(html, first.url, origin)];
  const seen = new Set(queue);
  let files = 1;
  while (queue.length && files < max) {
    const url = queue.shift();
    let text;
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(20000) });
      if (!r.ok || !/javascript|ecmascript/.test(r.headers.get('content-type') || '')) continue;
      text = await r.text();
    } catch { continue; }
    files += 1;
    findings.push(...scanText(text, url));
    for (const u of assetUrls(text, url, origin)) if (!seen.has(u)) { seen.add(u); queue.push(u); }
    await new Promise((ok) => setTimeout(ok, delay));
  }
  return { files, truncated: queue.length > 0, findings: dedupe(findings) };
}

export function scanRepo(dir) {
  const git = (...a) => execFileSync('git', ['-C', dir, ...a], { encoding: 'utf8', maxBuffer: 1 << 30, stdio: ['ignore', 'pipe', 'ignore'] });
  // Every line ever added, on every branch, with the commit and file it came from.
  const log = git('log', '--all', '-p', '--unified=0', '--no-color', '--no-ext-diff', '--no-textconv', '--format=commit %h %ad', '--date=short');
  const findings = [];
  let commit = '', file = '', commits = 0;
  for (const line of log.split('\n')) {
    if (line.startsWith('commit ')) { commit = line.slice(7); commits += 1; }
    else if (line.startsWith('+++ ')) file = line.slice(4).replace(/^b\//, '');
    else if (line.startsWith('+')) findings.push(...scanText(line.slice(1), `${file} (${commit})`));
  }
  return { commits, findings: dedupe(findings) };
}

function print(findings) {
  for (const f of findings) {
    console.log(`\n${f.level === 'secret' ? 'SECRET' : 'ok, public'}  ${f.id}  ${mask(f.match)}`);
    console.log(`  ${f.note}`);
    for (const w of f.where.slice(0, 5)) console.log(`  - ${w}`);
    if (f.where.length > 5) console.log(`  - and ${f.where.length - 5} more`);
  }
  const n = findings.filter((f) => f.level === 'secret').length;
  console.log(n ? `\n${n} secret key${n > 1 ? 's' : ''} found. Deleting the line is not enough: rotate each one.` : '\nNo secret keys found by these rules. That is not a full security review.');
  return n;
}

async function main() {
  const [cmd, target, ...rest] = process.argv.slice(2);
  const json = rest.includes('--json');
  if (!['site', 'repo'].includes(cmd) || !target) {
    console.log('usage:\n  keyleak site https://your-app.com [--json]\n  keyleak repo ./your-repo [--json]\n\nOnly scan apps you own or have permission to test.');
    process.exit(2);
  }
  const r = cmd === 'site' ? await scanSite(target) : scanRepo(target);
  if (json) {
    console.log(JSON.stringify({ ...r, findings: r.findings.map((f) => ({ ...f, match: mask(f.match) })) }, null, 2));
    process.exit(r.findings.some((f) => f.level === 'secret') ? 1 : 0);
  }
  console.log(cmd === 'site' ? `Read ${r.files} files from ${target}${r.truncated ? ' (stopped at the file limit)' : ''}` : `Read ${r.commits} commits in ${target}`);
  process.exit(print(r.findings) ? 1 : 0);
}

// realpath: npx runs this file through a symlink.
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) main().catch((e) => { console.error(`keyleak: ${e.message}`); process.exit(2); });
