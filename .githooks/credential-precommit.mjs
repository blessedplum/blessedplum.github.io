#!/usr/bin/env node
// Pre-commit guard: block the commit if a newly-staged line looks like a secret.
//
// CANONICAL SHARED COPY — this file is byte-identical across all seven repos:
// the projects/ root repo plus archangelharnessgroup, launch-ops-pack,
// oanda_bot, skill-foundry, soulkey, and venture. Do not edit a single repo's
// copy; edit one, re-deploy to all seven, then re-run tools/verify-guards.sh,
// which fails if the copies diverge.
//
// Run `node .githooks/credential-precommit.mjs --selftest` to check the
// detection corpus without staging anything.
//
// History: consolidated 2026-07-19 from three divergent implementations. The
// previous generic pattern required N consecutive characters from a restricted
// class after the quote, so a special character early in the value terminated
// the match — it flagged weak passwords and missed strong ones. See SCANNER_VERSION.

const SCANNER_VERSION = '2026-07-19.2'

// --- High-confidence patterns. These are structural; no allowlist applies. ---
const STRONG_PATTERNS = [
  { name: 'Anthropic key', re: /sk-ant-[A-Za-z0-9\-_]{16,}/ },
  { name: 'OpenAI-style key', re: /sk-[A-Za-z0-9]{20,}/ },
  { name: 'GitHub token', re: /gh[pousr]_[A-Za-z0-9]{20,}/ },
  { name: 'AWS access key', re: /AKIA[0-9A-Z]{16}/ },
  { name: 'JWT (Supabase/etc.)', re: /eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]+/ },
  { name: 'private key block', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
]

// --- Generic assignment. Requires a QUOTED literal. ---
// Requiring quotes fixes both prior failure modes at once: a quoted literal is
// what a hardcoded secret actually looks like, and a bare identifier
// (`password: TEST_PASSWORD`) is a reference, not a secret, so it no longer
// fires. `[^"'\n]{8,}` accepts any contents — special characters included.
const GENERIC_PATTERN = {
  name: 'generic key/secret/token',
  re: /(?:api[_-]?key|secret|token|password|passwd|authorization|bearer)\s*[:=]\s*["']([^"'\n]{8,})["']/i,
}

// --- Benign values. Applied ONLY to the generic pattern's captured value, ---
// --- never to the whole line and never to the structural patterns. ---
const BENIGN = /^(?:process\.env|import\.meta\.env|os\.environ|getenv)\b|^your[_-]|[_-]here$|^changeme$|^placeholder$|^x{3,}$|^<[^>]*>$/i

const SKIP_PATHS = /^(?:\.claude\/|\.githooks\/|tools\/verify-guards\.sh$)|\.env\.example$|\.(?:png|jpe?g|gif|ico|pdf|woff2?)$/

/** Scan one line. Returns a finding or null. */
export function scanLine(line) {
  for (const p of STRONG_PATTERNS) {
    if (p.re.test(line)) return { kind: p.name }
  }
  const m = GENERIC_PATTERN.re.exec(line)
  if (m && !BENIGN.test(m[1].trim())) return { kind: GENERIC_PATTERN.name }
  return null
}

// ---------------------------------------------------------------------------
// Self-test corpus. Travels with the scanner so behavioural drift is detectable
// independently of file hashing. `expect` is whether the line SHOULD be flagged.
// ---------------------------------------------------------------------------
// NOTE: the first case reproduces the *shape* of the real credential found on
// 2026-07-19 (seven word characters, then a special character, which is what
// terminated the old pattern's match) using a fixture value. The real value is
// deliberately not reproduced here — this file is committed to every repo, and
// embedding a live credential in seven copies to test a secret scanner would be
// self-defeating.
const CORPUS = [
  // The five strings from the 2026-07-19 verification.
  { s: `const TEST_PASSWORD = 'Fixture!Pass2026'`, expect: true,  note: 'real-credential shape (was MISSED)' },
  { s: `password = 'hunter2hunter2'`,              expect: true,  note: 'weak, no special chars' },
  { s: `password = 'P@ssw0rd123!'`,                expect: true,  note: 'strong (was MISSED)' },
  { s: `      password: TEST_PASSWORD,`,           expect: false, note: 'reference, e2e line 167 (was FALSE POSITIVE)' },
  { s: `    password: TEST_PASSWORD,`,             expect: false, note: 'reference, e2e line 204 (was FALSE POSITIVE)' },
  // Structural patterns.
  { s: `key = "sk-ant-api03-AAAABBBBCCCCDDDDEEEE"`, expect: true, note: 'Anthropic key' },
  { s: `TOKEN = "ghp_AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHH"`, expect: true, note: 'GitHub PAT' },
  { s: `aws = "AKIAIOSFODNN7EXAMPLE"`,             expect: true,  note: 'AWS access key' },
  { s: `ANON = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0"`, expect: true, note: 'JWT / Supabase key' },
  { s: `-----BEGIN RSA PRIVATE KEY-----`,          expect: true,  note: 'PEM header' },
  // Benign shapes.
  { s: `const password = process.env.E2E_PASSWORD`, expect: false, note: 'env reference, unquoted' },
  { s: `password: 'your_password_here'`,            expect: false, note: 'placeholder' },
  { s: `api_key: 'changeme'`,                       expect: false, note: 'placeholder (too short anyway)' },
  { s: `secret: '<your-secret-here>'`,              expect: false, note: 'angle-bracket placeholder' },
  { s: `password: 'xxxxxxxxxx'`,                    expect: false, note: 'xxx filler' },
  { s: `token = "abc"`,                             expect: false, note: 'under 8 chars' },
  { s: `// set the password in the dashboard`,      expect: false, note: 'prose, no assignment' },
]

function selftest() {
  let failed = 0
  const rows = CORPUS.map(({ s, expect, note }) => {
    const got = scanLine(s) !== null
    const ok = got === expect
    if (!ok) failed++
    return { ok, got, expect, note, s }
  })
  const W = 78
  process.stdout.write(`\ncredential-precommit selftest — version ${SCANNER_VERSION}\n`)
  process.stdout.write('─'.repeat(W) + '\n')
  for (const r of rows) {
    const verdict = r.got ? 'FLAG' : 'pass'
    process.stdout.write(
      `${r.ok ? ' ok ' : 'FAIL'} | ${verdict} | ${r.s.trim().slice(0, 44).padEnd(44)} | ${r.note}\n`
    )
  }
  process.stdout.write('─'.repeat(W) + '\n')
  process.stdout.write(
    failed === 0
      ? `All ${rows.length} corpus cases behave as expected.\n\n`
      : `${failed}/${rows.length} FAILED — scanner behaviour has drifted.\n\n`
  )
  return failed === 0 ? 0 : 1
}

async function precommit() {
  const { execSync } = await import('node:child_process')
  let diff = ''
  try {
    diff = execSync('git diff --cached --no-color --unified=0', {
      encoding: 'utf-8',
      maxBuffer: 50 * 1024 * 1024,
    })
  } catch {
    process.exit(0)
  }

  let file = null
  const findings = []
  for (const line of diff.split('\n')) {
    if (line.startsWith('+++ b/')) { file = line.slice(6); continue }
    if (line.startsWith('+++') || !line.startsWith('+')) continue
    if (file && SKIP_PATHS.test(file)) continue
    const added = line.slice(1)
    const hit = scanLine(added)
    if (hit) findings.push({ file: file ?? '?', kind: hit.kind, text: added.trim().slice(0, 80) })
  }

  if (findings.length) {
    const red = (s) => (process.stderr.isTTY ? `\x1b[31m${s}\x1b[0m` : s)
    process.stderr.write(red(`\n✖ commit blocked — ${findings.length} possible secret(s) in staged changes:\n\n`))
    for (const f of findings.slice(0, 25)) {
      process.stderr.write(`   ${f.file}  (${f.kind})\n     ${f.text}\n`)
    }
    if (findings.length > 25) process.stderr.write(`   …and ${findings.length - 25} more\n`)
    process.stderr.write(`\n   Move these to environment variables (.env is gitignored) and rotate anything real.\n`)
    process.stderr.write(`   A block is a stop, not a puzzle: fix the line, don't bypass with --no-verify.\n\n`)
    process.exit(1)
  }
  process.exit(0)
}

// Only act when run directly. Importing this module (e.g. from a test harness)
// must not fire the pre-commit scan — without this guard, `import { scanLine }`
// would execute a `git diff --cached` against whatever cwd the importer had.
const isMain = process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href

if (isMain) {
  if (process.argv.includes('--selftest')) process.exit(selftest())
  else if (process.argv.includes('--version')) { console.log(SCANNER_VERSION); process.exit(0) }
  else await precommit()
}
