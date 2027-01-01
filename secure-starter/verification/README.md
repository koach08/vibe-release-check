# Secure Starter reproducibility receipt / 統合試験記録

**IMPORTANT: Actual Supabase Auth sign-in, REST gateway and hosted/local Supabase services have NOT been verified.** The Next/Supabase SDK test uses fictional in-process fetch and the SQL test runs an in-memory PostgreSQL emulator with a synthetic auth shim. Never deploy either testing shim. No proof of production security or certification.
Source commit: koach08/vibe-release-check 108f89a3622fc2fa5850dc6ad029db24bbf3e855. New project generated from the published scaffold only. All activity executed in an isolated free Cloud workspace, not a user's existing app or DB. Node v24.24.0, npm11.21.3. Dependencies verified from the official public npm registry and pinned exactly in package.json/lockfile: Next16.5.3, React/ReactDOM19.3.1, server-only0.0.1, Supabase JS2.121.0, PGlite0.6.4. npm install used --save-exact --ignore-scripts --no-audit --no-fund, followed by npm audit --omit=dev (exit0, zero reported vulnerabilities as checked; not assurance). No cloud service, real account, API credentials, model calls or paid service created.

## Verified
- Generator created a new app; original published source unchanged.
- Existing Node boundary synthetic suite 9/9.
- Actual Next.js production build succeeded; /api/secure-note dynamic route available.
- Real Next localhost server + actual Supabase SDK using a test-only fetch interceptor: 9/9. Denied anonymous, invalid bearer, wrong role, wrong origin, client owner override; accepted fixture users A/B; quota 429; backend error 503; safe response headers. Separate Next server with missing configuration returned 503. Servers stopped after testing. The transport stub refuses every external fetch; no real login or Supabase HTTP call.
- Raw SQL executed in isolated in-memory PGlite PostgreSQL, with synthetic role/auth.uid/auth.jwt shims: 7/7. Anonymous table/RPC denied; wrong role denied; A/B own-only reads/writes; direct own/other table inserts and quota table access denied; invalid body rejected; per-user 10/minute and independent second user. This proves the tested SQL behavior in that emulator, NOT real Supabase hosted or local Auth setup.
- Next stdout/stderr: 18 redacted fixed-event lines; no fake token, key, ID or message text. Hosting logs not evaluated.
- Existing application, database, generator, and published repository were not edited during verification.

## Still unverified
Actual Supabase Auth sign-in/refresh/revocation, REST gateway grants, JWT claims and role provisioning, concurrent/multi-instance load, actual provider logs, real HTTPS/TLS/hosting policy and storage. No Docker or local Supabase service was available, so actual two-user sign-in was not tested. PGlite shim is deliberately synthetic and must never be installed in an application. Fixture SDK quota is in-memory, test-only: genuine durable quota behavior was tested separately in PGlite. No real data. No security guarantee.

## Reproduce in a new isolated directory (not an existing service)
1. Clone published repo and checkout exact commit above; run secure-starter/generate.py to create a nonexistent canonical local directory.
2. Copy this receipt's package.json, package-lock.json, three test-only JS files and app/layout.js, app/page.js to that new generated project. Never add the mock SDK or auth shim to a deployed service.
3. Run npm ci --ignore-scripts --no-audit --no-fund, then npm audit --omit=dev (requires approved public registry access; advisories may change).
4. Run npm test; node sql-integration.mjs; NEXT_TELEMETRY_DISABLED=1 ./node_modules/.bin/next build.
5. On an unused loopback port 18997, start with fixture-only environment and mock fetch:
    NEXT_TELEMETRY_DISABLED=1 NODE_OPTIONS="--require=$PWD/mock-sdk.cjs" APP_ORIGIN=https://app.example.invalid SUPABASE_URL=https://mock-auth.example.invalid SUPABASE_PUBLISHABLE_KEY=sb_publishable_syntheticfixtureonly ./node_modules/.bin/next start --hostname 127.0.0.1 --port 18997
6. In a second shell run node next-integration.mjs. Stop only the newly started server after testing. Run another new server with APP_ORIGIN/SUPABASE_URL/SUPABASE_PUBLISHABLE_KEY unset; an otherwise good POST must return 503. Do not connect a real Supabase project from the mock test.
7. For real Auth/DB, obtain separate approval and use only a new isolated local Supabase stack. Verify official tool provenance, actual credentials' privacy, RLS/role and quota under real sessions; no production changes.

## 日本語まとめ
実際のNextビルドとlocalhost起動、Supabase SDKの合成通信9件、設定不足503、PostgreSQL互換PGliteで実SQL7件、既存境界試験9件に合格。匿名・別利用者・直接書込み・制限・障害時の拒否を確認しました。実SupabaseのAuthログイン、本番クラウド、同時リクエスト、運用ログ等は未検証です。実用前には独立した隔離環境で追加検証が必要です。ソース公開済みのgenerator/既存アプリに変更なし。
