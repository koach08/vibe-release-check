# Secure starter generated example
This is a source-only Next.js App Router/Supabase integration sample for a NEW isolated project. A dependency-free Node test suite runs offline; the actual Next/Supabase adapter and SQL have not been integration-tested against a live database. No dependency install, project creation, SQL execution, secret input or deployment is performed by the generator.

    npm test

After separately choosing and pinning reviewed supported Next.js, React, server-only and @supabase/supabase-js versions using their official documentation, integrate the example into a new project. This manifest intentionally does not install or choose dependency versions and has no live development server command. Set blank example environment variables only through approved local setup; never commit credentials. The route requires a verified Supabase bearer with admin-controlled app_metadata.role=member, exact HTTPS origin, bounded JSON text and an available durable write-admission RPC. No browser/session UI is supplied.

The SQL is for a new isolated database only and must be reviewed and separately approved. It creates dedicated new tables and a narrowly scoped SECURITY DEFINER function with explicit authenticated role and auth.uid owner derivation, empty search_path and fully qualified relations. Authenticated users have owner-only SELECT and cannot directly INSERT. The RPC atomically increments a persistent per-user minute window and inserts an owned note; direct RPC callers have the same checks. No public object bucket is created. SQL does not configure role provisioning, rate retention, global quotas, anonymous-edge limits, token revocation or production hosting. Test those in the authorized isolated project before publication. RLS, function grants and transaction behavior must be independently verified. Do not use service-role access for the route.

User text is untrusted data only; no model calls, prompts, tools or external actions. No raw auth, text, user ID or exception logs in the sample application code; hosting logs must be separately configured. Response security headers are API-specific; actual UI CSP requires separate design. HTTPS termination/proxy trust is a hosting prerequisite. See docs/RELEASE_CHECKLIST.md. No safety guarantee.

## 日本語
新規・隔離したNext.js/Supabaseプロジェクト用のソース例です。既存アプリや既存DBに適用しません。依存の導入、サービス作成、秘密入力、SQL実行、本番反映は一切自動化しません。
認証は検証済みBearer、権限はサーバー管理のrole、ownerは本人IDから決定。本人以外・匿名・不足設定を拒否し、永続的な書込み許可と件数制限RPCを同一トランザクションで処理する設計です。永続バックエンドが未設定なら失敗扱い。公開ストレージは作成しません。入力・フィードバックをAI命令扱いせず、外部操作なし。Cookie方式を採用する場合は追加のCSRF対策と検証が必要です。
合成テストだけであり、実際の認証/RLS/SQL/Next結合試験・権限・運用・署名・依存脆弱性は別途確認してください。安全性を保証するものではありません。
