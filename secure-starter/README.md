# Secure starter (preview) / 安全な新規開発のひな形
Use this offline generator before starting a new local application. It only creates a new, nonexistent directory with a fixed set of reviewed source templates; existing empty or populated folders, files, symlink paths and parent traversal are refused. It cannot retrofit existing apps or silently modify your project. No external network, dependency installation, API key/credential collection, service creation, database migration, testing against external targets or deployment.

    python3 generate.py /absolute/canonical/path/new-app
    cd /absolute/canonical/path/new-app
    npm test

Requires Python 3 and a POSIX filesystem with directory-handle support (macOS/Linux design) and modern Node for offline synthetic tests. Windows generator behavior is untested. Use the actual canonical parent path rather than a symbolic link (e.g., on some macOS systems /tmp resolves elsewhere). A failure may leave a partial **new** directory; inspect it, do not run automatically or reuse the same target. Existing files are not overwritten.

## What you get
- Next.js App Router example route with server-only publishable-key validation.
- Verified bearer, admin-controlled app role, owner derived from verified identity.
- Exact HTTPS Origin, bounded JSON input, fail-closed action and fixed-event log redaction, API response headers.
- Durable backend interface returning created/rate_limited. A missing/error backend fails closed. New dedicated Supabase SQL example uses one atomic, narrow owner/role/quota/write RPC; direct authenticated table inserts are not granted. No public storage bucket.
- User feedback remains data; no AI prompt/action/model calls.
- Synthetic offline tests and explicit release checklist for dependencies, signing, CI, authentication/RLS, storage, logs, CSRF, backups and operations.

No blanket safety claim. The Next.js/Supabase adapter and SQL are source examples, not a working connected service or tested production migration. The generated package.json deliberately omits dependency versions and server launch. Select supported, reviewed, pinned versions with lockfile only after approval. SQL must be reviewed and tested only in a brand-new isolated project; never execute it against existing shared/production data. Real TLS, session revocation, edge/abuse limits, retention, direct API and authorization/RLS tests, host logging, UI design and delivery are still required. This is a starting point complementary to established security verification tools.

## 日本語
新しいアプリを開発するとき最初から安全性を意識したソースを生成するひな形です。新規不存在フォルダのみ対象、既存フォルダは空でも拒否、上書き・依存インストール・外部接続・DB変更・本番反映は行いません。
認証・認可、owner分離、永続的制限、秘密鍵と公開キーの区別、AIに本文を命令させない入力境界、HTTPS/CSRF、ログ最小化を用意。専用SQLは新規の隔離DB向け例で、既存DBに実行禁止。実際のクラウド認証・結合動作は未確認で、導入には専門家のレビュー・検証が必要です。
