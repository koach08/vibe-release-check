# Vibe Release Check
Offline, dependency-free release preflight for AI-assisted app builders. Findings are heuristic clues, not proven vulnerabilities or security assurance.

## Build safely, learn as you go

A free, open-source, local-first security workbench for independent developers using AI. We particularly welcome contributions from security engineers, educators and maintainers who can help improve detection, prevention and recovery. No product can eliminate every attack; our aim is transparent evidence, safer defaults and useful human review.

| Component | Status |
|---|---|
| [Offline release checker](release_check.py) | Available: bounded source/config inspection |
| [macOS app](macos/) | Source available; native interface |
| [Secure Starter](secure-starter/) | Available as a tested scaffold candidate; real service integration still requires verification |
| [Japanese phishing benchmark](benchmarks/ja-phishing/) | Synthetic evaluation seed; not a trained or independently validated detector |
| [Windows app](windows/) | Source preview; [11/11 tests on Windows Server 2025](https://github.com/koach08/vibe-release-check/actions/runs/53116039947). Windows 11 GUI/signing not yet verified; no binary distributed |
| [Malware engine integration](experimental/clamav-adapter/) | Experimental adapter patch; synthetic tests only, real ClamAV installation and detection not verified |

```mermaid
flowchart LR
  A[New app or SaaS] --> B[Secure Starter]
  B --> C[Local release check]
  D[Existing authorized app] --> C
  C --> E[Review evidence and fix]
  E --> F[Publish after verification]
  F --> G[Monitor and detect]
  G --> H[Contain and recover]
  H --> C
```

The monitoring and recovery steps describe the roadmap and human-confirmed workflow; the current offline checker does not inspect live systems or automatically change them.

[Development roadmap](https://github.com/koach08/vibe-release-check/issues/6) · [Independent security review](https://github.com/koach08/vibe-release-check/issues/1) · [Contribute](CONTRIBUTING.md) · [GitHub Sponsors](https://github.com/sponsors/koach08)

**日本語:** AIで作ったアプリを、安全なひな形から作り、公開前に点検し、公開後も問題を見つけて復旧するための無料OSSです。専門家による改善・検証を歓迎します。実装済みと未実装を区別し、安全性は保証しません。


    python3 release_check.py /path/to/local/repo
    python3 release_check.py /path/to/local/repo --format json
    python3 release_check.py /path/to/local/repo --fail-on-high
    python3 release_check.py /path/to/local/repo --fail-on-incomplete
    python3 -m unittest -v

Reports give relative file paths, lines, rule IDs and generic advice; never matched text or secret values. Paths may be sensitive, so review locally, do not publish raw reports. No network, model calls, external probes, package installs, repo writes or automatic remediation.

Checks include credential-like patterns, client-exposed env variables, unsafe config, RLS and public storage clues, explicit auth bypass. A publishable ID is not necessarily a secret. Manual checklist covers authorization, RLS, tenancy, storage, dependency provenance and advisories, signing, deployment and operations. Lockfile inventory is not a vulnerability scan.

Scope: UTF-8 source/config, ≤1 MiB/file, 256 MiB total, 10,000 eligible files, 20,000 findings. Skips symlinks, hardlinks, binary/unreadable files and common generated directories. Only authorized local repos; not a sandbox for hostile concurrent changes. No history, binaries, running app, live cloud, vulnerability feed, or actual authorization test. No matches is not proof of safety.

## 日本語
AIで開発したアプリの公開・運用前に手元のソースを読み取り専用で点検します。秘密値は表示せずファイル名・行番号・規則と対処案を提示。通信、AI呼出、依存追加、攻撃的検査、データ変更、自動修正はありません。公開用キーは秘密キーと決めつけず権限モデルを確認します。
認証・認可、RLS、ストレージ、依存・署名・デプロイ・運用の確認項目も出力。安全性の保証ではありません。履歴、実行環境、クラウド、実際のアクセス制御等は別途確認してください。ファイル名も機密になり得るので報告を公開しないでください。

## Status
Early prototype. Contributions from security engineers and app builders welcome. Sponsorship may support testing, documentation, maintenance and independent review; core checks stay free.

## References and review boundaries
- OWASP ASVS 5.0: https://asvs.owasp.org/downloads/
- Supabase production security checklist: https://supabase.com/docs/guides/security/production-checklist
- GitHub secret scanning: https://docs.github.com/en/code-security/how-tos/secure-your-secrets/detect-secret-leaks/enable-secret-scanning

Vibe Release Check complements established dependency, secret-scanning and verification tools; it does not replace them. The checklist is not an ASVS certification or a coverage claim. We welcome independent security review before broader distribution. Static clues can be false positives or false negatives; no third-party targets or external accounts are scanned.

既存の依存監査・秘密情報検出・認証テスト等を補完するツールであり、認証規格準拠や安全性を保証しません。専門家による独立査読を歓迎します。

## Operating after release
Use INCIDENT_TEMPLATE.md to separate observation, evidence, confirmed versus attempted actions, data class, authorized reversible containment, recovery and unknowns. Unlike an automatic scanner-only workflow, this combines preventive checks with a human-confirmed, evidence-preserving response workflow. The CLI does not execute incident response actions or inspect live systems.

公開後はインシデント台帳（INCIDENT_TEMPLATE.md）で、観測・根拠・試行/成功・データ分類・承認された限定的遮断・正規利用の復旧・未確認事項を整理します。実際の対処は人間の判断と承認を経て行い、CLIは変更や停止を行いません。

Exit codes: 0 completed without a configured failure; 1 high findings when requested; 2 an invalid scan path or an incomplete scan when requested (takes precedence). Deliberately out-of-scope generated directories are not counted as skipped eligible files. A complete heuristic scan is not a security certification.

## Optional release artifact, AI-config and SARIF checks

    python3 release_check.py /path/to/repo --artifact dist/public --fail-on-high --fail-on-incomplete
    python3 release_check.py /path/to/repo --artifact dist/public --artifact-manifest expected-artifacts.json --fail-on-high --fail-on-incomplete
    python3 release_check.py /path/to/repo --agent-config --format json --redact-paths --fail-on-incomplete
    python3 release_check.py /path/to/repo --format sarif
    python3 release_check.py /path/to/repo --format sarif --sarif-local-paths

Artifact selection must be an explicit relative subdirectory of the chosen repository. Select the actual distributable tree, not all build/cache files. Metadata checks flag source maps, environment/key-looking filenames, Git metadata and development files. Presence in this directory is a review clue, not proof of public deployment or content exposure. No URLs are probed, source maps are not unpacked or read for this metadata check, no archive is parsed, no build is executed. Explicit empty, missing, linked or unreadable artifact is incomplete.

Optional manifest comparison uses a trusted local JSON file outside the artifact, with schema 1 and a "files" array of entries {"path":"app.js","sha256":"<64 hex SHA-256>"}. Paths are relative to the artifact. Malformed or duplicate keys/paths and traversal are refused. Changed, extra or missing files are findings. Missing-file claims are suppressed on incomplete traversal. Verify the manifest's provenance, signature and intended scope independently; no manifest is automatically generated or trusted. SHA comparison is not signature verification. Caps: 10,000 entries, 32 MiB/file, 256 MiB hashed total. Requested incomplete scopes count toward --fail-on-incomplete; omitted optional scopes show not_requested.

Agent-config review checks a fixed list of recognized project JSON/TOML files, including .mcp.json, .claude/settings.json, .cursor/mcp.json, .vscode/mcp.json and .codex/config.toml. TOML requires Python 3.11+. Broad trust, automatic approval, endpoint overrides and shell/package launches are review clues. No commands, installs, global home configuration, values, signature verification, actual permissions or runtime proxy. No recognized config when explicitly requested is not_found/incomplete, not clean.

SARIF 2.1.0 export is local only, default with no file locations or source snippets. --sarif-local-paths explicitly opts into relative paths; filenames may be sensitive despite pattern redaction. --redact-paths makes JSON/Markdown use opaque per-report IDs. Official OASIS schema validation passed; GitHub ingestion/CI upload is not tested. Do not upload confidential reports automatically. See COMPETITIVE_REVIEW.md.

### 日本語
明示選択により公開成果物のsource map、秘密情報らしいファイル名、期待manifestとの差分、AI/MCP設定の広い権限や自動承認の兆候を確認します。実際の公開先、実権限、コード実行、署名、監視は未検証。SARIFは既定で位置なし、JSON/Markdownも --redact-paths で匿名化可能。明示選択した対象の欠落・未検査は --fail-on-incomplete で失敗にします。

## Learn before scanning your own app / 初心者の学習モード

    python3 release_check.py --learn
    python3 release_check.py --learn --format json

No repository is accepted in this mode. The program creates two isolated fictional fixtures, runs the same source, artifact and project-config checks, shows each machine step, glossary, rule and reason, and compares the revised fixture. Follow the beginner reflection exercises in LEARN.md. It never executes application code, contacts an external service or reads existing project/account/settings. It is not a qualification, professional assessment, live security audit, or proof of safety. A change from four clues to zero in this exercise is not a security certification.

日本語：本物のアプリや攻撃を使わず、機械が何を読んだか、なぜ判定したか、修正後に何が変わるかを学べます。検査の対象外も明記しています。実際の防御設定や資格情報を表示せず、自分のアプリを指定する必要もありません。専門家の評価・実資格の代わりではありません。
