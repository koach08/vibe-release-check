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

Scope: UTF-8 source/config, ≤1 MiB/file, 10,000 eligible files, 20,000 findings. Skips symlink files/directories, binary/unreadable files and common generated directories. Only authorized local repos; not a sandbox for hostile concurrent changes. No history, binaries, running app, live cloud, vulnerability feed, or actual authorization test. No matches is not proof of safety.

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
