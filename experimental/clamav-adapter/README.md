# Experimental ClamAV adapter (macOS source patch only)

**Unverified integration, not a malware detection product.** The stable macOS source is unchanged. No ClamAV engine, definition database, installation package, signed binary, signing material, private logs or accounts are included. No engine was installed; actual virus detection, live definition authenticity/freshness, engine signatures and GUI operation have not been tested. No installation, network updater or privileged operation is performed by this patch.

## Review and test the source only

In a separate development clone of this repository, inspect the patch before applying. It changes only the macOS adapter, related UI and synthetic tests. Do not apply to an installed application or an active production workspace.

    git apply --check --directory=macos experimental/clamav-adapter/clamav-integration.patch
    git apply --directory=macos experimental/clamav-adapter/clamav-integration.patch
    cd macos
    swift test

Tested against the public macOS source from commit c59a00683b6a8d8bd316598a194b741c36b9a1ab. In an isolated copy, apply-check and Swift build succeeded, and 13 synthetic tests passed (7 existing scanner tests + 6 adapter tests). Adapter tests cover version/output/exit-code classification, timeout, overflow, rejection of arbitrary executables and non-disclosure of raw result output. They use fixed harmless command fixtures, not the ClamAV engine. A pre-existing Codable UUID warning remains. The patch excludes the original documentation hunk because this README carries the experimental details instead.

## Design boundaries and further validation

- One explicitly selected regular file up to 32 MiB; no symlink/hardlink, no recursive scan, no quarantine, no deletion of user files, no raw output or uploaded content. Temporary processing uses an app-created private directory.
- Fixed known engine paths and flags only. The user must independently verify official package/engine provenance, signature, current definitions and binary digest before choosing to run any engine. Digest equality alone does not verify signer, loaded libraries, executable immutability, definition chain or safety. Use a trusted local filesystem; hostile concurrent path replacement is outside the candidate's assurance.
- The intended engine configuration asks for official signatures only and a seven-day definition age limit, checks reported version before and after, bounds scan time and output, and distinguishes detection candidate, incomplete, untested and no known match in the scanned scope. Flags, version/output assumptions and definition freshness must be independently tested against actual supported ClamAV versions. No match is never proof of safety.
- No automatic installation or database update. Before any execution, independently verify the official installer, signature/digest, publisher and software license. Definition updates are separate; this adapter never invokes an updater. The ClamAV GPLv2 executable is not bundled. Review applicable distributions and licenses before packaging.

Official references:
- https://www.clamav.net/downloads
- https://docs.clamav.net/manual/Installing.html
- https://docs.clamav.net/manual/Usage/SignatureManagement.html
- https://github.com/Cisco-Talos/clamav/blob/main/docs/man/clamscan.1.in

## 日本語
Mac版の実験的ClamAV連携ソースパッチのみ。既存安定版には適用していません。ClamAV本体・定義・バイナリは含まず、実際のウイルス検知、実エンジンの引数・定義・署名やGUI実動作は未検証です。公開済みMacソースの隔離コピーでパッチ適用確認とSwift合成試験13件に合格しました。
使用者が別途公式エンジン・定義・署名を検証し、信頼できる環境で選択した1ファイルだけを検査する設計です。自動導入・更新、隔離、削除、アップロードは行いません。専門家の独立レビューと実エンジン検証を経るまで実用のマルウェア対策として扱わないでください。「検知なし」は安全性の証明ではありません。
