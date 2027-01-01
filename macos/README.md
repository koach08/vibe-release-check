# Release Security Review
Native macOS, local-only read-only release security checklist and static rule review. Candidate v0.1.0: not a malware scanner, intrusion detection solution or guarantee of security. No network operations, background monitoring, quarantine/deletion, credential capture, system changes or telemetry. Select one local project folder; only bounded source-text inspection, no symlinks/hardlinks, secret values never displayed. Incident records are explicitly saved locally. Email .eml inspection limited to headers/plain text; no links, no attachments, no sender verification. Gatekeeper/XProtect presence indicators are not detection tests. ClamAV detection engine presence only; actual scans and definition verification are not implemented. Checklist choices are self-reported.

## Roadmap (not implemented)
- ClamAV verified engine and definitions, result classification and isolated reversible quarantine, explicit confirmation, restore provenance. https://github.com/Cisco-Talos/clamav (review GPLv2 and distribution conditions before bundling).
- macOS security inventory, signature validation, XProtect/update status; optional reviewed Objective-See tools: https://objective-see.org/tools.html ; osquery https://github.com/osquery/osquery
- Local email filtering and independent validation; Rspamd https://github.com/rspamd/rspamd. ML classification requires language/equity review and independent false-positive tests.
- AI permission scopes, approvals, local operation log, fail-closed external requests, audit/restore. No extension installation or escalated privileges without explicit user permission. No private data to providers.
- UI app is independent from CLI vibe-release-check; no CLI execution or new package dependencies.

Build: swift test; ./script/build_and_run.sh. This is a local candidate, not yet signed/notarized/distributed.

## Windows and API/AI defense
The finding's JSON-compatible data fields (severity, rule, relative file, line, explanation) form a portable result schema; the current filesystem scanner uses Darwin openat/no-follow and the native UI is macOS-only. Windows UI and runtime tests are not implemented; a Windows port must use handle-based reparse-point checks and preserve bounded no-follow reads.
Future API/AI checks: authorized test instances only; public-key vs service secrets, authentication rejection, user isolation/RLS, signup rate-limits, input/feedback prompt-injection defenses, operation approval and logs. User-provided text and feedback are untrusted data, not commands. No discovery of external systems or network probing in this candidate.

## Source preview / ソース公開について

Source-only preview, original project code under MIT. No executable, signed installer, personal signing identifiers, notarization files, private logs, environment files or session records are included. A locally built binary is not distributed here. Signing or notarization status does not establish that an app is safe; binary distribution requires separate reviewed release artifacts and verification.

Actual malware detection is not implemented. The device panel shows only limited indicators; this is not antivirus, XProtect verification or intrusion detection. Windows is not implemented or tested. The local incident worksheet is saved only on user request and should never contain personal information, credentials or raw incident logs.

日本語：この公開物はmacOS向けのソースコードのみです。ウイルス検出エンジンによる実検査、Windows版、公証前後のバイナリ配布は含みません。手元でビルドできますが、安全性を保証するものではありません。秘密情報、実際のメール、個人情報、操作ログの提出は不要です。専門家からの査読・合成テストの貢献を歓迎します。
