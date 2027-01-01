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

Actual malware detection is not implemented. The device panel shows only limited indicators; this is not antivirus, XProtect verification or intrusion detection. The separate Windows source preview and Windows runner evidence are in ../windows; this folder is macOS only. The local incident worksheet is saved only on user request and should never contain personal information, credentials or raw incident logs.

日本語：この公開物はmacOS向けのソースコードのみです。ウイルス検出エンジンによる実検査、公証前後のバイナリ配布は含みません（Windows版は別フォルダ）。手元でビルドできますが、安全性を保証するものではありません。秘密情報、実際のメール、個人情報、操作ログの提出は不要です。専門家からの査読・合成テストの貢献を歓迎します。

### Synthetic desktop learning
The existing 学習ガイド tab gains a read-only scanner demonstration on separately generated fictional before/after projects, a conceptual layered-defense walkthrough with scenarios, and reflection exercises. The 端末の保護 tab adds a link to the lesson without changing operating-system settings. No real project, account, credential, defense value or network is read by this lesson. The walkthrough is illustrative, not the actual abuse-prevention backend. Verified on macOS: 12 XCTest cases (5 learning, 7 existing) and release build passed. Separate QA GUI displayed the existing six cards, synthetic scanner comparison (3 findings before, 0 after), and nine scenario choices. Scenario state transitions are covered in XCTest. Binary distribution remains separate from this source preview; no existing installed app was changed.

### Signup and authorization evidence lesson
A second fixed, fictional-only lesson compares server-side signup challenge enforcement with a UI-only CAPTCHA; records IP mismatch as an observation, never attribution; shows source/account/operation/global limits, short token expiry and revocation, exact subject-only expiring guards, RLS/ownership testing, and retired-key rejection with separate backend authorization. The sample clock is abstract and prescribes no production thresholds or duration. Each result gives the next evidence check and reminds the user to document approval, review, expiry and rollback while preserving normal signup. It cannot accept real addresses, IDs, credentials, endpoints or logs, and never performs network probes, real blocking or settings changes. Production confirmation is separate.

Mac verification: 17 XCTest cases (7 existing scanner, 5 original learning, 5 signup evidence), all passed; release build completed. Isolated macOS QA displayed all nine signup choices and verified UI-only challenge evidence is marked missing and the fictional hold expires without affecting other users. The combined candidate's signature and notarization are not yet verified. The existing deployed and signed apps remain unchanged.

For platform-independent verification guidance, see [Signup and authorization evidence review](../SIGNUP_DEFENSE_REVIEW.md).
