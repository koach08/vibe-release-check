# Release Security Review — Windows source candidate

A small companion to Release Security Review for Mac and the public release-check CLI.
It is **a local, read-only security review tool, not an antivirus or certification**.
No installation script, executable, telemetry, network requests, accounts, package
dependencies, or automatic repair. It does not check real access rights, RLS
enforcement, malicious binaries, or current CVEs.

## Try from source
Requires Python 3.10 or newer. Tkinter is optional (normally included in the
python.org Windows installer). Use an ordinary user account, never administrator.
Do not point the program at a disk root or shared network folder.

```powershell
py -3 review.py --project "C:\work\example-project"
py -3 review.py --project "C:\work\example-project" --local-paths
py -3 review.py --mail "C:\work\sample.eml"
py -3 review.py --checklist
py -3 review.py --device-guide
py -3 desktop.py
py -3 -m unittest -v
```

The desktop program provides a folder picker, local report view, saved .eml
inspection, device guidance, and a release / AI access / incident response
checklist. Nothing is persisted by the GUI. CLI results can be retained
intentionally with shell redirection. Default output has opaque file IDs;
optional relative filenames help locate warnings but may identify people
or contain secrets even after pattern redaction. Do not share them casually.

## Safeguards and limitations
- Specific local project only. Caps: 3,000 files, 12,000 directory entries,
  1 MiB/file, 30 MiB total, 500 findings, depth 20.
- No .env contents, hidden directories, dependencies/build folders, symlink,
  hardlink, known Windows junction/reparse/cloud-placeholder paths, device
  names, NT alternate streams, UNC or non-fixed drives. Windows candidate uses
  CreateFileW with OPEN_REPARSE_POINT, denies write/delete sharing, verifies
  final pathname and file identity before reading, checks identity/metadata
  afterwards. Exact behavior needs Windows QA; actively hostile concurrent
  directory mutation is outside this tool's assurance. Use a stable local
  workspace, not an untrusted live filesystem.
- A finding is a pattern hint, not proof that a vulnerability is exploitable.
  Only selected text extensions are read; binary/non-UTF8/oversize files
  skipped. Limits and incomplete coverage are visible.
- .eml up to 256 KiB, only explicitly selected. Parses headers and looks for
  a few raw URL patterns; never opens links, downloads content, evaluates
  attachments or confirms sender identity.
- Windows Defender, firewall and OS updates are manual guidance only; no
  PowerShell runs from the app, no permissions requested or settings changed.
- No real incident data is required. Record time, observation, evidence source,
  whether access is proven or attempted, uncertainty, owner and next action
  in a separate incident record approved for your organization.

## Validation status
Synthetic core tests passed on macOS. On the Windows standard GitHub-hosted
runner (windows-2025, Python 3.12), all 15 synthetic tests passed, including
native file handles, junction checks and the Tk learning GUI widget smoke.
See [the CI receipt](https://github.com/koach08/vibe-release-check/actions/runs/53119745313)
for the tested preview revision. This is not a physical-user-PC acceptance test.
Tkinter was unavailable on the macOS test Python.
Before public release of an executable, run on Windows 10/11 with NTFS fixtures
including local/remote drive, hardlink, junction, reparse/cloud files, ADS,
mixed case and concurrent mutation; test GUI and accessibility. Do not
distribute unsigned executables. Source candidate only, no Windows VM created.

Official guidance:
- https://learn.microsoft.com/windows/security/operating-system-security/system-security/windows-defender-security-center/windows-defender-security-center
- https://learn.microsoft.com/powershell/module/defender/get-mpcomputerstatus
- https://learn.microsoft.com/powershell/module/netsecurity/get-netfirewallprofile
- https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createfilew
- https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew

## Source only / ソース公開
This original source is published under the repository's MIT license. No executable, Windows installer, signing credentials, real email, production logs, secrets or actual incident data are distributed. Selected Windows-specific filesystem and GUI paths passed the cited Windows CI tests; physical-PC compatibility and overall protection remain unverified. This is not antivirus, intrusion detection, or proof of release safety.

日本語：Windows版のソース候補を公開します。macOSの合成テストに加え、Windows標準CIでネイティブファイルハンドル・GUIを含む15試験を通過しました。利用者の実機、署名・配布、本体の実防御は未検証です。バイナリ配布、実メール、個人・秘密情報、実事件ログは含みません。専門家による独立査読・Windows実機検証を歓迎します。

### Synthetic learning GUI candidate
Adds a separate optional learning row to the existing desktop UI. The scanner demonstration uses two generated fictional fixture folders, not a selected project. The layered-defense explanation is a fixed conceptual model, not the actual abuse-prevention backend. No real credentials, defense configuration, account or IP is read; no network, paid operation, blocking or settings change occurs. Python core tests can run on POSIX; selected Tkinter/NTFS paths passed Windows CI.

This preview also has a Windows-native Tk widget smoke test, exercising the actual synthetic-only learning button, report view, scenario picker and defense explanation. A pass verifies widget invocation on the CI runner only, not visual taste, accessibility, every desktop interaction, a distributed executable or real security controls. The linked Actions receipt records the actual result. No prevention backend is installed or active.
