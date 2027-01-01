# Ransomware review — isolated defensive candidate

This small portable reference is a metadata-only signal classifier and review
state machine. It is not an antivirus, EDR, filesystem watcher, a live alerting
service, encryption detector, or ransomware prevention guarantee.

## What is implemented
- In-memory events with preselected opaque scope ID, opaque local file ID,
  monotonic timestamp and four event categories (modified/created/renamed/removed).
  No filenames, paths, file bytes, subprocesses, external connections, or data
  collection. Linux synthetic fixtures only; Mac/Windows integration pending.
- Conservative 60-second correlation, bounded 2,000 metadata events and 100
  proposals. Example thresholds are arbitrary engineering defaults, not
  empirically validated indicators. Correlated bursts latch urgent review;
  ordinary bulk changes can trigger review. No-threshold is not safety.
- Coverage gaps, invalid/wrong scope, nonmonotonic times and overflow mark
  incomplete. A paused observer stops intake; a pause does not stop other
  processes. A later live collector must pass explicit gap flags, use monotonic
  time, and never show stale windows as live status. Alerts are local objects
  and require an actual UI/notification integration.
- Scope/target-specific decision ledger: proposed → declined or approved for
  manual review. An approved review does not authorize or execute a file move.
  Duplicate/foreign/replayed decisions fail. No quarantine or restore performed.

```sh
python3 -B -m unittest -v
```

## Real integration gates
A native watcher adapter must collect metadata only in one explicitly selected
ordinary local project (exclude root/home/system, linked/reparse/cloud,
mounted/backup locations and hidden dependency trees); cap duration, event
queue and CPU, respect cancellation, report skipped locations and overflow,
drop IDs/state on stop. macOS FSEvents can coalesce events; Windows
ReadDirectoryChangesW can overflow. Treat both as gaps, never claim full
coverage. Prior static scan and ClamAV adapter remain independent.

Display levels: no threshold signal / review / urgent review / incomplete or
paused. On urgent review, atomically pause **only app-controlled write
operations**, if the app has any, including own pending automated operations.
Do not issue OS kill commands, stop unrelated work, disconnect a network, open
files, change antivirus settings, or automatically request a cloud service.
The current scanner is read-only with no write queue; no broader write gate is
connected by this candidate.

A user-facing notification should state scope and count without names, with
explicitly selected scan suggestion: Windows Security scan / approved installed
ClamAV engine / trusted Mac security tools. Do not automatically quarantine
anything based on a metadata threshold. Expected bulk operations such as an
update, sync or build may produce the same shape of events.

## Response and recovery planning
- Confirm evidence; distinguish possible anomaly, actual malware detection,
  confirmed data access and confirmed compromise. If active compromise is
  plausible, seek authorized security support and coordinated isolation; preserve
  logs/evidence. Do not pay a ransom under the assumption that recovery is
  guaranteed. For a managed device, use the organization's incident process.
- Protect known-good offline encrypted/versioned backups, test restoration
  separately, preserve retention and avoid syncing suspected changes over older
  versions. Never delete, truncate or overwrite backups.
- Keep native protections current: macOS Gatekeeper, notarization, XProtect
  and security updates; Windows Defender, Controlled Folder Access, tamper
  protection and OS security updates. Never disable protections for testing.
- Future optional quarantine: separate per-user least-privilege destination,
  only exact selected ordinary file with verified detection/provenance,
  explicit target/operation confirmation, source identity revalidation,
  no symlink/reparse/hardlink/backup/system path, collision refusal,
  durable audit, atomic same-volume move, no overwrite, test-only fail-closed
  rollback plan. A metadata anomaly alone is insufficient. Keep file contents
  unread by this review module. A filesystem quarantine executor and restoration
  require independent safety review before implementation and user authorization.
- Recovery: verify clean backups and clean environment before restoration;
  explicit owner approval, restore to a nonconflicting destination first, validate
  integrity and app state. No automatic reinfection-prone restore.

## Primary guidance
- CISA StopRansomware Guide, backup and coordinated incident response:
  https://www.cisa.gov/stopransomware/ransomware-guide
- Microsoft Windows ransomware and Controlled Folder Access:
  https://support.microsoft.com/en-us/windows/security/protect-your-pc-from-ransomware
- Apple Platform Security, macOS malware protections:
  https://support.apple.com/guide/security/protecting-against-malware-sec469d47bd8/web
- Apple Time Machine:
  https://support.apple.com/en-us/104984

This source is intended for independent review, not a production deployment.
No existing source, installed app, OS settings, live user data, or GitHub repo
changed. No actual malware, EICAR sample, file-content scans or network used.
