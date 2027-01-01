# Incident evidence and recovery worksheet (blank)
Use within your authorized environment. Record only minimal, redacted facts locally.

| Field | Entry |
|---|---|
| Observation time and time zone | |
| System boundary / route (redacted) | |
| Attempted vs confirmed successful action | unknown |
| Data classification (not data contents) | |
| Evidence reference and hash, if safely available | |
| Confidence, alternate explanation | |
| Proposed reversible containment, owner approval | |
| Expected normal-function impact | |
| Actual action, time, and result | |
| Recovery and verification criteria | |
| Remaining unknowns and next check | |

Never paste secrets, session cookies, personal data, actual customer content or private logs in shared reports. Do not treat blocked requests as successful compromise or absence of logs as proof of safety.

## Human-confirmed response checklist

1. Identify scope and priority; distinguish observation from inference and attempted from successful access.
2. Preserve minimally necessary evidence; record timestamp, source, and integrity hash if authorized; avoid destructive cleanup. Store evidence securely, separately from public artifacts.
3. Identify affected data classes and services; verify whether authentication, other-user access or secret exposure actually occurred.
4. Propose narrow reversible containment with explicit owner authorization; record what should stay working. Avoid indiscriminate shutdown, permanent deletion or global credential revocation.
5. Verify containment without new offensive probes; check relevant logs, affected routes, known legitimate workflows and any evidence of recurrence.
6. Plan recovery; rotate exposed credentials or revoke sessions if warranted, use verified official updates, restore from tested backups if necessary. Obtain approvals for consequential actions.
7. Verify legitimate operation, document unresolved findings, and schedule appropriate follow-up. Communicate through the owner's approved channels.

This worksheet is manual guidance, not an automated response system or authorization to take actions.

## Fictional examples of classification
- Report of an unsuccessful login: attempted; successful access remains unverified.
- Unexpected development listener: observation; intended audience must be checked before requesting scoped containment.
- Restored legitimate service: record only after verification, not simply because a change was made.

All examples are generic and contain no incident data.
