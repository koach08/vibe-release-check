# Signup and authorization evidence review

A platform-independent worksheet for developers using the macOS or Windows source previews. This is not a production scanner, a live security test suite, an incident report, or an assurance of security. All examples are synthetic. Perform tests only against a separately authorized test environment; use fake users and harmless fixtures. Do not include addresses, private identifiers, secrets, actual logs, or operational thresholds in public reports.

| Evidence to collect | Expected finding in an authorized synthetic test | If not verified |
| --- | --- | --- |
| Source, sign-in result, operation, result, and time range | Source changes and shared networks do not prove a person's identity; distinguish failed requests from successful operations. | Record an observation, not an attribution. |
| Authentication-provider or backend challenge enforcement | Missing, invalid, and expired challenges are rejected; valid signup still works. An onscreen CAPTCHA is not evidence of enforcement. | Mark as unverified; check server-side provider configuration. |
| Source, account, operation, and service-wide rate controls | Each configured limit rejects excess operations independently; ordinary authorized use is preserved. | Review cost limits, false positives, and documented time windows. |
| Short-lived access tokens, revocation, refresh, and authorization | New authentication/refresh is refused where approved; existing access is refused or expires as designed. | Distinguish token expiry from account revocation; never treat an old token as automatically invalid without evidence. |
| Confirmed-subject, time-bounded hold | Only the confirmed synthetic subject is affected during the approved window. Unrelated synthetic users remain unaffected; expiry restores the intended route. | Require explicit review, scope, expiry, and rollback; do not extend or close signup indiscriminately. |
| Row/owner authorization | A synthetic user cannot read, write, or invoke protected operations for another synthetic owner. | Enforce authorization server-side; review database grants, RLS, and functions. |
| Key revocation and service-only authorization | An old synthetic credential is rejected, the approved replacement works within scope, and ordinary clients lack service privileges. | Check status and approved rotation, without displaying any key values. |

Record the authorized test scope, timestamp, bounded operation, observed result, verification status (supported / missing / needs review), approved decision, review date, expiry, rollback procedure, and normal-user impact. Use an abstract test window, not production-specific values. A result remains unverified until evidence exists. No automated blocking, identity attribution, or investigation against third-party systems is provided.

The macOS learning panel is an interactive fixed-example illustration of this worksheet. Windows users can use this documentation alongside the existing synthetic learning and source-checking tools; the new interactive macOS panel is not a Windows feature.
