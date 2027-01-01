# Abuse prevention reference / 不正利用を成立しにくくする設計
This is an offline defensive policy reference and synthetic learning exercise. It adds layered admission, budget reservation and reversible operator review to the existing Secure Starter; it is not a network firewall, intrusion detector, production service or guarantee that an attacker will stop. No real account, IP, site, API, credentials, payment or external action is involved.

    python3 -m unittest -v
    python3 demo.py

The demo creates a new private temporary SQLite fixture only; it does not accept a real database or project. The reference module can only create a nonexistent file with create=True and rejects an existing unrelated database. Reopen only this fixture format; no existing app migration. Standard library, no package installation or network.

## 防御の考え方
接続元IPだけで判断しません。認証済み本人・サーバー側の権限・所有権・操作・組織・サービス全体の制限を分け、料金の発生する操作は予約が成功しないと実行しない構造を目指します。登録前は正式な認証/認証事業者のchallenge確認が必要です。通常利用への影響を限定し、保留には期限・明示承認・解除経路を設けます。ログは集計表示だけで、実際の設定や秘密は含みません。

The example implements:
- Identity/scope checks from trusted server inputs; no client-supplied owner, role, IP, or cost accepted as authority.
- Durable transaction across per-actor and global operation rate limits, per-account/tenant/global daily cost budgets, and an unresolved-reservation cap across days. Fixed-window examples are fictional, not recommended production thresholds. SQLite serializes local writers; actual distributed persistence must use an appropriate transactional store.
- Registration admission requires a verified signup intent before quota check; no challenge provider, bot classifier or real sign-up is implemented.
- A request identifier is unique; duplicate does not permit re-execution. Unknown results retain reserved cost; only verified internal reconciliation can release a confirmed non-execution. Limits are admission units, not real billing amounts.
- Manual action-scoped short hold, expiry and authorized exact release. Other actions/accounts need not be blocked simply because one action is held.
- Fixed event codes aggregated by operation/time bucket; only aggregate counts returned. The reservation table contains opaque internal IDs; in production these may still be personal data and need controlled access and retention.

## Integrate safely / 導入順序
1. Keep Secure Starter direct database write denial/RLS and verified server role/owner checks. This reference **does not** implement real Auth, RLS or direct DB protection. Do not trust request JSON, JWT without validation, user-controlled metadata, AI output, or a device fingerprint as authority.
2. Use verified identity and server-derived tenant/operation/request ID. For registration, obtain a verified, single-use, short-lived proof from the authorized identity/challenge service; provide accessible alternatives and a support/review route. Do not rely only on IP or blanket block legitimate VPN/mobile users. Actual bot defense, email verification, MFA and abuse-resistant account creation must be implemented and tested separately.
3. Reserve atomically in a real persistent, shared transactional backend *before* any expensive operation. Never use this local SQLite example as a distributed serverless backend. Deny when configuration/ledger is unavailable; duplicate means do not execute. Keep the database boundary restricted so the action cannot bypass the admission gate. Enforce actual provider hard caps, maximum tokens/compute, concurrency and egress. Cost reservation is a worst-case admission budget; if actual cost can exceed the reservation it is not a spend guarantee.
4. Use service-side idempotency and verified outcome reconciliation. Do not refund uncertainty. Verify real provider billing separately and provide safe read-only/degraded service where appropriate. No automatic purchase, payment, credential change or retaliation.
5. Authorize human holds using actual operator identity/role outside this sample, time-limit and scope them, record justification in an approved incident system, verify normal workflows, permit correction and review. A deny is not proof of malicious behavior. Never permanently label people based on a heuristic. Do not expose control thresholds or private audit details to public clients.
6. Rate limit and bound traffic *before* this gate too, especially authentication, signup, password reset, mail/SMS, expensive queries and request sizes. Add provider-specific edge controls, privacy-safe observability, alerting, retention/pruning, tenant fairness, capacity/load tests and rollback. A global cap can affect legitimate users; tune with authorized synthetic normal workflows, monitor false positives and retain an accessible recovery/support channel.
7. Independently test multi-instance isolation, direct DB operations, actual Auth/registration, race/replay, provider costs, clock windows, do-not-execute on unavailable/duplicate, manual reversal and legitimate-reader continuity. Do not deploy automatically. This reference is not an authenticated network gateway.

## Primary design references
- [OWASP API4:2023 Unrestricted Resource Consumption](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/)
- [OWASP API6:2023 Unrestricted Access to Sensitive Business Flows](https://api-security.owasp.org/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/)
- [OWASP Credential Stuffing Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html)

Independent original sample; no upstream code copied. These sources support defense-in-depth principles, not an endorsement or security certification of this implementation.
