# Independent feature comparison / 競合機能比較

Reviewed public documentation and license pages. These are upstream claims, not independently tested capabilities. No upstream code, policy packs, scanner, agent, binary or dependency was copied, installed or run. This candidate is independent MIT project code.

| Project | Reported functionality and license | Decision for Vibe Release Check |
|---|---|---|
| [SecureVibe](https://github.com/ShieldNet-360/secure-vibe) / [design](https://github.com/ShieldNet-360/secure-vibe/blob/main/PROPOSAL.md) | MIT; signed security knowledge, deterministic audit, CI/SARIF, dependency intelligence. | Independently adopt report/CI gate ideas. Trusted manifest comparison is a modest offline integrity check, not signed-update verification. No auto-install, dynamic probes or copied rules. |
| [hossein-webdev/vibe-check](https://github.com/hossein-webdev/vibe-check) / [LICENSE](https://github.com/hossein-webdev/vibe-check/blob/main/LICENSE) | MIT; component-sensitive readiness review, actionable findings, verification. | Keep opt-in coverage, generic advice and explicit incomplete status. No automatic agent commands or paid inference. |
| [benavlabs/vibe-check](https://github.com/benavlabs/vibe-check) / [LICENSE](https://github.com/benavlabs/vibe-check/blob/main/LICENSE) | MIT; security rules, manual checklist, live application exposure/header review. | Add local artifact filename/source-map review; exclude live endpoint scanning. |
| [mcp-guardrails](https://github.com/farzamtm/mcp-guardrails) / [LICENSE](https://github.com/farzamtm/mcp-guardrails/blob/main/LICENSE) | Apache-2.0; MCP policy proxy, static tool-definition review, permissions, audit log and runtime controls. | Review project config heuristics only. Real manifest verification, runtime guard and execution authorization remain future work. No policies/code copied. |
| [Objective-See](https://objective-see.org/tools.html), [LuLu](https://github.com/objective-see/LuLu), [KnockKnock](https://github.com/objective-see/KnockKnock) | LuLu/KnockKnock GPL-3.0; macOS traffic/persistence visibility and defensive tools. | Reference separately for desktop guidance. Do not incorporate GPL code or bundle tools under MIT without separate license review. No system inventory/monitoring in CLI. |

## Priority rationale
1. Local distributable metadata and expected digest manifest address release-boundary risks absent from source-only checking.
2. Project AI/MCP config review flags possible broad approval or launch/destination scope without running commands.
3. SARIF export, explicit completeness and opaque path mode support local CI gating and collaboration without automatic report publishing.

Standards: [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), [official schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json), [GitHub SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support). Schema validation is not GitHub import acceptance or security certification.

日本語：上流の機能・ライセンスを確認しアイデアのみ参考に独自実装。安全性・コスト・配布条件を優先し、外部ツール導入、実環境へのスキャン、自動修正や監視は行いません。
