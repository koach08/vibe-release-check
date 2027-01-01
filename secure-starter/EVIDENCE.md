# Synthetic evidence
- Python generator: 7 tests passed, exact generated-file allowlist, private new folder, existing empty/nonempty/file untouched, symlink/parent traversal rejected, CLI failure.
- Node boundary: 9 tests passed; anonymous, wrong role, other-owner injection, allowed owner-only action, prompt-like text as data, origin/CSRF check, absent/error backend, quota denial, oversized/malformed data, secret config rejected, safe headers and log redaction.
- Actual generator CLI created a separate synthetic new project. Node tests run against generated files (9/9), Next route syntax checked. No dependency installs or service connections.
- SQL reviewed statically: no direct authenticated insert grant/policy; atomic narrow RPC; no public bucket; new dedicated objects. SQL and actual Next/Supabase auth/RLS/roles/concurrency were not executed live. This is design evidence, not security certification.
