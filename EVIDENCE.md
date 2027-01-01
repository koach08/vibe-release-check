# Local synthetic verification
Python standard library only. Executed python3 -m unittest -v: 16 tests passed.
- Entry point exits 1 under --fail-on-high for synthetic RLS disable.
- Synthetic credential values absent from JSON and Markdown.
- Distinguishes client-visible key review from explicit server-secret warning.
- Finds synthetic config/debug/bind/CORS/storage/auth/RLS clues.
- Skips symbolic link, generated directories, FIFO and >1MiB files.
- Source content and mtime preserved; Markdown HTML path characters escaped.
- Lockfile metadata and mandatory review checklist returned.
Not tested on any real account, codebase, credentials, service, or incident artifact. No live network, security guarantee, CI platform, distribution, or adversarial filesystem certification.

Fail-closed controls: incomplete CLI exit 2, clean CLI exit 0, limit detection, traversal error accounting, and incomplete priority over high findings.
