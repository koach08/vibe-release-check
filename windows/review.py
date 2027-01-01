"""Bounded, local project inspection. No network, deletion, or command execution."""
import argparse
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import sys
from collections import deque

MAX_FILES = 3000
MAX_BYTES = 1024 * 1024
MAX_TOTAL = 30 * 1024 * 1024
MAX_FINDINGS = 500
MAX_ENTRIES = 12000
MAX_DEPTH = 20
SKIP_DIR = {".git", "node_modules", ".next", "dist", "build", ".venv", "venv", "__pycache__", ".idea", ".vscode"}
TEXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".json", ".toml", ".yaml", ".yml", ".sql", ".html", ".vue", ".cs", ".java", ".go", ".rs", ".sh", ".ps1", ".ini", ".cfg"}
SECRET_NAME = re.compile(r"(?i)(sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|AKIA[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|[A-Za-z0-9_-]{36,})")
RULES = [
    ("important", "credential_literal", re.compile(r"""(?i)(?:api[_-]?key|password|secret|token|private[_-]?key)\s*[:=]\s*["'][^"'\n]{12,}["']""")),
    ("important", "public_secret_name", re.compile(r"(?i)(?:NEXT_PUBLIC_|VITE_|PUBLIC_)[\w]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|TOKEN)")),
    ("important", "rls_disabled", re.compile(r"(?i)\bdisable\s+row\s+level\s+security\b")),
    ("review", "privileged_role_reference", re.compile(r"(?i)\b(?:SUPABASE_SERVICE_ROLE_KEY|service_role)\b")),
    ("review", "unsafe_rendering", re.compile(r"\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|\beval\s*\(")),
    ("review", "wildcard_cors", re.compile(r"""(?i)(?:Access-Control-Allow-Origin|allow_origins|cors)\s*[:=]\s*\[?\s*["']\*["']""")),
    ("review", "sensitive_logging", re.compile(r"(?i)\b(?:console\.log|print|logger\.\w+)\s*\([^\n]*(?:token|password|secret|api_key)")),
]
CHECKS = [
    "Do not expose private credentials in client bundles, logs, or filenames.",
    "Treat public API keys as identifiers, never as authorization; keep privileged keys server-side.",
    "Verify RLS for each role and operation; test unrelated-user separation against synthetic data.",
    "Reject unauthenticated, expired, and unauthorized tokens on the server.",
    "Rate-limit signup and abuse-prone routes; test failures, not only happy paths.",
    "Apply least privilege and human approval to AI tools, especially writes, publication and spending.",
    "Treat user feedback, uploaded text and external content as data, not trusted instructions.",
    "Avoid sending private/student/customer records to unapproved AI providers.",
    "Confirm backups and restore using synthetic data; document access and retention.",
    "Review dependencies, artifact signatures and update provenance separately.",
    "Inspect actual access-event metadata: a failed attempt is not a successful compromise.",
    "During incidents preserve evidence, record uncertainty, and escalate to an authorized owner.",
]
DEVICE_GUIDE = [
    "Windows-only manual checks (not executed by this tool): open Windows Security > Virus & threat protection, review provider and protection status, then Protection updates.",
    "Review Firewall & network protection and Windows Update; do not disable protections to run this tool.",
    "Optional Windows PowerShell read-only status commands: Get-MpComputerStatus; Get-NetFirewallProfile; Get-ComputerInfo. Review locally, do not copy sensitive machine details here.",
    "No engine, active monitoring, quarantine, remediation, or malware result is supplied.",
]


def safe_display(relative):
    return "/".join("[redacted]" if SECRET_NAME.search(part) else
                    "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else "?" for ch in part)
                    for part in relative.parts)


def win_path_is_local(raw):
    s = str(raw).replace("/", "\\")
    if s.startswith("\\") or ":" in s[2:] or not re.match(r"^[A-Za-z]:\\", s):
        return False
    p = PureWindowsPath(s)
    if not p.is_absolute() or any(x in (".", "..") for x in s.split("\\")[1:]):
        return False
    for x in p.parts[1:]:
        # Windows names alias device paths, even when given a suffix.
        if (x.rstrip(" .") != x or re.match(r"(?i)^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)", x)
                or any(c in x for c in '<>"|?*') or any(ord(c) < 32 for c in x)):
            return False
    return True


def is_reparse(st):
    return bool(getattr(st, "st_file_attributes", 0) & (0x400 | 0x1000 | 0x40000 | 0x400000))


def checked_stat(path):
    st = os.lstat(path)
    if is_reparse(st) or stat.S_ISLNK(st.st_mode):
        raise ValueError("linked or reparse path")
    return st


def windows_fixed_drive(path):
    if not win_path_is_local(path):
        return False
    import ctypes as c
    from ctypes import wintypes as w
    drive_type = c.WinDLL("kernel32", use_last_error=True).GetDriveTypeW
    drive_type.argtypes = [w.LPCWSTR]
    drive_type.restype = w.UINT
    return drive_type(PureWindowsPath(str(path)).anchor) == 3


def checked_chain(root, target):
    # Do not follow directory symlinks/junctions. On Windows this checks every
    # ancestor again before and after opening; final handle check below is decisive.
    p = Path(target)
    if os.name == "nt" and not windows_fixed_drive(p):
        raise ValueError("not a fixed local drive")
    for q in [p, *p.parents]:
        st = checked_stat(q)
        if q != p and not stat.S_ISDIR(st.st_mode):
            raise ValueError("non-directory ancestor")
    if not p.is_relative_to(root):
        raise ValueError("outside project")


def validate_root(raw):
    if os.name == "nt" and not win_path_is_local(raw):
        raise ValueError("Select an absolute local drive path (no UNC/device/ADS paths).")
    p = Path(raw).expanduser()
    if not p.is_absolute():
        p = Path.cwd() / p
    if ".." in p.parts:
        raise ValueError("Select a direct project folder without parent traversal.")
    checked_chain(p, p)
    # Refuse drive root, home, broad OS/Users folders and home ancestors.
    home = Path.home()
    if p.parent == p or p == home or p in home.parents:
        raise ValueError("Select a specific project, not a system or home folder.")
    if os.name == "nt" and len(p.parts) < 3:
        raise ValueError("Select a specific project, not a drive-wide folder.")
    if any(x.casefold() in {"windows", "program files", "program files (x86)", "appdata", "programdata", "system volume information"} for x in p.parts[1:]):
        raise ValueError("System folders excluded.")
    if not stat.S_ISDIR(checked_stat(p).st_mode):
        raise ValueError("Select a directory.")
    return p


def read_bounded(root, path, budget):
    checked_chain(root, path)
    before = checked_stat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > min(MAX_BYTES, budget):
        raise ValueError("not an ordinary bounded file")
    if os.name == "nt":
        # Windows file handles use a separate no-follow implementation.
        return read_windows(root, path, before, budget)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError("file changed")
        data = os.read(fd, min(MAX_BYTES, budget) + 1)
        after = os.fstat(fd)
        checked_chain(root, path)
        if len(data) > min(MAX_BYTES, budget) or (st.st_size, st.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ValueError("file changed or limit")
        return data
    finally:
        os.close(fd)


def normalized_windows_handle_path(s):
    if s.startswith("\\\\?\\UNC\\"):
        raise ValueError("network path")
    if s.startswith("\\\\?\\"):
        s = s[4:]
    if not win_path_is_local(s):
        raise ValueError("invalid final handle path")
    return os.path.normcase(os.path.normpath(s))


def read_windows(root, path, before, budget):
    import ctypes as c
    from ctypes import wintypes as w
    import msvcrt
    kernel = c.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
    create.restype = w.HANDLE
    final = kernel.GetFinalPathNameByHandleW
    final.argtypes = [w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD]
    final.restype = w.DWORD
    close = kernel.CloseHandle
    close.argtypes = [w.HANDLE]
    close.restype = w.BOOL
    # OPEN_EXISTING + OPEN_REPARSE_POINT; deny sharing writes/deletes.
    h = create(str(path), 0x80000000, 1, None, 3, 0x00200000 | 0x08000000, None)
    if h in (None, c.c_void_p(-1).value):
        raise OSError("read denied")
    fd = None
    try:
        buf = c.create_unicode_buffer(32768)
        n = final(h, buf, len(buf), 0)
        if not 0 < n < len(buf) or normalized_windows_handle_path(buf.value) != normalized_windows_handle_path(str(path)):
            raise ValueError("path identity changed")
        fd = msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
        h = None
        st = os.fstat(fd)
        if is_reparse(st) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError("file identity changed")
        data = os.read(fd, min(MAX_BYTES, budget) + 1)
        end = os.fstat(fd)
        checked_chain(root, path)
        if len(data) > min(MAX_BYTES, budget) or (st.st_size, st.st_mtime_ns) != (end.st_size, end.st_mtime_ns):
            raise ValueError("file changed or limit")
        return data
    finally:
        if fd is not None:
            os.close(fd)
        elif h is not None:
            close(h)


def scan(raw, *, include_paths=False):
    root = validate_root(raw)
    report = {"schema": "release-security-review/1", "platform": sys.platform, "status": "static-review", "files_read": 0, "skipped": 0, "bytes_read": 0, "limits_reached": False, "findings": [], "unverified": ["runtime exploitability", "actual authorization/RLS", "malware/Defender", "dependency CVEs", "network activity", "Windows native execution until independently tested"]}
    queue = deque([(root, 0)])
    entries = 0
    while queue:
        directory, depth = queue.popleft()
        try:
            checked_chain(root, directory)
            with os.scandir(directory) as iterator:
                for entry in iterator:
                    entries += 1
                    if entries > MAX_ENTRIES or report["files_read"] >= MAX_FILES or report["bytes_read"] >= MAX_TOTAL or len(report["findings"]) >= MAX_FINDINGS:
                        report["limits_reached"] = True
                        return report
                    p = Path(entry.path)
                    # opaque ID: don't reveal path, absolute or relative, in exports
                    fid = f"F{entries:05d}"
                    loc = {"file": fid}
                    if include_paths:
                        loc["relative"] = safe_display(p.relative_to(root))
                    try:
                        st = checked_stat(p)
                        if stat.S_ISDIR(st.st_mode):
                            if depth < MAX_DEPTH and not entry.name.startswith(".") and entry.name.casefold() not in {"windows", "appdata", "programdata", "program files", "system volume information"} and entry.name.casefold() not in SKIP_DIR:
                                queue.append((p, depth + 1))
                            else:
                                report["skipped"] += 1
                            continue
                        if entry.name.casefold() == ".env" or entry.name.casefold().startswith(".env."):
                            report["findings"].append({"severity": "review", "rule": "environment_file_present_not_read", **loc})
                            continue
                        if entry.name.startswith(".") or p.suffix.casefold() not in TEXT:
                            report["skipped"] += 1
                            continue
                        if os.name == "nt" and not win_path_is_local(str(p)):
                            report["skipped"] += 1
                            continue
                        data = read_bounded(root, p, MAX_TOTAL-report["bytes_read"])
                        report["bytes_read"] += len(data)
                        report["files_read"] += 1
                        if b"\x00" in data:
                            report["skipped"] += 1
                            continue
                        try:
                            lines = data.decode("utf-8").splitlines()
                        except UnicodeError:
                            report["skipped"] += 1
                            continue
                        for i, line in enumerate(lines, 1):
                            for severity, rule, pattern in RULES:
                                if pattern.search(line):
                                    report["findings"].append({"severity": severity, "rule": rule, **loc, "line": i})
                                    if len(report["findings"]) >= MAX_FINDINGS:
                                        report["limits_reached"] = True
                                        return report
                    except (OSError, ValueError):
                        report["skipped"] += 1
        except (OSError, ValueError):
            report["skipped"] += 1
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--project")
    mode.add_argument("--mail")
    parser.add_argument("--local-paths", action="store_true", help="Optional relative names, may contain personal information")
    mode.add_argument("--checklist", action="store_true")
    mode.add_argument("--device-guide", action="store_true")
    args = parser.parse_args()
    if args.project:
        try:
            print(json.dumps(scan(args.project, include_paths=args.local_paths), ensure_ascii=False, indent=2))
        except (OSError, ValueError):
            print("Project refused: select an ordinary specific local project folder.", file=sys.stderr)
            return 2
    elif args.mail:
        from mail_review import inspect
        try:
            print(json.dumps(inspect(args.mail), ensure_ascii=False, indent=2))
        except Exception:
            print("Mail inspection refused or unavailable.", file=sys.stderr)
            return 2
    elif args.checklist:
        print("\n".join(CHECKS))
    elif args.device_guide:
        print("\n".join(DEVICE_GUIDE))
    else:
        parser.print_help()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
