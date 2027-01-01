"""Inspect a manually selected .eml offline, without opening links or attachments."""
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
import re
from review import read_bounded, validate_root, checked_chain

MAX_MAIL = 256 * 1024

def examine(raw):
    if len(raw) > MAX_MAIL:
        raise ValueError("Mail too large.")
    # Parse headers only, never decode MIME attachments. A small raw text window
    # is scanned for link patterns without opening or reporting their values.
    msg = BytesParser(policy=policy.default).parsebytes(raw, headersonly=True)
    alerts = []
    def domain(name):
        return parseaddr(str(msg.get(name, "")))[1].rpartition("@")[2].casefold()
    if domain("From") and domain("Reply-To") and domain("From") != domain("Reply-To"):
        alerts.append("From / Reply-To domains differ")
    auth = " ".join(str(x) for x in msg.get_all("Authentication-Results", []))
    if re.search(r"(?i)\b(?:dkim|spf|dmarc)\s*=\s*(?:fail|softfail|temperror|permerror)\b", auth):
        alerts.append("Header reports authentication failure (header itself unverified)")
    if re.search(rb"(?i)http://", raw):
        alerts.append("Unencrypted web link pattern")
    if re.search(rb"(?i)https?://[^\s<>\x22]{1,200}@", raw):
        alerts.append("Potential user-info or deceptive link pattern")
    return {"status": "signals_only", "alerts": alerts, "unverified": ["message authenticity", "actual destination", "attachment content", "malware", "sender intent"]}

def inspect(path):
    p = Path(path)
    if not p.is_absolute() or p.suffix.casefold() != ".eml":
        raise ValueError("Select an absolute .eml file")
    root = p.parent
    # only named selected file; no mailbox or adjacent files
    checked_chain(root, p)
    return examine(read_bounded(root, p, MAX_MAIL))
