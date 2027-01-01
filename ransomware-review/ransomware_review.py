"""Metadata-only defensive signal triage. No filesystem observer or containment executor."""
from dataclasses import dataclass
from collections import deque
import math
import re

KINDS = frozenset({"modified", "created", "renamed", "removed"})
OPAQUE = re.compile(r"^[a-f0-9]{32}$")
MAX_EVENTS = 2000
WINDOW = 60.0

@dataclass(frozen=True)
class Event:
    ts: float
    scope: str
    file_id: str
    kind: str

@dataclass(frozen=True)
class Alert:
    level: str
    count: int
    distinct_files: int
    destructive_like_events: int
    reasons: tuple[str, ...]
    incomplete: bool
    recommendation: tuple[str, ...]

class Watch:
    """Bounded in-memory engine. IDs must be opaque, preselected scope only."""
    def __init__(self, scope: str):
        if not OPAQUE.fullmatch(scope):
            raise ValueError("invalid opaque scope")
        self.scope = scope
        self.events = deque()
        self.last_ts = None
        self.incomplete = False
        self.paused = False
        self.alert_latched = False

    def ingest(self, event: Event):
        if self.paused:
            return False
        if (event.scope != self.scope or not OPAQUE.fullmatch(event.file_id)
            or event.kind not in KINDS or not math.isfinite(event.ts)
            or event.ts < 0 or (self.last_ts is not None and event.ts < self.last_ts)):
            self.incomplete = True
            return False
        self.last_ts = event.ts
        while self.events and self.events[0].ts <= event.ts - WINDOW:
            self.events.popleft()
        if len(self.events) >= MAX_EVENTS:
            self.events.popleft()
            self.incomplete = True
        self.events.append(event)
        _, files, destructive = self._counts()
        if files >= 40 and destructive >= 20:
            self.alert_latched = True
        return True

    def _counts(self):
        n = len(self.events)
        files = len({e.file_id for e in self.events})
        destructive = sum(e.kind in {"renamed", "removed"} for e in self.events)
        return n, files, destructive

    def mark_gap(self):
        self.incomplete = True

    def pause(self):
        self.paused = True

    def assess(self):
        n, files, destructive = self._counts()
        reasons = []
        if files >= 40:
            reasons.append("many distinct files changed in the observation window")
        if destructive >= 20:
            reasons.append("multiple rename/removal events")
        if self.alert_latched:
            reasons.append("earlier correlated burst remains unresolved")
        if self.incomplete:
            reasons.append("coverage incomplete; cannot infer safety")
        if self.paused:
            reasons.append("observation paused")
        if self.alert_latched or (files >= 40 and destructive >= 20):
            level = "urgent_review"
        elif reasons:
            level = "review"
        else:
            level = "no_threshold_signal"
        actions = (
            "Pause this application's queued write operations if any; do not stop unrelated processes.",
            "Check whether an expected bulk operation explains changes.",
            "If compromise is plausible, seek authorized incident response; consider coordinated network isolation.",
            "Use trusted OS or installed security scanner; this signal is not malware identification.",
            "Protect offline/versioned backups; do not sync suspected changes over known-good copies.",
            "Preserve evidence and request approval before any isolation or restoration.",
        ) if level != "no_threshold_signal" else (
            "No threshold signal observed. Malware, theft, and slow changes remain unverified.",
        )
        return Alert(level, n, files, destructive, tuple(reasons), self.incomplete, actions)

@dataclass(frozen=True)
class Proposal:
    """Review record only: never an execution capability."""
    proposal_id: str
    target_id: str
    operation: str
    reason: str
    status: str = "proposed"

def decision(proposal: Proposal, *, approve: bool, proposal_id: str, target_id: str):
    if (proposal.status != "proposed" or proposal.proposal_id != proposal_id
        or proposal.target_id != target_id or not OPAQUE.fullmatch(proposal_id)
        or not OPAQUE.fullmatch(target_id) or proposal.operation not in {"isolation_review", "recovery_review"}):
        raise ValueError("stale, foreign, or invalid proposal")
    # Approval records a human decision, not file permission or an executed action.
    return Proposal(proposal.proposal_id, proposal.target_id, proposal.operation,
                    proposal.reason, "approved_for_manual_review" if approve else "declined")

class ReviewLedger:
    """In-memory proposal review only; no filesystem action, no external callback."""
    def __init__(self, scope: str):
        if not OPAQUE.fullmatch(scope):
            raise ValueError("invalid scope")
        self.scope = scope
        self._records = {}

    def add(self, scope: str, proposal: Proposal):
        if (scope != self.scope or not OPAQUE.fullmatch(proposal.proposal_id)
            or not OPAQUE.fullmatch(proposal.target_id)
            or proposal.proposal_id in self._records
            or proposal.status != "proposed"
            or proposal.operation not in {"isolation_review", "recovery_review"}
            or len(self._records) >= 100):
            raise ValueError("invalid or duplicate proposal")
        self._records[proposal.proposal_id] = proposal

    def resolve(self, scope: str, proposal_id: str, target_id: str, *, approve: bool):
        if scope != self.scope or proposal_id not in self._records or type(approve) is not bool:
            raise ValueError("unknown or invalid review")
        p = decision(self._records[proposal_id], approve=approve, proposal_id=proposal_id, target_id=target_id)
        self._records[proposal_id] = p
        return p
