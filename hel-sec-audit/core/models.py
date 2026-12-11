"""Data model shared by the scanner, the GUI and the reports."""
import math
import re
from dataclasses import dataclass, field, asdict

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_WEIGHT = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}

PASS, FAIL, WARN, INFO, SKIP, ERROR = "pass", "fail", "warn", "info", "skip", "error"
ISSUE_STATES = (FAIL, WARN)


@dataclass
class Finding:
    key: str                 # stable id, e.g. "ssh.permit_root_login"
    category: str
    title: str
    status: str
    severity: str = "info"
    summary: str = ""
    evidence: list = field(default_factory=list)
    remediation: str = ""
    fix: list = field(default_factory=list)   # shell commands the user can copy
    refs: list = field(default_factory=list)

    @property
    def is_issue(self):
        return self.status in ISSUE_STATES

    def to_dict(self):
        return asdict(self)

    @staticmethod
    def from_dict(d):
        names = Finding.__dataclass_fields__.keys()
        return Finding(**{k: v for k, v in d.items() if k in names})


def ok(key, category, title, summary="", evidence=None, severity="info"):
    return Finding(key, category, title, PASS, severity, summary, evidence or [])


def bad(key, category, title, severity, summary, remediation="", fix=None,
        evidence=None, refs=None, status=FAIL):
    return Finding(key, category, title, status, severity, summary,
                   evidence or [], remediation, fix or [], refs or [])


def warn(key, category, title, severity, summary, remediation="", fix=None,
         evidence=None, refs=None):
    return bad(key, category, title, severity, summary, remediation, fix,
               evidence, refs, status=WARN)


def skip(key, category, title, reason):
    return Finding(key, category, title, SKIP, "info", reason)


def info(key, category, title, summary="", evidence=None):
    return Finding(key, category, title, INFO, "info", summary, evidence or [])


def compute_score(findings):
    """0-100. Skipped/unknown controls never count as passes or failures."""
    penalty = 0.0
    for f in findings:
        if f.status == FAIL:
            penalty += SEV_WEIGHT.get(f.severity, 0)
        elif f.status == WARN:
            penalty += SEV_WEIGHT.get(f.severity, 0) * 0.4
    return max(0, min(100, round(100 * math.exp(-penalty / 110.0))))


def grade(score):
    for limit, g in ((90, "A"), (80, "B"), (65, "C"), (50, "D")):
        if score >= limit:
            return g
    return "F"


def coverage(findings):
    """Share of controls that could actually be verified."""
    relevant = [f for f in findings if f.status != INFO]
    if not relevant:
        return 100
    verified = [f for f in relevant if f.status not in (SKIP, ERROR)]
    return round(100 * len(verified) / len(relevant))


def counts(findings):
    c = {s: 0 for s in SEV_ORDER}
    for f in findings:
        if f.is_issue:
            c[f.severity] = c.get(f.severity, 0) + 1
    return c


def slug(text):
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
