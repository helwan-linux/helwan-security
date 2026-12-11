"""Runs the checks, isolates failures, and builds the final result object."""
import json
import os
import time
from datetime import datetime
from pathlib import Path

from core import models
from core.checks import ALL_CHECKS
from core.context import Context, Cancelled, system_info
from core.models import Finding, ERROR

DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "hel-sec-audit"
CONF_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "hel-sec-audit"


class ScanResult:
    def __init__(self, findings, info, ports, profile, started, duration, is_root, online):
        self.findings = findings
        self.info = info
        self.ports = ports
        self.profile = profile
        self.started = started
        self.duration = duration
        self.is_root = is_root
        self.online = online
        self.score = models.compute_score(findings)
        self.grade = models.grade(self.score)
        self.coverage = models.coverage(findings)
        self.counts = models.counts(findings)

    def to_dict(self):
        return {"version": 2, "started": self.started, "duration": round(self.duration, 1), "profile": self.profile,
                "root": self.is_root, "online": self.online, "score": self.score, "grade": self.grade,
                "coverage": self.coverage, "counts": self.counts, "system": self.info, "ports": self.ports,
                "findings": [f.to_dict() for f in self.findings]}

    @staticmethod
    def from_dict(d):
        r = ScanResult([Finding.from_dict(f) for f in d.get("findings", [])], d.get("system", {}),
                       d.get("ports", []), d.get("profile", "quick"), d.get("started", ""),
                       d.get("duration", 0), d.get("root", False), d.get("online", False))
        return r


class Scanner:
    def __init__(self, profile="quick", online=True, disabled=(), cancel_flag=None):
        self.ctx = Context(profile, online, cancel_flag)
        self.disabled = set(disabled)
        self.checks = [c() for c in ALL_CHECKS if c.id not in self.disabled and (self.ctx.full or not c.full_only)]

    def run(self, progress=None, on_finding=None):
        """progress(done, total, check_title); on_finding(Finding)."""
        t0 = time.time()
        findings, total = [], len(self.checks)
        for i, chk in enumerate(self.checks):
            if progress:
                progress(i, total, chk.title)
            try:
                self.ctx.check_cancel()
                out = chk.run(self.ctx)
            except Cancelled:
                raise
            except Exception as exc:     # one broken check must never kill a scan
                out = [Finding("err." + chk.id, chk.category, chk.title + " could not run", ERROR, "info",
                               "%s: %s" % (type(exc).__name__, exc))]
            for f in out:
                findings.append(f)
                if on_finding:
                    on_finding(f)
        if progress:
            progress(total, total, "Done")
        sev = {k: i for i, k in enumerate(models.SEV_ORDER)}
        order = {"fail": 0, "warn": 1, "error": 2, "skip": 3, "info": 4, "pass": 5}
        findings.sort(key=lambda f: (order.get(f.status, 9), sev.get(f.severity, 9)))
        return ScanResult(findings, system_info(self.ctx), self.ctx.artifacts.get("ports", []), self.ctx.profile,
                          datetime.now().strftime("%Y-%m-%d %H:%M:%S"), time.time() - t0, self.ctx.is_root,
                          self.ctx.online)


# ---- persistence: settings and history -------------------------------------
DEFAULT_SETTINGS = {"disabled": [], "online": True, "theme": "dark", "profile": "quick"}


def load_settings():
    try:
        with open(CONF_DIR / "settings.json") as fh:
            return {**DEFAULT_SETTINGS, **json.load(fh)}
    except (OSError, ValueError):
        return dict(DEFAULT_SETTINGS)


def save_settings(s):
    try:
        CONF_DIR.mkdir(parents=True, exist_ok=True)
        with open(CONF_DIR / "settings.json", "w") as fh:
            json.dump(s, fh, indent=2)
    except OSError:
        pass


def save_history(result):
    try:
        d = DATA_DIR / "history"
        d.mkdir(parents=True, exist_ok=True)
        name = result.started.replace(":", "").replace("-", "").replace(" ", "_") + ".json"
        with open(d / name, "w") as fh:
            json.dump(result.to_dict(), fh)
        files = sorted(d.glob("*.json"))
        for old in files[:-60]:
            old.unlink()
    except OSError:
        pass


def load_history(limit=30):
    d = DATA_DIR / "history"
    out = []
    for f in sorted(d.glob("*.json"))[-limit:]:
        try:
            with open(f) as fh:
                out.append(ScanResult.from_dict(json.load(fh)))
        except (OSError, ValueError):
            pass
    return out


def diff(prev, cur):
    """Issues fixed / new between two results (by stable key)."""
    p = {f.key for f in prev.findings if f.is_issue}
    c = {f.key for f in cur.findings if f.is_issue}
    return sorted(p - c), sorted(c - p)
