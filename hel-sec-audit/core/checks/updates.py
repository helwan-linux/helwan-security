"""Pending updates, reboot-needed, last update age, and real CVE lookups for installed packages."""
import glob
import json
import os
import platform
import re
import time
import urllib.request

from core import utils
from core.models import ok, bad, warn, skip, info
from .base import Check

CAT = "Updates & Vulnerabilities"
TRACKER = "https://security.archlinux.org/issues/all.json"
SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Unknown": 4}
SEV_MAP = {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low", "Unknown": "low"}


# ---- pacman-compatible version comparison (rpmvercmp port) -----------------
def _split(v):
    epoch, rel = "0", ""
    if ":" in v:
        epoch, v = v.split(":", 1)
    if "-" in v:
        v, rel = v.rsplit("-", 1)
    return epoch, v, rel


def _rpmvercmp(a, b):
    if a == b:
        return 0
    ta = re.findall(r"[0-9]+|[a-zA-Z]+", a)
    tb = re.findall(r"[0-9]+|[a-zA-Z]+", b)
    for x, y in zip(ta, tb):
        xn, yn = x.isdigit(), y.isdigit()
        if xn and yn:
            if int(x) != int(y):
                return 1 if int(x) > int(y) else -1
        elif xn != yn:
            return 1 if xn else -1
        elif x != y:
            return 1 if x > y else -1
    if len(ta) == len(tb):
        return 0
    longer_is_a = len(ta) > len(tb)
    nxt = (ta if longer_is_a else tb)[min(len(ta), len(tb))]
    longer_newer = nxt.isdigit()          # 1.0.1 > 1.0 ; 1.0a < 1.0
    if longer_is_a:
        return 1 if longer_newer else -1
    return -1 if longer_newer else 1


def vercmp(a, b):
    ea, va, ra = _split(a)
    eb, vb, rb = _split(b)
    for x, y in ((ea, eb), (va, vb)):
        c = _rpmvercmp(x, y)
        if c:
            return c
    if ra and rb:
        return _rpmvercmp(ra, rb)
    return 0


def analyse_tracker(issues, installed):
    """issues: list of AVG dicts from security.archlinux.org; installed: {pkg: version}.
    Returns list of dicts for vulnerable installed packages."""
    out = {}
    for avg in issues:
        if avg.get("status") != "Vulnerable":
            continue
        fixed = avg.get("fixed")
        affected = avg.get("affected") or ""
        for pkg in avg.get("packages", []):
            ver = installed.get(pkg)
            if not ver:
                continue
            if fixed:
                vuln = vercmp(ver, fixed) < 0
            else:
                vuln = vercmp(ver, affected) <= 0 if affected else True
            if not vuln:
                continue
            e = out.setdefault(pkg, {"pkg": pkg, "version": ver, "cves": set(), "avgs": [], "sev": "Unknown",
                                     "fixed": set(), "type": set()})
            e["cves"].update(avg.get("issues", []))
            e["avgs"].append(avg.get("name", ""))
            if avg.get("type"):
                e["type"].add(avg["type"])
            if fixed:
                e["fixed"].add(fixed)
            if SEV_RANK.get(avg.get("severity", "Unknown"), 4) < SEV_RANK.get(e["sev"], 4):
                e["sev"] = avg.get("severity", "Unknown")
    return sorted(out.values(), key=lambda e: (SEV_RANK.get(e["sev"], 4), e["pkg"]))


class UpdatesCheck(Check):
    id = "updates"
    title = "System updates"
    category = CAT

    def run(self, ctx):
        res = []
        if ctx.pm == "pacman":
            res += self._pacman(ctx)
        elif ctx.pm == "apt":
            res += self._apt(ctx)
        elif ctx.pm == "dnf":
            res += self._dnf(ctx)
        else:
            res.append(skip("upd.pm", CAT, "Pending updates", "No supported package manager (pacman/apt/dnf) found."))
        res += self._reboot(ctx)
        return res

    # -- helpers
    def _age_finding(self, key, days, what):
        if days is None:
            return None
        if days > 60:
            return bad(key, CAT, "System not updated for %d days" % days, "high",
                       "The last %s was %d days ago; known vulnerabilities pile up quickly." % (what, days),
                       "Update now.", ["sudo pacman -Syu   # Arch", "sudo apt update && sudo apt upgrade   # Debian/Ubuntu"])
        if days > 14:
            return warn(key, CAT, "Last update was %d days ago" % days, "medium",
                        "Updates were installed %d days ago." % days, "Update soon.")
        return ok(key, CAT, "Recently updated", "Last update %d day(s) ago." % days)

    def _pacman(self, ctx):
        res = []
        dbs = glob.glob("/var/lib/pacman/sync/*.db")
        db_age = None
        if dbs:
            db_age = (time.time() - max(os.path.getmtime(d) for d in dbs)) / 86400
        if utils.which("checkupdates"):
            rc, out, err = utils.run(["checkupdates"], timeout=90)
            lines = [l for l in out.splitlines() if l.strip()]
            fresh = True
            if rc not in (0, 2):
                lines, fresh = None, False
        else:
            rc, out, err = utils.run(["pacman", "-Qu"], timeout=30)
            lines = [l for l in out.splitlines() if l.strip()] if rc in (0, 1) else None
            fresh = False
        if lines is None:
            res.append(skip("upd.pending", CAT, "Pending updates", "Could not query pacman: " + (err or "").strip()[:120]))
        elif lines:
            sev = "high" if len(lines) > 25 or (db_age or 0) > 30 else "medium"
            res.append(bad("upd.pending", CAT, "%d package update(s) pending" % len(lines), sev,
                           "Updates are available. Security fixes ship through these updates.",
                           "Run a full system upgrade.", ["sudo pacman -Syu"], evidence=lines[:25]))
        else:
            res.append(ok("upd.pending", CAT, "No pending package updates",
                          "checkupdates synced a temporary database." if fresh else
                          "Based on the last sync of your local database."))
        if not fresh and db_age is not None and db_age > 3:
            res.append(warn("upd.db_age", CAT, "Package database is %d days old" % db_age, "low",
                            "pacman -Qu only knows about updates as of the last sync, so newer ones may be invisible.",
                            "Install pacman-contrib (checkupdates) or run pacman -Sy before scanning.",
                            ["sudo pacman -S pacman-contrib"]))
        log = utils.read("/var/log/pacman.log") or ""
        days = None
        for l in reversed(log.splitlines()[-4000:]):
            if "[ALPM] upgraded" in l or "[ALPM] installed" in l:
                m = re.match(r"\[(\d{4}-\d{2}-\d{2})T", l) or re.match(r"\[(\d{4}-\d{2}-\d{2})", l)
                if m:
                    days = int((time.time() - time.mktime(time.strptime(m.group(1), "%Y-%m-%d"))) / 86400)
                break
        f = self._age_finding("upd.last", days, "package upgrade")
        if f:
            res.append(f)
        res += self._cve_arch(ctx)
        return res

    def _apt(self, ctx):
        res = []
        rc, out, err = utils.run(["apt", "list", "--upgradable"], timeout=40)
        if rc != 0:
            return [skip("upd.pending", CAT, "Pending updates", "apt failed: " + err.strip()[:120])]
        lines = [l for l in out.splitlines() if "/" in l and "upgradable" in l]
        sec = [l for l in lines if "-security" in l]
        if sec:
            res.append(bad("upd.security", CAT, "%d SECURITY update(s) pending" % len(sec), "high",
                           "These updates come from the distribution's security repository.",
                           "Install them now.", ["sudo apt update && sudo apt upgrade"],
                           evidence=[l.split("/")[0] + "  " + l.split(" ", 2)[1] if " " in l else l for l in sec[:25]]))
        else:
            res.append(ok("upd.security", CAT, "No pending security updates",
                          "Based on the package lists last downloaded."))
        other = len(lines) - len(sec)
        if other > 0:
            res.append(warn("upd.pending", CAT, "%d regular update(s) pending" % other,
                            "medium" if other > 30 else "low", "Non-security updates are waiting.",
                            "Upgrade when convenient.", ["sudo apt upgrade"],
                            evidence=[l.split("/")[0] for l in lines if "-security" not in l][:25]))
        stamp = "/var/lib/apt/periodic/update-success-stamp"
        age = None
        for p in (stamp, "/var/lib/apt/lists"):
            if os.path.exists(p):
                age = (time.time() - os.path.getmtime(p)) / 86400
                break
        if age is not None and age > 3:
            res.append(warn("upd.db_age", CAT, "Package lists are %d days old" % age, "low",
                            "apt only knows about updates as of its last refresh.", "Run apt update.",
                            ["sudo apt update"]))
        hist = utils.read("/var/log/apt/history.log") or ""
        m = re.findall(r"Start-Date: (\d{4}-\d{2}-\d{2})", hist)
        days = int((time.time() - time.mktime(time.strptime(m[-1], "%Y-%m-%d"))) / 86400) if m else None
        f = self._age_finding("upd.last", days, "apt operation")
        if f:
            res.append(f)
        if os.path.exists("/usr/bin/unattended-upgrade"):
            res.append(ok("upd.auto", CAT, "Automatic security updates installed"))
        else:
            res.append(info("upd.auto", CAT, "Automatic security updates not installed",
                            "Install unattended-upgrades to apply security fixes automatically."))
        if utils.which("debsecan"):
            rc, out, _ = utils.run(["debsecan", "--suite", (utils.read("/etc/os-release") or "").split("VERSION_CODENAME=")[-1].split()[0]
                                    if "VERSION_CODENAME=" in (utils.read("/etc/os-release") or "") else "stable",
                                    "--only-fixed"], timeout=60)
            cves = [l for l in out.splitlines() if l.startswith("CVE-")]
            if cves:
                res.append(bad("upd.cve", CAT, "%d known CVE(s) with fixes available" % len(cves), "high",
                               "debsecan matched installed packages against the Debian security tracker.",
                               "Upgrade the affected packages.", ["sudo apt upgrade"], evidence=cves[:25]))
            elif rc == 0:
                res.append(ok("upd.cve", CAT, "debsecan: no fixable CVEs"))
        return res

    def _dnf(self, ctx):
        rc, out, err = utils.run(["dnf", "-q", "check-update"], timeout=90)
        if rc == 100:
            pk = [l.split()[0] for l in out.splitlines() if l.strip() and not l.startswith(("Obsoleting", "Security"))
                  and len(l.split()) >= 3]
            return [bad("upd.pending", CAT, "%d update(s) pending" % len(pk), "medium",
                        "Updates are available.", "Upgrade.", ["sudo dnf upgrade --refresh"], evidence=pk[:25])]
        if rc == 0:
            return [ok("upd.pending", CAT, "No pending updates")]
        return [skip("upd.pending", CAT, "Pending updates", "dnf failed: " + err.strip()[:120])]

    def _reboot(self, ctx):
        if os.path.exists("/var/run/reboot-required"):
            pk = (utils.read("/var/run/reboot-required.pkgs") or "").split()
            return [warn("upd.reboot", CAT, "Reboot required to finish updates", "medium",
                         "Updated packages (kernel/libc) are not active until you reboot.", "Reboot soon.",
                         ["sudo reboot"], evidence=pk[:10])]
        running = platform.release()
        if ctx.pm == "pacman" and os.path.isdir("/usr/lib/modules") and not os.path.isdir("/usr/lib/modules/" + running):
            return [warn("upd.reboot", CAT, "Running kernel was replaced - reboot needed", "medium",
                         "Running kernel %s no longer exists on disk: a newer kernel is installed but not active." % running,
                         "Reboot.", ["sudo reboot"])]
        return [ok("upd.reboot", CAT, "No reboot pending", "Running kernel %s" % running)]

    # -- CVE lookup (Arch Linux Security Tracker, public data; nothing about you is sent)
    def _cve_arch(self, ctx):
        if not ctx.online:
            return [info("upd.cve", CAT, "CVE lookup skipped", "Online lookups are disabled in Settings.")]
        rc, out, _ = utils.run(["pacman", "-Q"], timeout=30)
        if rc != 0:
            return [skip("upd.cve", CAT, "Known vulnerabilities (CVE)", "Could not list installed packages.")]
        installed = dict(l.split(None, 1) for l in out.splitlines() if len(l.split()) == 2)
        try:
            req = urllib.request.Request(TRACKER, headers={"User-Agent": "hel-sec-audit"})
            with urllib.request.urlopen(req, timeout=25) as r:
                issues = json.loads(r.read().decode("utf-8"))
        except Exception as exc:
            return [skip("upd.cve", CAT, "Known vulnerabilities (CVE)",
                         "Could not reach security.archlinux.org (%s)." % type(exc).__name__)]
        return self.cve_findings(analyse_tracker(issues, installed), len(installed))

    @staticmethod
    def cve_findings(vulns, total):
        if not vulns:
            return [ok("upd.cve", CAT, "No known CVEs in installed packages",
                       "%d packages matched against the Arch Security Tracker." % total)]
        res = []
        top = vulns[0]["sev"]
        ev = []
        for v in vulns[:40]:
            fix = ("fixed in " + sorted(v["fixed"])[-1]) if v["fixed"] else "no fix released yet"
            ev.append("%s %s  [%s]  %s  (%s)" % (v["pkg"], v["version"], v["sev"], ", ".join(sorted(v["cves"])[:4]), fix))
        fixable = [v for v in vulns if v["fixed"]]
        res.append(bad("upd.cve", CAT, "%d installed package(s) have known CVEs" % len(vulns),
                       SEV_MAP.get(top, "medium"),
                       "%d have a patched version available; %d are still waiting for a fix upstream."
                       % (len(fixable), len(vulns) - len(fixable)),
                       "Upgrade the packages that have a fix; for the rest consider mitigations or removing them.",
                       ["sudo pacman -Syu"], evidence=ev, refs=["https://security.archlinux.org"]))
        return res
