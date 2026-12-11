"""Malware defence tooling, package integrity and browser configuration."""
import configparser
import glob
import json
import os
import re
import time


from core import utils
from core.models import ok, bad, warn, skip, info
from .base import Check

CAT_AV = "Malware Defense & Integrity"
CAT_BR = "Browser Privacy"


class AntivirusCheck(Check):
    id = "antivirus"
    title = "Malware defence"
    category = CAT_AV

    def run(self, ctx):
        res = []
        clam = utils.which("clamscan") or utils.which("clamdscan")
        if not clam:
            res.append(warn("av.clamav", CAT_AV, "No antivirus scanner installed", "low",
                            "Linux malware is rarer than on Windows, but you can still carry/forward infected files, "
                            "and an on-demand scanner is the only way to find them.",
                            "Install ClamAV.", ["sudo pacman -S clamav && sudo freshclam",
                                                "sudo apt install clamav && sudo freshclam"]))
        else:
            dbs = glob.glob("/var/lib/clamav/*.cvd") + glob.glob("/var/lib/clamav/*.cld") + glob.glob("/var/lib/clamav/*.cvd")
            if not dbs:
                res.append(warn("av.clamav", CAT_AV, "ClamAV has no virus database", "medium",
                                "ClamAV is installed but cannot detect anything until signatures are downloaded.",
                                "Download signatures.", ["sudo freshclam"]))
            else:
                age = (time.time() - max(os.path.getmtime(d) for d in dbs)) / 86400
                if age > 7:
                    res.append(warn("av.clamav", CAT_AV, "ClamAV signatures are %d days old" % age, "medium",
                                    "Old signatures miss new malware.", "Update.", ["sudo freshclam"]))
                else:
                    res.append(ok("av.clamav", CAT_AV, "ClamAV signatures are current", "Updated %d day(s) ago." % age))
            st = utils.service_state("clamav-freshclam")
            if st not in (None, "active", "missing"):
                res.append(warn("av.freshclam", CAT_AV, "ClamAV auto-update service not running", "low",
                                "Signatures will not stay up to date.", "Enable the updater.",
                                ["sudo systemctl enable --now clamav-freshclam"]))
        tools = [t for t in ("rkhunter", "chkrootkit", "lynis", "aide", "debsums") if utils.which(t)]
        res.append(info("av.tools", CAT_AV, "Extra audit tools: " + (", ".join(tools) if tools else "none"),
                        "rkhunter/chkrootkit (rootkits), aide (file integrity) and lynis (audit) complement this scan."))
        return res


class IntegrityCheck(Check):
    id = "integrity"
    title = "Package integrity"
    category = CAT_AV
    full_only = True

    def run(self, ctx):
        res = []
        if ctx.pm == "pacman":
            rc, out, err = utils.run(["pacman", "-Qkk"], timeout=600)
            # lines: "warning: pkg: /usr/bin/foo (SHA256 checksum mismatch)"; skip config/backup noise
            bad_files = []
            for l in (out + err).splitlines():
                if "checksum mismatch" in l.lower() and re.search(r": /(usr|bin|sbin|lib|lib64|boot|opt)/", l):
                    if "backup file" in l.lower():
                        continue
                    bad_files.append(l.replace("warning: ", ""))
            if bad_files:
                res.append(bad("int.pacman", CAT_AV, "%d system file(s) differ from their package" % len(bad_files),
                               "high", "Files in system directories no longer match the checksum recorded by the package. "
                               "That is what trojaned binaries look like - but also what manual edits or 'pacman -Syu' "
                               "interrupted midway look like.",
                               "Reinstall the owning package, then investigate how the file changed.",
                               ["sudo pacman -S <package>"], evidence=bad_files[:30]))
            else:
                res.append(ok("int.pacman", CAT_AV, "Installed program files match their packages",
                              "pacman -Qkk verified checksums of every package file."))
        elif ctx.pm == "apt":
            if utils.which("debsums"):
                rc, out, _ = utils.run(["debsums", "-c"], timeout=600)
                files = [l for l in out.splitlines() if l.startswith("/") and not l.startswith("/etc/")]
                if files:
                    res.append(bad("int.debsums", CAT_AV, "%d file(s) differ from their package" % len(files), "high",
                                   "debsums found modified program files.", "Reinstall the owning packages.",
                                   ["sudo apt install --reinstall <package>"], evidence=files[:30]))
                else:
                    res.append(ok("int.debsums", CAT_AV, "Installed program files match their packages"))
            else:
                res.append(skip("int.debsums", CAT_AV, "Package integrity", "Install 'debsums' to verify file checksums."))
        else:
            res.append(skip("int.pkg", CAT_AV, "Package integrity", "No supported package manager."))
        return res


class BrowserCheck(Check):
    id = "browsers"
    title = "Browser privacy & safety"
    category = CAT_BR

    def run(self, ctx):
        res = []
        found = False
        for name, home in ctx.user_homes():
            found |= self._firefox(home, res)
            found |= self._chromium(home, res)
        if not found:
            res.append(info("br.none", CAT_BR, "No browser profiles found",
                            "Firefox/Chromium-family profiles were not found in the scanned home directories."))
        return res

    def _firefox(self, home, res):
        roots = [".mozilla/firefox", "snap/firefox/common/.mozilla/firefox", ".var/app/org.mozilla.firefox/.mozilla/firefox",
                 ".librewolf", ".var/app/io.gitlab.librewolf-community/.librewolf"]
        profs = []
        for r in roots:
            base = os.path.join(home, r)
            ini = os.path.join(base, "profiles.ini")
            if os.path.exists(ini):
                cp = configparser.RawConfigParser()
                try:
                    cp.read(ini)
                except configparser.Error:
                    continue
                for s in cp.sections():
                    if s.startswith("Profile") and cp.has_option(s, "Path"):
                        p = cp.get(s, "Path")
                        if cp.get(s, "IsRelative", fallback="1") == "1":
                            p = os.path.join(base, p)
                        if os.path.isdir(p):
                            profs.append(p)
        if not profs:
            return False
        for prof in profs[:2]:
            prefs = {}
            for f in ("prefs.js", "user.js"):
                for l in (utils.read(os.path.join(prof, f)) or "").splitlines():
                    m = re.match(r'\s*user_pref\("([^"]+)",\s*(.+?)\);', l)
                    if m:
                        prefs[m.group(1)] = m.group(2).strip().strip('"')
            tag = os.path.basename(prof)
            if prefs.get("dom.security.https_only_mode") == "true":
                res.append(ok("br.ff_https." + tag, CAT_BR, "Firefox HTTPS-Only mode on", tag))
            else:
                res.append(warn("br.ff_https." + tag, CAT_BR, "Firefox HTTPS-Only mode is off", "low",
                                "Plain HTTP pages can be read or altered on the network. (Profile %s)" % tag,
                                "Settings > Privacy & Security > HTTPS-Only Mode."))
            cat = prefs.get("browser.contentblocking.category", "standard")
            if prefs.get("privacy.trackingprotection.enabled") == "false" or cat == "custom" and \
                    prefs.get("privacy.trackingprotection.enabled") != "true":
                res.append(warn("br.ff_tp." + tag, CAT_BR, "Firefox tracking protection disabled", "low",
                                "Trackers and fingerprinters are not blocked.", "Enable Enhanced Tracking Protection."))
            else:
                res.append(ok("br.ff_tp." + tag, CAT_BR, "Firefox tracking protection on", "Mode: " + cat))
            trr = prefs.get("network.trr.mode", "0")
            if trr in ("2", "3"):
                res.append(ok("br.ff_doh." + tag, CAT_BR, "Firefox encrypted DNS on", "DoH mode " + trr))
            else:
                res.append(info("br.ff_doh." + tag, CAT_BR, "Firefox encrypted DNS not forced",
                                "DNS lookups may be visible to your network (default mode)."))
            if prefs.get("browser.safebrowsing.malware.enabled") == "false" or \
                    prefs.get("browser.safebrowsing.phishing.enabled") == "false":
                res.append(bad("br.ff_sb." + tag, CAT_BR, "Firefox phishing/malware protection disabled", "high",
                               "Dangerous sites will not be flagged.", "Re-enable Safe Browsing in Privacy & Security."))
        return True

    def _chromium(self, home, res):
        cands = {"Chrome": ".config/google-chrome", "Chromium": ".config/chromium",
                 "Brave": ".config/BraveSoftware/Brave-Browser", "Edge": ".config/microsoft-edge",
                 "Vivaldi": ".config/vivaldi"}
        any_ = False
        for label, rel in cands.items():
            f = os.path.join(home, rel, "Default", "Preferences")
            txt = utils.read(f, 20_000_000)
            if not txt:
                continue
            try:
                p = json.loads(txt)
            except ValueError:
                continue
            any_ = True
            sb = p.get("safebrowsing", {})
            if sb.get("enabled") is False:
                res.append(bad("br.%s_sb" % label, CAT_BR, "%s Safe Browsing disabled" % label, "high",
                               "Phishing and malware sites will not be blocked.", "Enable in Settings > Privacy and security."))
            elif sb.get("enhanced"):
                res.append(ok("br.%s_sb" % label, CAT_BR, "%s Enhanced Safe Browsing on" % label))
            else:
                res.append(ok("br.%s_sb" % label, CAT_BR, "%s Safe Browsing on" % label))
            ck = p.get("profile", {}).get("cookie_controls_mode")
            if ck == 0:
                res.append(warn("br.%s_ck" % label, CAT_BR, "%s allows third-party cookies" % label, "low",
                                "Cross-site tracking cookies are accepted.", "Block third-party cookies in settings."))
            doh = p.get("dns_over_https", {}).get("mode")
            if doh == "off":
                res.append(info("br.%s_doh" % label, CAT_BR, "%s secure DNS off" % label,
                                "DNS lookups are sent unencrypted."))
        return any_
