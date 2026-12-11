"""Compromise indicators: preload hijack, suspicious processes, persistence, brute-force activity."""
import glob
import os
import re
import stat
import time

import psutil

from core import utils
from core.models import ok, bad, warn, skip, info
from .base import Check

CAT = "Threat Indicators"
SUSPICIOUS = re.compile(
    r"(curl|wget)[^#\n]*\|\s*(ba|z|da)?sh|/dev/tcp/|bash\s+-i\s*>?&|nc(at)?\s+(-\w*e|--exec)|base64\s+(-d|--decode)[^#\n]*\|\s*(ba)?sh|"
    r"python\w*\s+-c\s+['\"].*socket|perl\s+-e\s+['\"].*socket|mkfifo\s+/tmp|(\s|^)/(tmp|dev/shm|var/tmp)/\S+\s*(&|;|$)|"
    r"chmod\s+\+x\s+/(tmp|dev/shm|var/tmp)|xmrig|minerd|stratum\+tcp", re.I)
MINERS = {"xmrig", "xmr-stak", "minerd", "cpuminer", "ccminer", "kdevtmpfsi", "kinsing", "ethminer", "nanominer",
          "cgminer", "bfgminer", "minergate", "cryptonight", "dero-miner", "lolminer", "phoenixminer", "nbminer"}
SHELLS = {"bash", "sh", "dash", "zsh", "nc", "ncat", "netcat", "socat", "perl", "python", "python3", "ruby", "php"}
TMP_PATHS = ("/tmp/", "/dev/shm/", "/var/tmp/")


def scan_text_for_persistence(path):
    txt = utils.read(path, 500_000)
    if not txt:
        return []
    hits = []
    for n, line in enumerate(txt.splitlines(), 1):
        s = line.strip()
        if s and not s.startswith("#") and SUSPICIOUS.search(s):
            hits.append("%s:%d: %s" % (path, n, s[:160]))
    return hits


class ThreatCheck(Check):
    id = "threats"
    title = "Threat indicators"
    category = CAT

    def run(self, ctx):
        res = []
        res += self._preload()
        res += self._processes(ctx)
        res += self._connections()
        res += self._persistence(ctx)
        res += self._promisc()
        res += self._bruteforce(ctx)
        return res

    def _preload(self):
        txt = utils.read("/etc/ld.so.preload")
        if txt and txt.strip():
            return [bad("thr.ld_preload", CAT, "/etc/ld.so.preload is set", "critical",
                        "This file forces a library into EVERY program. Rootkits use it to hide processes and files. "
                        "It is almost never used legitimately on desktops.",
                        "Inspect the listed library. If you did not create it, treat the system as compromised.",
                        ["cat /etc/ld.so.preload", "pacman -Qo <library>   # or: dpkg -S <library>"],
                        evidence=[l for l in txt.splitlines() if l.strip()][:10])]
        return [ok("thr.ld_preload", CAT, "No global library preloading")]

    def _processes(self, ctx):
        susp, deleted_sys, miners, nosandbox, denied, total = [], [], [], [], 0, 0
        for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "username"]):
            total += 1
            try:
                name = (p.info["name"] or "").lower()
                exe = p.info["exe"]
                cmd = p.info["cmdline"] or []
            except psutil.Error:
                continue
            if exe is None:
                try:
                    p.exe()
                except psutil.AccessDenied:
                    denied += 1
                except psutil.Error:
                    pass
            if name in MINERS or (cmd and os.path.basename(cmd[0]).lower() in MINERS):
                miners.append("pid %d %s" % (p.info["pid"], " ".join(cmd)[:100]))
            if exe:
                deleted = exe.endswith(" (deleted)")
                path = exe.replace(" (deleted)", "")
                if path.startswith(TMP_PATHS):
                    susp.append("pid %d (%s) runs from %s" % (p.info["pid"], p.info["username"], exe))
                elif deleted:
                    if path.startswith(("/usr/", "/bin/", "/sbin/", "/opt/", "/lib")):
                        deleted_sys.append("pid %d %s" % (p.info["pid"], path))
                    else:
                        susp.append("pid %d (%s) runs a deleted binary: %s" % (p.info["pid"], p.info["username"], exe))
            if cmd and not (exe or "").startswith(TMP_PATHS):
                scripts = [a for a in cmd[:3] if a.startswith(TMP_PATHS)]
                if scripts and re.match(r"(ba|da|z)?sh$|python[\d.]*$|perl$|ruby$|node$", os.path.basename(cmd[0])):
                    susp.append("pid %d (%s) runs script %s" % (p.info["pid"], p.info["username"], scripts[0]))
            if name in ("chrome", "chromium", "brave", "google-chrome", "msedge") and "--no-sandbox" in cmd:
                nosandbox.append("pid %d" % p.info["pid"])
        res = []
        if miners:
            res.append(bad("thr.miner", CAT, "Cryptocurrency miner process detected", "critical",
                           "A process with a known miner name is running.", "Kill it and find how it got there.",
                           ["sudo kill -9 <pid>"], evidence=miners[:10]))
        if susp:
            res.append(bad("thr.proc_tmp", CAT, "Programs running from temporary or deleted locations", "high",
                           "Legitimate software is rarely executed from /tmp or /dev/shm; malware often is.",
                           "Investigate each process (ls -l /proc/<pid>/exe, cat /proc/<pid>/cmdline).",
                           ["ls -l /proc/<pid>/exe"], evidence=susp[:15]))
        if not miners and not susp:
            res.append(ok("thr.procs", CAT, "No suspicious processes", "%d processes inspected." % total))
        if deleted_sys:
            res.append(warn("thr.stale_procs", CAT, "%d process(es) use outdated program files" % len(deleted_sys), "low",
                            "These started before a package update replaced their binary. They still run the OLD, possibly vulnerable code.",
                            "Restart those services or reboot.", ["sudo needrestart   # if installed", "sudo reboot"],
                            evidence=deleted_sys[:15]))
        if nosandbox:
            res.append(warn("thr.nosandbox", CAT, "Browser running without its sandbox", "medium",
                            "Chromium-based browser started with --no-sandbox: a web exploit gets direct access to your files.",
                            "Remove the --no-sandbox flag.", evidence=nosandbox[:5]))
        if denied and not ctx.is_root:
            res.append(info("thr.proc_limited", CAT, "Other users' processes not fully visible",
                            "%d process(es) could not be inspected without administrator rights." % denied))
        return res

    def _connections(self):
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.Error, OSError):
            return []
        import ipaddress
        hits = []
        for c in conns:
            if c.status != psutil.CONN_ESTABLISHED or not c.pid or not c.raddr:
                continue
            try:
                a = ipaddress.ip_address(c.raddr.ip)
                if a.is_private or a.is_loopback:
                    continue
                name = psutil.Process(c.pid).name().lower()
            except (ValueError, psutil.Error):
                continue
            if name in SHELLS and name not in ("python", "python3", "perl", "ruby", "php"):
                hits.append("%s (pid %d) -> %s:%d" % (name, c.pid, c.raddr.ip, c.raddr.port))
        if hits:
            return [bad("thr.revshell", CAT, "Shell process with an internet connection", "critical",
                        "A shell/netcat process is connected to a public address - the signature of a reverse shell.",
                        "Identify and kill the process, then investigate how it started.", ["ls -l /proc/<pid>/exe"],
                        evidence=hits[:10])]
        return [ok("thr.revshell", CAT, "No reverse-shell style connections")]

    def _persistence(self, ctx):
        files = ["/etc/crontab", "/etc/profile", "/etc/bash.bashrc", "/etc/bash.bash_logout"]
        files += glob.glob("/etc/cron.d/*") + glob.glob("/etc/profile.d/*") + glob.glob("/var/spool/cron/*")
        files += glob.glob("/var/spool/cron/crontabs/*") + glob.glob("/etc/systemd/system/*.service")
        files += glob.glob("/etc/rc.local")
        for name, home in ctx.user_homes() + ([("root", "/root")] if ctx.is_root else []):
            for f in (".bashrc", ".bash_profile", ".profile", ".zshrc", ".xprofile", ".xinitrc"):
                files.append(os.path.join(home, f))
            files += glob.glob(os.path.join(home, ".config/autostart/*.desktop"))
            files += glob.glob(os.path.join(home, ".config/systemd/user/*.service"))
        hits, n = [], 0
        for f in files:
            if os.path.isfile(f):
                n += 1
                hits += scan_text_for_persistence(f)
        if hits:
            return [bad("thr.persistence", CAT, "Suspicious autostart/cron entries", "high",
                        "Lines in startup or scheduled-job files download-and-run code, open reverse shells or run from /tmp.",
                        "Review each line. Remove anything you did not add.", evidence=hits[:15])]
        return [ok("thr.persistence", CAT, "No suspicious persistence entries", "%d startup/cron files inspected." % n)]

    def _promisc(self):
        hits = []
        for d in glob.glob("/sys/class/net/*"):
            name = os.path.basename(d)
            if name == "lo" or os.path.isdir(d + "/bridge") or name.startswith(("veth", "docker", "br-", "virbr", "tap")):
                continue
            flags = utils.read(d + "/flags")
            try:
                if flags and int(flags.strip(), 16) & 0x100:
                    hits.append(name)
            except ValueError:
                pass
        if hits:
            return [warn("thr.promisc", CAT, "Network interface in promiscuous mode", "medium",
                         "%s capture all traffic on the segment - used by sniffers (but also by Wireshark/tcpdump you may be running)." %
                         ", ".join(hits), "Make sure a packet-capture tool you started is the reason.",
                         ["ip -d link show"])]
        return [ok("thr.promisc", CAT, "No sniffing interfaces")]

    def _bruteforce(self, ctx):
        if not utils.which("journalctl"):
            return []
        rc, out, err = utils.run(["journalctl", "-q", "--no-pager", "--since", "-24h", "-t", "sshd", "-t", "sshd-session"],
                                 timeout=20)
        if rc != 0 or "insufficient permissions" in err.lower() or "insufficient permissions" in out.lower():
            return [skip("thr.bruteforce", CAT, "SSH brute-force activity (24h)",
                         "Journal not readable - run as administrator or join the systemd-journal group.")]
        ips = {}
        for l in out.splitlines():
            if "Failed password" in l or "Invalid user" in l or "authentication failure" in l:
                m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{6,})\s+port", l)
                ips[m.group(1) if m else "?"] = ips.get(m.group(1) if m else "?", 0) + 1
        total = sum(ips.values())
        if total >= 50:
            top = sorted(ips.items(), key=lambda x: -x[1])[:8]
            return [warn("thr.bruteforce", CAT, "%d failed SSH logins in 24h" % total,
                         "medium" if total < 500 else "high",
                         "Automated password guessing is hitting this machine from %d address(es)." % len(ips),
                         "Disable password login, use fail2ban/sshguard, or restrict SSH by firewall.",
                         ["sudo apt install fail2ban   # or: sudo pacman -S fail2ban"],
                         evidence=["%s - %d attempts" % t for t in top])]
        return [ok("thr.bruteforce", CAT, "No SSH brute-force activity", "%d failed login(s) in 24h." % total)]
