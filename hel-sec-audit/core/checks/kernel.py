"""Kernel hardening (sysctl), CPU vulnerability mitigations, boot & platform security."""
import glob
import os

from core import utils
from core.models import ok, bad, warn, skip, info
from .base import Check

CAT = "Kernel & Platform"

# key, predicate(value)->bool, expectation text, severity, title, why, fix value
SYSCTLS = [
    ("kernel.randomize_va_space", lambda v: v == 2, "2", "high", "ASLR fully enabled",
     "Address-space randomisation makes memory-corruption exploits much harder.", "2"),
    ("kernel.kptr_restrict", lambda v: v >= 1, ">= 1", "medium", "Kernel pointers hidden",
     "Exposed kernel addresses help attackers defeat KASLR.", "1"),
    ("kernel.dmesg_restrict", lambda v: v == 1, "1", "low", "dmesg restricted to root",
     "Kernel logs can leak addresses and hardware details to unprivileged users.", "1"),
    ("kernel.yama.ptrace_scope", lambda v: v >= 1, ">= 1", "medium", "ptrace restricted",
     "Stops one process from reading another's memory (credential theft).", "1"),
    ("kernel.unprivileged_bpf_disabled", lambda v: v >= 1, ">= 1", "medium",
     "Unprivileged BPF disabled", "Unprivileged eBPF has been a repeated local-privilege-escalation source.", "1"),
    ("kernel.kexec_load_disabled", lambda v: v == 1, "1", "low", "kexec disabled",
     "kexec can load an unsigned kernel at runtime.", "1"),
    ("fs.suid_dumpable", lambda v: v == 0, "0", "medium", "No core dumps from SUID programs",
     "Core dumps of privileged programs can expose secrets.", "0"),
    ("fs.protected_symlinks", lambda v: v == 1, "1", "medium", "Symlink protection",
     "Blocks classic /tmp symlink attacks.", "1"),
    ("fs.protected_hardlinks", lambda v: v == 1, "1", "medium", "Hardlink protection",
     "Blocks hardlink-based privilege escalation.", "1"),
    ("fs.protected_fifos", lambda v: v >= 1, ">= 1", "low", "FIFO protection",
     "Hardens writes to FIFOs in sticky world-writable dirs.", "1"),
    ("fs.protected_regular", lambda v: v >= 1, ">= 1", "low", "Regular-file protection",
     "Hardens O_CREAT opens in sticky world-writable dirs.", "1"),
    ("net.ipv4.conf.all.rp_filter", lambda v: v >= 1, ">= 1", "medium", "Reverse-path filtering",
     "Drops packets with spoofed source addresses.", "1"),
    ("net.ipv4.conf.all.accept_redirects", lambda v: v == 0, "0", "medium", "ICMP redirects ignored (IPv4)",
     "Redirects can silently reroute your traffic (MITM).", "0"),
    ("net.ipv6.conf.all.accept_redirects", lambda v: v == 0, "0", "medium", "ICMP redirects ignored (IPv6)",
     "Redirects can silently reroute your traffic (MITM).", "0"),
    ("net.ipv4.conf.all.accept_source_route", lambda v: v == 0, "0", "medium", "Source routing refused",
     "Source-routed packets let an attacker choose the path.", "0"),
    ("net.ipv4.conf.all.send_redirects", lambda v: v == 0, "0", "low", "Not sending ICMP redirects",
     "Only routers should send redirects.", "0"),
    ("net.ipv4.tcp_syncookies", lambda v: v == 1, "1", "medium", "SYN-flood protection",
     "SYN cookies keep the host reachable under SYN-flood attacks.", "1"),
    ("net.ipv4.icmp_echo_ignore_broadcasts", lambda v: v == 1, "1", "low", "Broadcast ping ignored",
     "Prevents the host being used in smurf amplification.", "1"),
    ("net.ipv4.conf.all.log_martians", lambda v: v == 1, "1", "low", "Martian packets logged",
     "Impossible source addresses are a sign of spoofing.", "1"),
]

TAINT_BITS = {0: "proprietary module loaded", 1: "module force-loaded", 4: "machine check exception",
              5: "bad page", 7: "kernel died (oops/BUG)", 9: "kernel warning issued",
              12: "out-of-tree module loaded", 13: "unsigned module loaded", 14: "soft lockup",
              15: "live-patched", 16: "auxiliary taint"}
# bits that are worth more than a note
TAINT_NOTABLE = {1, 7, 13}


class KernelCheck(Check):
    id = "kernel"
    title = "Kernel hardening"
    category = CAT

    def run(self, ctx):
        res = []
        missing = 0
        for key, pred, expect, sev, title, why, val in SYSCTLS:
            path = "/proc/sys/" + key.replace(".", "/")
            v = utils.read_int(path)
            kid = "kernel." + key
            if v is None:
                missing += 1
                continue
            if pred(v):
                res.append(ok(kid, CAT, title, "%s = %d" % (key, v)))
            else:
                res.append(bad(kid, CAT, title, sev,
                               "%s is %d (expected %s). %s" % (key, v, expect, why),
                               "Set it persistently via sysctl.",
                               ["echo '%s = %s' | sudo tee /etc/sysctl.d/99-hel-hardening.conf -a" % (key, val),
                                "sudo sysctl --system"],
                               evidence=["%s = %d" % (key, v)]))
        ipf = utils.read_int("/proc/sys/net/ipv4/ip_forward")
        if ipf == 1:
            res.append(warn("kernel.ip_forward", CAT, "IP forwarding enabled", "low",
                            "This host routes packets between networks. That is normal for a router, "
                            "VPN or container host, but risky on a plain workstation.",
                            "Disable it if you do not route traffic.",
                            ["sudo sysctl -w net.ipv4.ip_forward=0"]))
        elif ipf == 0:
            res.append(ok("kernel.ip_forward", CAT, "IP forwarding disabled"))
        if missing == len(SYSCTLS):
            res.append(skip("kernel.sysctl", CAT, "Kernel parameters", "/proc/sys is not readable."))
        return res


class PlatformCheck(Check):
    id = "platform"
    title = "Boot & platform security"
    category = CAT

    def run(self, ctx):
        res = []
        res += self._cpu_vulns()
        res += self._secure_boot()
        res += self._lockdown()
        res += self._mac()
        res += self._disk_encryption()
        res += self._cmdline()
        res += self._taint()
        return res

    def _cpu_vulns(self):
        d = "/sys/devices/system/cpu/vulnerabilities"
        files = sorted(glob.glob(d + "/*"))
        if not files:
            return [skip("platform.cpu_vulns", CAT, "CPU vulnerability mitigations",
                         "The kernel does not expose CPU vulnerability status.")]
        res, vulnerable, mitigated = [], [], 0
        for f in files:
            name = os.path.basename(f)
            val = (utils.read(f) or "").strip()
            if val.startswith("Vulnerable"):
                vulnerable.append((name, val))
            elif val.startswith("Unknown"):
                res.append(warn("platform.cpu." + name, CAT, "CPU flaw status unknown: " + name, "low", val))
            else:
                mitigated += 1
        for name, val in vulnerable:
            sev = "high" if name in ("meltdown", "spectre_v1", "spectre_v2", "mds", "l1tf", "retbleed") else "medium"
            res.append(bad("platform.cpu." + name, CAT, "CPU vulnerable: " + name, sev,
                           "Your CPU is exposed to '%s' and no mitigation is active (%s)." % (name, val),
                           "Update CPU microcode and the kernel; check you did not boot with mitigations=off.",
                           ["sudo pacman -S intel-ucode amd-ucode   # Arch (pick yours)",
                            "sudo apt install intel-microcode amd64-microcode   # Debian/Ubuntu"],
                           evidence=[val]))
        if not vulnerable:
            res.append(ok("platform.cpu_vulns", CAT, "CPU vulnerabilities mitigated",
                          "%d hardware flaws checked; all mitigated or not affected." % mitigated))
        return res

    def _secure_boot(self):
        if not os.path.isdir("/sys/firmware/efi"):
            return [info("platform.secureboot", CAT, "Secure Boot not applicable",
                         "System booted in legacy BIOS mode (no UEFI), so Secure Boot is unavailable.")]
        for f in glob.glob("/sys/firmware/efi/efivars/SecureBoot-*"):
            try:
                with open(f, "rb") as fh:
                    data = fh.read()
                if data and data[-1] == 1:
                    return [ok("platform.secureboot", CAT, "Secure Boot enabled")]
                return [warn("platform.secureboot", CAT, "Secure Boot disabled", "low",
                             "UEFI Secure Boot is off, so a tampered bootloader or kernel would not be detected.",
                             "Enable Secure Boot in firmware setup (Linux needs shim/signed loader or your own keys).")]
            except OSError:
                break
        return [skip("platform.secureboot", CAT, "Secure Boot", "Could not read the SecureBoot EFI variable.")]

    def _lockdown(self):
        txt = utils.read("/sys/kernel/security/lockdown")
        if txt is None:
            return []
        cur = txt[txt.find("[") + 1:txt.find("]")] if "[" in txt else txt.strip()
        if cur == "none":
            return [warn("platform.lockdown", CAT, "Kernel lockdown off", "low",
                         "Lockdown mode is 'none': root can modify the running kernel.",
                         "Boot with lockdown=integrity (automatic with Secure Boot on most distros).")]
        return [ok("platform.lockdown", CAT, "Kernel lockdown active", "Mode: " + cur)]

    def _mac(self):
        aa = (utils.read("/sys/module/apparmor/parameters/enabled") or "").strip() == "Y"
        se = utils.read("/sys/fs/selinux/enforce")
        if aa:
            return [ok("platform.mac", CAT, "Mandatory access control active", "AppArmor is enabled.")]
        if se is not None:
            if se.strip() == "1":
                return [ok("platform.mac", CAT, "Mandatory access control active", "SELinux is enforcing.")]
            return [warn("platform.mac", CAT, "SELinux is permissive", "medium",
                         "SELinux logs but does not block violations.", "Switch to enforcing mode.",
                         ["sudo setenforce 1"])]
        return [warn("platform.mac", CAT, "No mandatory access control", "low",
                     "Neither AppArmor nor SELinux is active, so a compromised app is only limited by normal file permissions.",
                     "Enable AppArmor (Arch: apparmor package + kernel params lsm=landlock,lockdown,yama,integrity,apparmor,bpf).",
                     ["sudo pacman -S apparmor && sudo systemctl enable --now apparmor"])]

    def _disk_encryption(self):
        if not utils.which("lsblk"):
            return []
        rc, out, _ = utils.run(["lsblk", "-rno", "NAME,TYPE,MOUNTPOINT"], timeout=10)
        if rc != 0:
            return [skip("platform.luks", CAT, "Disk encryption", "lsblk failed.")]
        crypt = [l.split()[0] for l in out.splitlines() if len(l.split()) >= 2 and l.split()[1] == "crypt"]
        if crypt:
            return [ok("platform.luks", CAT, "Disk encryption in use",
                       "%d encrypted volume(s): %s" % (len(crypt), ", ".join(crypt)))]
        return [warn("platform.luks", CAT, "No encrypted volumes", "medium",
                     "No dm-crypt/LUKS volume found. If the device is lost or stolen, all data can be read.",
                     "Use LUKS full-disk encryption (best chosen at install time).")]

    def _cmdline(self):
        cmd = utils.read("/proc/cmdline") or ""
        flags = [t for t in cmd.split() if t in ("mitigations=off", "nospectre_v2", "nopti", "noibrs",
                                                "nospec_store_bypass_disable", "selinux=0", "apparmor=0")]
        if flags:
            return [bad("platform.cmdline", CAT, "Security features disabled on kernel command line", "high",
                        "Boot parameters weaken protection: " + ", ".join(flags),
                        "Remove these parameters from your bootloader configuration.",
                        evidence=[cmd.strip()])]
        return [ok("platform.cmdline", CAT, "No dangerous boot parameters")]

    def _taint(self):
        v = utils.read_int("/proc/sys/kernel/tainted")
        if v is None:
            return []
        bits = [b for b in TAINT_BITS if v & (1 << b)]
        if not bits:
            return [ok("platform.taint", CAT, "Kernel not tainted")]
        notes = ["bit %d: %s" % (b, TAINT_BITS[b]) for b in bits]
        if any(b in TAINT_NOTABLE for b in bits):
            return [warn("platform.taint", CAT, "Kernel taint flags need review", "low",
                         "The kernel reports taint value %d." % v, "Review dmesg and loaded modules (lsmod).",
                         evidence=notes)]
        return [info("platform.taint", CAT, "Kernel taint flags (informational)",
                     "Value %d, typical with proprietary or out-of-tree drivers." % v, notes)]
