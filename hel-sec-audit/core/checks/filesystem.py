"""Critical file permissions, SUID/SGID inventory, world-writable files, mount options."""
import os
import stat
import time

from core import utils
from core.models import ok, bad, warn, skip, info
from .base import Check

CAT = "File System & Permissions"

# path -> (max allowed mode bits, label)
CRITICAL = {
    "/etc/passwd": (0o644, "account database"),
    "/etc/group": (0o644, "group database"),
    "/etc/shadow": (0o640, "password hashes"),
    "/etc/gshadow": (0o640, "group password hashes"),
    "/etc/sudoers": (0o440, "sudo policy"),
    "/etc/ssh/sshd_config": (0o644, "SSH server config"),
    "/etc/crontab": (0o644, "system cron"),
    "/etc/fstab": (0o644, "mount table"),
    "/boot/grub/grub.cfg": (0o644, "bootloader config"),
}
# Well-known legitimate SUID/SGID programs (by name). Anything else is reported for review.
KNOWN_SUID = {
    "su", "sudo", "sudoedit", "passwd", "chsh", "chfn", "gpasswd", "newgrp", "mount", "umount", "ping", "ping6",
    "pkexec", "polkit-agent-helper-1", "fusermount", "fusermount3", "unix_chkpwd", "pam_extrausers_chkpwd",
    "ssh-keysign", "crontab", "at", "chage", "expiry", "wall", "write", "mount.nfs", "mount.cifs", "newuidmap",
    "newgidmap", "dbus-daemon-launch-helper", "Xorg.wrap", "ntfs-3g", "snap-confine", "traceroute6.iputils",
    "mtr-packet", "gst-ptp-helper", "vmware-user-suid-wrapper", "unix2_chkpwd", "doas", "arping", "sg", "ksu",
    "lppasswd", "unix_update", "chrome-sandbox", "VBoxNetAdpCtl", "VBoxHeadless", "VBoxNetDHCP", "VBoxNetNAT",
    "VBoxSDL", "VirtualBoxVM", "VBoxVolInfo", "userhelper", "staprun", "pt_chown", "utempter", "Xorg", "ssh-agent",
    "locate", "plocate", "mlocate", "bwrap", "fping", "netreport", "usernetctl", "dumpcap", "screen", "mail-lock",
    "mail-touchlock", "mail-unlock", "dotlockfile", "ssh-keygen", "ldap_chpwd", "kismet_capture", "slocate",
    "pppd", "mount.ecryptfs_private", "wsl-pro-service", "lockdev", "sendmail", "procmail", "pwdutil", "pam_timestamp_check",
    "unix_chkpwd", "mount.davfs", "umount.davfs", "mount.fuse", "chrome_crashpad_handler", "ssh-sk-helper",
}
# Binaries that give a shell/file access when SUID (GTFOBins) - always critical
DANGEROUS_SUID = {"bash", "sh", "dash", "zsh", "python", "python3", "perl", "ruby", "node", "php", "find", "vim", "vi",
                  "nano", "less", "more", "awk", "gawk", "env", "cp", "mv", "nmap", "tar", "zip", "strace", "gdb",
                  "docker", "lua", "tclsh", "man", "ed", "ftp", "socat", "nc", "ncat", "tee", "dd", "busybox"}
SUSPECT_DIRS = ("/home", "/tmp", "/var/tmp", "/dev/shm", "/run", "/mnt", "/media")
QUICK_ROOTS = ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local", "/opt", "/home", "/tmp", "/var/tmp", "/dev/shm", "/srv"]
FULL_ROOTS = ["/usr", "/bin", "/sbin", "/opt", "/home", "/tmp", "/var", "/srv", "/etc", "/boot", "/root", "/mnt", "/media"]
SKIP_PREFIX = ("/proc", "/sys", "/dev/pts", "/dev/mqueue", "/dev/hugepages", "/run/user", "/var/lib/docker", "/var/lib/containers", "/var/lib/flatpak",
               "/var/lib/snapd", "/snap", "/usr/share/man", "/usr/share/doc")


def walk(roots, deadline, ctx):
    """Yield (path, lstat) for regular files and dirs, without crossing into virtual FS."""
    seen = set()
    for root in roots:
        if not os.path.isdir(root):
            continue
        stack = [root]
        while stack:
            if time.monotonic() > deadline:
                ctx.artifacts["fs_truncated"] = True
                return
            d = stack.pop()
            if d.startswith(SKIP_PREFIX) or d in seen:
                continue
            seen.add(d)
            try:
                with os.scandir(d) as it:
                    for e in it:
                        try:
                            st = e.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if stat.S_ISDIR(st.st_mode):
                            stack.append(e.path)
                            yield e.path, st
                        elif stat.S_ISREG(st.st_mode):
                            yield e.path, st
            except OSError:
                continue


class PermissionsCheck(Check):
    id = "permissions"
    title = "Critical file permissions"
    category = CAT

    def run(self, ctx):
        res, bad_ones, checked = [], [], 0
        for path, (maxmode, label) in CRITICAL.items():
            try:
                st = os.stat(path)
            except OSError:
                continue
            checked += 1
            mode = stat.S_IMODE(st.st_mode)
            issues = []
            if mode & ~maxmode:
                issues.append("mode %s is looser than %s" % (oct(mode), oct(maxmode)))
            if st.st_uid != 0:
                issues.append("owner uid %d is not root" % st.st_uid)
            if issues:
                crit = path in ("/etc/shadow", "/etc/gshadow", "/etc/sudoers") and (mode & 0o006 or st.st_uid != 0)
                res.append(bad("fs.perm." + path.strip("/").replace("/", "_"), CAT,
                               "%s has unsafe permissions" % path, "critical" if crit else "high",
                               "%s (%s): %s." % (path, label, "; ".join(issues)),
                               "Restore the safe mode and owner.",
                               ["sudo chown root:root %s" % path, "sudo chmod %s %s" % (oct(maxmode)[2:], path)]))
                bad_ones.append(path)
        if checked and not bad_ones:
            res.append(ok("fs.perm.critical", CAT, "Critical system files are protected",
                          "%d files checked (passwd, shadow, sudoers, sshd_config...)." % checked))
        for d in ("/tmp", "/var/tmp", "/dev/shm"):
            try:
                st = os.stat(d)
            except OSError:
                continue
            if st.st_mode & 0o002 and not st.st_mode & stat.S_ISVTX:
                res.append(bad("fs.sticky" + d.replace("/", "_"), CAT, "%s is world-writable without sticky bit" % d,
                               "high", "Any user can delete or replace other users' files in %s." % d,
                               "Set the sticky bit.", ["sudo chmod +t %s" % d]))
        res += self._mounts()
        return res

    def _mounts(self):
        opts = {}
        for l in (utils.read("/proc/mounts") or "").splitlines():
            p = l.split()
            if len(p) >= 4:
                opts[p[1]] = set(p[3].split(","))
        res = []
        for mp in ("/dev/shm", "/tmp"):
            o = opts.get(mp)
            if o is None:
                continue
            missing = [x for x in ("nosuid", "nodev", "noexec") if x not in o]
            if missing:
                res.append(warn("fs.mount" + mp.replace("/", "_"), CAT, "%s mounted without %s" % (mp, "/".join(missing)),
                                "low", "World-writable memory/temp filesystems are a favourite place to run malware from.",
                                "Add the options in /etc/fstab.",
                                ["# /etc/fstab:  tmpfs %s tmpfs defaults,nosuid,nodev,noexec 0 0" % mp]))
        return res


class SuidCheck(Check):
    id = "suid"
    title = "SUID/SGID & world-writable files"
    category = CAT

    def run(self, ctx):
        roots = FULL_ROOTS if ctx.full else QUICK_ROOTS
        deadline = ctx.deadline(120 if ctx.full else 35)
        suid, wwf = [], []
        count = 0
        for path, st in walk(roots, deadline, ctx):
            count += 1
            if count % 5000 == 0:
                ctx.check_cancel()
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                suid.append((path, st))
            if st.st_mode & 0o002 and path.startswith(("/etc", "/usr", "/bin", "/sbin", "/boot", "/opt")):
                wwf.append(path)
        res = []
        crit, unusual = [], []
        for path, st in suid:
            name = os.path.basename(path)
            kind = "SUID" if st.st_mode & stat.S_ISUID else "SGID"
            if name in DANGEROUS_SUID or path.startswith(SUSPECT_DIRS):
                crit.append("%s %s %s (uid %d)" % (kind, oct(stat.S_IMODE(st.st_mode)), path, st.st_uid))
            elif kind == "SUID" and name not in KNOWN_SUID:
                unusual.append("%s %s (uid %d)" % (kind, path, st.st_uid))
        if crit:
            res.append(bad("fs.suid_dangerous", CAT, "Dangerous SUID/SGID files", "critical",
                           "%d file(s) are SUID/SGID in user-writable locations or give a shell/file access when SUID. "
                           "This is a classic privilege-escalation backdoor." % len(crit),
                           "Remove the bit unless you set it on purpose.", ["sudo chmod u-s,g-s <file>"], evidence=crit[:30]))
        if unusual:
            res.append(warn("fs.suid_unusual", CAT, "Unrecognised SUID programs", "medium",
                            "%d SUID program(s) are not on the list of standard system tools. Most are legitimate "
                            "(drivers, games, virtualisation) - verify each came from a package you trust." % len(unusual),
                            "Check ownership: pacman -Qo <file> / dpkg -S <file>.", evidence=unusual[:30]))
        if not crit and not unusual:
            res.append(ok("fs.suid", CAT, "SUID/SGID inventory looks standard",
                          "%d privileged files found, all recognised." % len(suid)))
        if wwf:
            res.append(bad("fs.world_writable", CAT, "World-writable files in system directories", "critical",
                           "Any user could modify these system files.", "Remove other-write permission.",
                           ["sudo chmod o-w <file>"], evidence=wwf[:30]))
        else:
            res.append(ok("fs.world_writable", CAT, "No world-writable system files"))
        if ctx.artifacts.get("fs_truncated"):
            res.append(info("fs.scan_limit", CAT, "File scan hit its time limit",
                            "Only part of the tree was inspected. Use the Full profile for a deeper walk."))
        ctx.artifacts["fs_files_scanned"] = count
        return res
