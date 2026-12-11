"""Scan context: what we know about the host and how the scan is configured."""
import os
import platform
import pwd
import time

from core import utils


class Cancelled(Exception):
    pass


class Context:
    def __init__(self, profile="quick", online=True, cancel_flag=None):
        self.profile = profile          # "quick" | "full"
        self.online = online
        self._cancel = cancel_flag or (lambda: False)
        self.is_root = utils.is_root()
        self.artifacts = {}             # data shared with the UI (ports, ...)
        self.os_id, self.os_like, self.pretty = "linux", "", platform.system()
        txt = utils.read("/etc/os-release") or ""
        for line in txt.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                v = v.strip().strip('"')
                if k == "ID":
                    self.os_id = v
                elif k == "ID_LIKE":
                    self.os_like = v
                elif k == "PRETTY_NAME":
                    self.pretty = v
        ids = ("%s %s" % (self.os_id, self.os_like)).split()
        if utils.which("pacman") and ("arch" in ids or "helwan" in ids or not utils.which("apt")):
            self.pm = "pacman"
        elif utils.which("apt-get"):
            self.pm = "apt"
        elif utils.which("dnf"):
            self.pm = "dnf"
        else:
            self.pm = None
        self.full = profile == "full"

    def check_cancel(self):
        if self._cancel():
            raise Cancelled()

    def deadline(self, seconds):
        return time.monotonic() + seconds

    def user_homes(self):
        """Home directories to inspect: all real users when root, else mine."""
        homes = []
        if self.is_root:
            for p in pwd.getpwall():
                if p.pw_uid >= 1000 and p.pw_uid < 60000 and os.path.isdir(p.pw_dir):
                    homes.append((p.pw_name, p.pw_dir))
        else:
            me = pwd.getpwuid(os.getuid())
            homes.append((me.pw_name, me.pw_dir))
        return homes


def system_info(ctx):
    """Real facts about this machine for the System page and reports."""
    import psutil
    info = {}
    info["Hostname"] = platform.node()
    info["Distribution"] = ctx.pretty
    info["Kernel"] = platform.release()
    info["Architecture"] = platform.machine()
    up = time.time() - psutil.boot_time()
    info["Uptime"] = utils.human_age(up)
    cpu = ""
    for line in (utils.read("/proc/cpuinfo") or "").splitlines():
        if line.startswith("model name"):
            cpu = line.split(":", 1)[1].strip()
            break
    info["CPU"] = "%s (%d cores)" % (cpu or platform.processor() or "unknown",
                                      psutil.cpu_count(logical=True) or 0)
    vm = psutil.virtual_memory()
    info["Memory"] = "%.1f GiB" % (vm.total / 2**30)
    try:
        du = psutil.disk_usage("/")
        info["Root disk"] = "%.0f%% of %.0f GiB used" % (du.percent, du.total / 2**30)
    except OSError:
        pass
    info["Boot mode"] = "UEFI" if os.path.isdir("/sys/firmware/efi") else "Legacy BIOS / unknown"
    info["Package manager"] = ctx.pm or "unknown"
    info["Privileges"] = "Administrator (root)" if ctx.is_root else "Standard user (limited)"
    return info
