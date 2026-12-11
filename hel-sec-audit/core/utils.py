"""Safe helpers: never raise, never call sudo, always time-limited."""
import os
import platform
import shutil
import subprocess

_SBIN = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def _env():
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["PATH"] = env.get("PATH", "") + ":" + _SBIN
    return env


def run(cmd, timeout=20):
    """Run a command (list). Returns (returncode, stdout, stderr)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           env=_env(), errors="replace", stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "%s: command not found" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after %ss" % timeout
    except Exception as exc:  # pragma: no cover
        return 1, "", str(exc)


def which(name):
    return shutil.which(name, path=_env()["PATH"])


def read(path, limit=4_000_000):
    """Return file text, or None if missing/unreadable."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return None


def read_int(path):
    txt = read(path)
    if txt is None:
        return None
    try:
        return int(txt.strip().split()[0])
    except (ValueError, IndexError):
        return None


def is_linux():
    return platform.system() == "Linux"


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def service_state(unit):
    """Return 'active', 'inactive', 'failed', 'missing' or None if no systemd."""
    if not which("systemctl"):
        return None
    rc, out, _ = run(["systemctl", "is-active", unit], timeout=8)
    state = out.strip()
    if state in ("active", "inactive", "failed", "activating"):
        if state == "inactive":
            rc2, out2, _ = run(["systemctl", "list-unit-files", unit + ".service",
                                "--no-legend"], timeout=8)
            if not out2.strip():
                return "missing"
        return state
    return "missing"


def human_age(seconds):
    days = int(seconds // 86400)
    if days >= 1:
        return "%d day%s" % (days, "" if days == 1 else "s")
    hours = int(seconds // 3600)
    return "%d hour%s" % (hours, "" if hours == 1 else "s")
