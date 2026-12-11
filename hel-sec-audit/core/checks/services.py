"""Running services, failed units and time synchronisation (systemd)."""
from core import utils
from core.models import ok, bad, warn, skip, info
from .base import Check

CAT = "Services & Processes"

LEGACY = {  # unit -> (severity, why)
    "telnet": ("critical", "unencrypted remote shell"), "telnetd": ("critical", "unencrypted remote shell"),
    "rsh": ("critical", "legacy remote shell"), "rlogin": ("critical", "legacy remote login"),
    "rexec": ("critical", "legacy remote exec"), "vsftpd": ("high", "FTP sends passwords in clear text"),
    "proftpd": ("high", "FTP sends passwords in clear text"), "pure-ftpd": ("high", "FTP sends passwords in clear text"),
    "tftpd-hpa": ("high", "unauthenticated file transfer"), "atftpd": ("high", "unauthenticated file transfer"),
    "xinetd": ("medium", "super-server for legacy daemons"), "inetd": ("medium", "super-server for legacy daemons"),
    "nis": ("high", "legacy directory service"), "ypserv": ("high", "legacy directory service"),
    "snmpd": ("medium", "SNMP v1/v2 are unauthenticated by default"),
}
SURFACE = {
    "rpcbind": "RPC portmapper", "nfs-server": "NFS file server", "smb": "Samba file server",
    "smbd": "Samba file server", "nmbd": "NetBIOS name service", "avahi-daemon": "mDNS/Bonjour discovery",
    "cups": "print server", "cups-browsed": "printer auto-discovery", "apache2": "web server",
    "httpd": "web server", "nginx": "web server", "mysqld": "MySQL", "mariadb": "MariaDB", "postgresql": "PostgreSQL",
    "redis": "Redis", "mongod": "MongoDB", "docker": "Docker daemon", "sshd": "SSH server", "ssh": "SSH server",
    "bluetooth": "Bluetooth stack", "vncserver": "VNC server", "x11vnc": "VNC server",
}


class ServicesCheck(Check):
    id = "services"
    title = "System services"
    category = CAT

    def run(self, ctx):
        if not utils.which("systemctl"):
            return [skip("svc.systemd", CAT, "Services", "systemd not found on this system.")]
        rc, out, err = utils.run(["systemctl", "list-units", "--type=service", "--state=running",
                                  "--no-legend", "--plain", "--no-pager"], timeout=15)
        if rc != 0:
            return [skip("svc.systemd", CAT, "Services", "systemctl failed: " + err.strip()[:120])]
        running = set()
        for l in out.splitlines():
            parts = l.split()
            if parts and parts[0].endswith(".service"):
                running.add(parts[0][:-8])
        res, legacy_hit = [], False
        for u, (sev, why) in LEGACY.items():
            if u in running:
                legacy_hit = True
                res.append(bad("svc.legacy_" + u, CAT, "Insecure service running: " + u, sev,
                               "%s is active - %s." % (u, why), "Stop and disable it; use an encrypted alternative (SSH/SFTP).",
                               ["sudo systemctl disable --now " + u]))
        if not legacy_hit:
            res.append(ok("svc.legacy", CAT, "No legacy plaintext services running"))
        surf = sorted((u, SURFACE[u]) for u in running if u in SURFACE)
        if surf:
            res.append(info("svc.surface", CAT, "%d service(s) that widen your attack surface" % len(surf),
                            "Not a problem by itself - disable what you do not use.",
                            ["%s - %s" % s for s in surf]))
        rc, out, _ = utils.run(["systemctl", "--failed", "--no-legend", "--plain", "--no-pager"], timeout=10)
        failed = [l.split()[0] for l in out.splitlines() if l.strip()] if rc == 0 else []
        if failed:
            res.append(warn("svc.failed", CAT, "%d failed systemd unit(s)" % len(failed), "low",
                            "A failed unit can mean a broken security service (firewall, auditing, updates).",
                            "Inspect with systemctl status.", ["systemctl --failed", "journalctl -u <unit> -b"],
                            evidence=failed[:15]))
        else:
            res.append(ok("svc.failed", CAT, "No failed systemd units"))
        rc, out, _ = utils.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], timeout=8)
        if rc == 0 and out.strip():
            if out.strip() == "yes":
                res.append(ok("svc.ntp", CAT, "Clock is synchronised"))
            else:
                res.append(warn("svc.ntp", CAT, "System clock not synchronised", "low",
                                "Wrong time breaks TLS validation, log forensics and 2FA codes.",
                                "Enable time sync.", ["sudo timedatectl set-ntp true"]))
        return res
