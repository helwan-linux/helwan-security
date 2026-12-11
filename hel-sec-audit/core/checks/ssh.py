"""OpenSSH server configuration audit (effective config when root, file parse otherwise)."""
import glob
import os

from core import utils
from core.models import ok, bad, warn, skip, info
from .base import Check

CAT = "Remote Access"
DEFAULTS = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
            "permitemptypasswords": "no", "x11forwarding": "no", "maxauthtries": "6",
            "pubkeyauthentication": "yes", "port": "22", "protocol": "2",
            "permituserenvironment": "no", "allowtcpforwarding": "yes"}
WEAK_ALGOS = ("cbc", "arcfour", "3des", "blowfish", "hmac-md5", "hmac-sha1-96", "diffie-hellman-group1", "ssh-dss")


def parse_sshd_config(path="/etc/ssh/sshd_config", _seen=None):
    """Parse like OpenSSH: first value wins, Include honoured, Match blocks ignored."""
    cfg, seen = {}, _seen if _seen is not None else set()
    if path in seen:
        return cfg
    seen.add(path)
    txt = utils.read(path)
    if txt is None:
        return cfg
    for raw in txt.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.replace("=", " ", 1).split(None, 1)
        if len(parts) < 2:
            continue
        key, val = parts[0].lower(), parts[1].strip()
        if key == "match":
            break
        if key == "include":
            for pat in val.split():
                if not os.path.isabs(pat):
                    pat = os.path.join("/etc/ssh", pat)
                for f in sorted(glob.glob(pat)):
                    for k, v in parse_sshd_config(f, seen).items():
                        cfg.setdefault(k, v)
            continue
        cfg.setdefault(key, val)
    return cfg


class SSHCheck(Check):
    id = "ssh"
    title = "SSH server"
    category = CAT

    def run(self, ctx):
        installed = os.path.exists("/etc/ssh/sshd_config") or utils.which("sshd")
        if not installed:
            return [ok("ssh.absent", CAT, "No SSH server installed", "Nothing to attack remotely over SSH.")]
        state = "missing"
        for unit in ("sshd", "ssh"):
            st = utils.service_state(unit)
            if st == "active":
                state = "active"
                break
            if st not in (None, "missing"):
                state = st
        running = state == "active"
        cfg, source = None, "sshd_config"
        if ctx.is_root and utils.which("sshd"):
            rc, out, _ = utils.run(["sshd", "-T"], timeout=10)
            if rc == 0:
                cfg = {}
                for l in out.splitlines():
                    k, _, v = l.partition(" ")
                    cfg[k.lower()] = v.strip()
                source = "sshd -T (effective)"
        if cfg is None:
            cfg = parse_sshd_config()
            if not cfg and not os.path.exists("/etc/ssh/sshd_config"):
                return [skip("ssh.config", CAT, "SSH configuration", "sshd_config is not readable.")]
        get = lambda k: (cfg.get(k) or DEFAULTS.get(k, "")).lower()
        res = []
        if not running:
            res.append(info("ssh.state", CAT, "SSH server installed but not running",
                            "Settings below are audited anyway; severity is lower while the service is stopped."))
        else:
            res.append(info("ssh.state", CAT, "SSH server is running", "Config source: " + source))
        drop = (lambda s: s) if running else (lambda s: {"critical": "high", "high": "medium"}.get(s, s))

        v = get("permitrootlogin")
        if v == "yes":
            res.append(bad("ssh.root_login", CAT, "Root login over SSH allowed", drop("critical"),
                           "PermitRootLogin yes lets attackers brute-force the most targeted account name.",
                           "Use a normal user + sudo, or at least key-only root login.",
                           ["sudo sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config",
                            "sudo systemctl reload sshd"]))
        else:
            res.append(ok("ssh.root_login", CAT, "Root login over SSH restricted", "PermitRootLogin " + v))
        if get("permitemptypasswords") == "yes":
            res.append(bad("ssh.empty_pw", CAT, "Empty passwords accepted over SSH", drop("critical"),
                           "Accounts with no password can log in remotely.",
                           "Set PermitEmptyPasswords no.", ["sudo sed -i 's/^#\\?PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config"]))
        else:
            res.append(ok("ssh.empty_pw", CAT, "Empty passwords refused"))
        if get("passwordauthentication") == "yes":
            res.append(warn("ssh.password_auth", CAT, "Password login enabled", "medium" if running else "low",
                            "Passwords can be guessed by bots; SSH keys cannot.",
                            "Install your key, then disable password authentication.",
                            ["ssh-copy-id user@host",
                             "sudo sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config"]))
        else:
            res.append(ok("ssh.password_auth", CAT, "Password login disabled (keys only)"))
        try:
            tries = int(get("maxauthtries") or 6)
        except ValueError:
            tries = 6
        if tries > 4:
            res.append(warn("ssh.max_tries", CAT, "High MaxAuthTries (%d)" % tries, "low",
                            "More guesses per connection help brute-forcing.", "Set MaxAuthTries 3.",
                            ["sudo sed -i 's/^#\\?MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config"]))
        else:
            res.append(ok("ssh.max_tries", CAT, "MaxAuthTries is %d" % tries))
        if get("x11forwarding") == "yes":
            res.append(warn("ssh.x11", CAT, "X11 forwarding enabled", "low",
                            "X11 forwarding exposes your display to the remote host.",
                            "Set X11Forwarding no unless needed."))
        if get("permituserenvironment") == "yes":
            res.append(bad("ssh.userenv", CAT, "PermitUserEnvironment enabled", "medium",
                           "Users can inject environment variables (e.g. LD_PRELOAD) into sessions.",
                           "Set PermitUserEnvironment no."))
        weak = []
        for k in ("ciphers", "macs", "kexalgorithms", "hostkeyalgorithms"):
            val = cfg.get(k, "")
            weak += ["%s: %s" % (k, a) for a in val.split(",") if any(w in a.lower() for w in WEAK_ALGOS)]
        if weak:
            res.append(warn("ssh.weak_algos", CAT, "Weak SSH algorithms enabled", "medium",
                            "Legacy ciphers/MACs are enabled and can be attacked.",
                            "Remove them from Ciphers/MACs/KexAlgorithms.", evidence=weak[:12]))
        if get("port") == "22" and running:
            res.append(info("ssh.port", CAT, "SSH on default port 22",
                            "Bots scan port 22 constantly. A different port only reduces log noise; it is not security by itself."))
        return res
