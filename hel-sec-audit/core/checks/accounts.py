"""Accounts, passwords, sudo, SSH keys and home-directory privacy."""
import base64
import glob
import grp
import os
import re
import stat
import struct

from core import utils
from core.models import ok, bad, warn, skip, info
from .base import Check

CAT = "Accounts & Authentication"
NOLOGIN = ("nologin", "false", "sync", "shutdown", "halt")


def _users():
    rows = []
    for l in (utils.read("/etc/passwd") or "").splitlines():
        p = l.split(":")
        if len(p) >= 7:
            try:
                rows.append({"name": p[0], "pw": p[1], "uid": int(p[2]), "home": p[5], "shell": p[6]})
            except ValueError:
                pass
    return rows


def _can_login(u):
    return not any(u["shell"].endswith(n) for n in NOLOGIN) and u["shell"] != ""


def hash_kind(h):
    if h in ("", ):
        return "empty"
    if h.startswith(("!", "*")):
        return "locked"
    if h.startswith("$1$"):
        return "md5"
    if h.startswith(("$2", "$6$", "$5$", "$y$", "$7$", "$argon2")):
        return "strong" if not h.startswith("$5$") else "ok"
    if "$" not in h and len(h) == 13:
        return "des"
    return "unknown"


def key_encrypted(path):
    """True/False for an OpenSSH or PEM private key; None if unknown."""
    try:
        with open(path, "r", errors="replace") as fh:
            txt = fh.read(20000)
    except OSError:
        return None
    if "BEGIN OPENSSH PRIVATE KEY" in txt:
        try:
            body = "".join(l for l in txt.splitlines() if "-----" not in l)
            raw = base64.b64decode(body + "=" * (-len(body) % 4))
            if not raw.startswith(b"openssh-key-v1\x00"):
                return None
            n = struct.unpack(">I", raw[15:19])[0]
            return raw[19:19 + n] != b"none"
        except Exception:
            return None
    if "BEGIN RSA PRIVATE KEY" in txt or "BEGIN EC PRIVATE KEY" in txt or "BEGIN DSA PRIVATE KEY" in txt:
        return "ENCRYPTED" in txt
    if "BEGIN ENCRYPTED PRIVATE KEY" in txt:
        return True
    if "BEGIN PRIVATE KEY" in txt:
        return False
    return None


class AccountsCheck(Check):
    id = "accounts"
    title = "Accounts & passwords"
    category = CAT

    def run(self, ctx):
        res = []
        users = _users()
        if not users:
            return [skip("acct.passwd", CAT, "Account database", "/etc/passwd is not readable.")]
        extra_root = [u["name"] for u in users if u["uid"] == 0 and u["name"] != "root"]
        if extra_root:
            res.append(bad("acct.uid0", CAT, "Extra accounts with UID 0 (root powers)", "critical",
                           "These accounts are equivalent to root: " + ", ".join(extra_root),
                           "Remove them or give them a normal UID unless you created them on purpose.",
                           ["sudo userdel <name>"]))
        else:
            res.append(ok("acct.uid0", CAT, "Only root has UID 0"))
        pw_in_passwd = [u["name"] for u in users if u["pw"] not in ("x", "*", "!", "")]
        empty_in_passwd = [u["name"] for u in users if u["pw"] == ""]
        if pw_in_passwd or empty_in_passwd:
            res.append(bad("acct.passwd_hashes", CAT, "Password data stored in /etc/passwd", "critical",
                           "Accounts: %s. /etc/passwd is world-readable so these can be read by anyone." %
                           ", ".join(pw_in_passwd + empty_in_passwd), "Run pwconv to move hashes to /etc/shadow.",
                           ["sudo pwconv"]))
        sysshell = [u["name"] for u in users if 0 < u["uid"] < 1000 and _can_login(u)
                    and u["name"] not in ("sync", "shutdown", "halt")]
        if sysshell:
            res.append(warn("acct.system_shell", CAT, "System accounts with a login shell", "low",
                            "Service accounts should use /usr/bin/nologin: " + ", ".join(sysshell),
                            "Change the shell.", ["sudo usermod -s /usr/bin/nologin <name>"]))
        res += self._shadow(ctx, users)
        res += self._sudoers(ctx)
        res += self._pwquality()
        res += self._homes(ctx)
        res += self._keys(ctx)
        res += self._docker()
        return res

    def _shadow(self, ctx, users):
        txt = utils.read("/etc/shadow")
        if txt is None:
            return [skip("acct.shadow", CAT, "Password hashes / empty passwords",
                         "Needs administrator rights to read /etc/shadow.")]
        empty, weak = [], []
        logins = {u["name"] for u in users if _can_login(u)}
        for l in txt.splitlines():
            p = l.split(":")
            if len(p) < 2 or p[0] not in logins:
                continue
            k = hash_kind(p[1])
            if k == "empty":
                empty.append(p[0])
            elif k in ("md5", "des"):
                weak.append("%s (%s)" % (p[0], k.upper()))
        res = []
        if empty:
            res.append(bad("acct.empty_pw", CAT, "Accounts with NO password", "critical",
                           "Anyone can log in as: " + ", ".join(empty),
                           "Set a password or lock the account.",
                           ["sudo passwd <name>", "sudo passwd -l <name>"]))
        else:
            res.append(ok("acct.empty_pw", CAT, "No login account has an empty password"))
        if weak:
            res.append(bad("acct.weak_hash", CAT, "Passwords stored with obsolete hashing", "high",
                           "MD5/DES hashes can be cracked in seconds: " + ", ".join(weak),
                           "Re-set the passwords so they use yescrypt/SHA-512.", ["sudo passwd <name>"]))
        else:
            res.append(ok("acct.weak_hash", CAT, "Password hashes use modern algorithms"))
        return res

    def _sudoers(self, ctx):
        files = ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*"))
        found, readable = [], False
        for f in files:
            txt = utils.read(f)
            if txt is None:
                continue
            readable = True
            for l in txt.splitlines():
                s = l.strip()
                if s and not s.startswith("#") and "NOPASSWD" in s:
                    found.append("%s: %s" % (os.path.basename(f), s))
        if not readable:
            return [skip("acct.sudo", CAT, "sudo rules", "Needs administrator rights to read /etc/sudoers.")]
        if found:
            allall = any("NOPASSWD: ALL" in x or "NOPASSWD:ALL" in x for x in found)
            return [warn("acct.sudo_nopasswd", CAT, "sudo without password configured",
                         "high" if allall else "medium",
                         "Any process running as these users can become root silently.",
                         "Require a password unless it is essential (e.g. automation).", evidence=found[:10])]
        return [ok("acct.sudo_nopasswd", CAT, "sudo always asks for a password")]

    def _pwquality(self):
        hit = []
        for f in glob.glob("/etc/pam.d/*"):
            t = utils.read(f) or ""
            if re.search(r"^[^#]*pam_(pwquality|passwdqc|cracklib)", t, re.M):
                hit.append(os.path.basename(f))
        minlen = None
        for l in (utils.read("/etc/security/pwquality.conf") or "").splitlines():
            m = re.match(r"\s*minlen\s*=\s*(\d+)", l)
            if m:
                minlen = int(m.group(1))
        if not hit:
            return [warn("acct.pwquality", CAT, "No password-strength enforcement", "low",
                         "PAM does not check new passwords with pwquality/passwdqc, so weak passwords are accepted.",
                         "Install libpwquality and enable pam_pwquality in /etc/pam.d/system-auth (or common-password).",
                         ["sudo pacman -S libpwquality   # Arch", "sudo apt install libpam-pwquality   # Debian/Ubuntu"])]
        if minlen is not None and minlen < 8:
            return [warn("acct.pwquality", CAT, "Minimum password length is %d" % minlen, "low",
                         "pwquality.conf allows very short passwords.", "Set minlen = 12.")]
        return [ok("acct.pwquality", CAT, "Password quality is enforced", "Modules in: " + ", ".join(sorted(hit)[:5]))]

    def _homes(self, ctx):
        res, bad_homes = [], []
        for name, home in ctx.user_homes():
            try:
                mode = os.stat(home).st_mode
            except OSError:
                continue
            if mode & 0o005:
                bad_homes.append("%s  (%s)" % (home, oct(mode & 0o777)))
        if bad_homes:
            res.append(warn("acct.home_perms", CAT, "Home directory readable by other users", "low",
                            "Other local accounts can browse these files.", "chmod 750 (or 700) your home.",
                            ["chmod go-rwx ~"], evidence=bad_homes))
        elif ctx.user_homes():
            res.append(ok("acct.home_perms", CAT, "Home directories are private"))
        return res

    def _keys(self, ctx):
        exposed, unprotected, total = [], [], 0
        for name, home in ctx.user_homes():
            for f in glob.glob(os.path.join(home, ".ssh", "id_*")):
                if f.endswith(".pub") or not os.path.isfile(f):
                    continue
                enc = key_encrypted(f)
                if enc is None:
                    continue
                total += 1
                if os.stat(f).st_mode & 0o077:
                    exposed.append(f)
                if enc is False:
                    unprotected.append(f)
        res = []
        if exposed:
            res.append(bad("acct.key_perms", CAT, "SSH private key readable by others", "high",
                           "OpenSSH refuses such keys, and other users can steal them.", "chmod 600 the key.",
                           ["chmod 600 ~/.ssh/id_*"], evidence=exposed))
        if unprotected:
            res.append(warn("acct.key_nopass", CAT, "SSH private keys without a passphrase", "medium",
                            "Anyone who copies the file (malware, backup leak, stolen laptop) can use it.",
                            "Add a passphrase to each key.", ["ssh-keygen -p -f ~/.ssh/id_ed25519"],
                            evidence=unprotected))
        if total and not exposed and not unprotected:
            res.append(ok("acct.keys", CAT, "SSH private keys are protected", "%d key(s) checked." % total))
        return res

    def _docker(self):
        try:
            members = grp.getgrnam("docker").gr_mem
        except KeyError:
            return []
        res = []
        if members:
            res.append(warn("acct.docker_group", CAT, "Users in the docker group", "medium",
                            "Docker group membership is root-equivalent: " + ", ".join(members),
                            "Prefer rootless Docker/Podman, or remove the user from the group.",
                            ["sudo gpasswd -d <user> docker"]))
        try:
            if os.path.exists("/var/run/docker.sock") and os.stat("/var/run/docker.sock").st_mode & 0o006:
                res.append(bad("acct.docker_sock", CAT, "Docker socket accessible by everyone", "critical",
                               "Any local user can get root through /var/run/docker.sock.",
                               "chmod 660 /var/run/docker.sock", ["sudo chmod 660 /var/run/docker.sock"]))
        except OSError:
            pass
        return res
