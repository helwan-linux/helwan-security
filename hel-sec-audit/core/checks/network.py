"""Listening sockets and firewall state, from the live kernel socket table."""
import ipaddress
import psutil

from core import utils
from core.models import ok, bad, warn, skip, info
from .base import Check

CAT = "Network Exposure"

# port -> (name, severity if reachable from the network, why)
RISKY = {
    21: ("FTP", "high", "sends passwords in clear text"),
    23: ("Telnet", "critical", "remote shell with no encryption"),
    69: ("TFTP", "high", "unauthenticated file transfer"),
    111: ("rpcbind", "medium", "legacy RPC, used in amplification attacks"),
    135: ("MS-RPC", "medium", "Windows RPC endpoint"),
    139: ("NetBIOS", "high", "legacy Windows file sharing"),
    445: ("SMB", "high", "file sharing, frequent worm target"),
    512: ("rexec", "critical", "legacy remote execution"),
    513: ("rlogin", "critical", "legacy remote login"),
    514: ("rsh", "critical", "legacy remote shell"),
    873: ("rsync", "medium", "often misconfigured without auth"),
    2049: ("NFS", "high", "network file system"),
    2375: ("Docker API (plain)", "critical", "unauthenticated root-equivalent API"),
    3306: ("MySQL/MariaDB", "high", "database should not face the network"),
    3389: ("RDP", "high", "remote desktop, heavy brute-force target"),
    5432: ("PostgreSQL", "high", "database should not face the network"),
    5900: ("VNC", "high", "remote desktop, weak authentication"),
    6379: ("Redis", "critical", "often runs with no password"),
    9200: ("Elasticsearch", "high", "frequently exposed with no auth"),
    11211: ("Memcached", "high", "amplification attacks, no auth"),
    27017: ("MongoDB", "high", "frequently exposed with no auth"),
}
BENIGN_UDP = {68, 123, 546, 5353, 1900, 5355}   # DHCP, NTP, DHCPv6, mDNS, SSDP, LLMNR


def _scope(ip):
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return "network"
    if a.is_loopback:
        return "local"
    if a.is_unspecified:
        return "all"
    return "lan"


def collect_ports():
    rows, seen = [], set()
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return None
    for c in conns:
        tcp = c.type == 1
        if tcp and c.status != psutil.CONN_LISTEN:
            continue
        if not tcp and c.raddr:
            continue
        if not c.laddr:
            continue
        ip, port = c.laddr.ip, c.laddr.port
        name = ""
        if c.pid:
            try:
                name = psutil.Process(c.pid).name()
            except psutil.Error:
                name = "?"
        proto = "tcp" if tcp else "udp"
        scope = _scope(ip)
        key = (proto, port, name, scope)
        if key in seen:
            continue
        seen.add(key)
        rows.append({"proto": proto, "addr": ip, "port": port, "process": name or "(unknown)",
                     "pid": c.pid, "scope": scope})
    rows.sort(key=lambda r: (r["scope"] != "all", r["scope"] != "lan", r["port"]))
    return rows


class PortsCheck(Check):
    id = "ports"
    title = "Listening ports"
    category = CAT

    def run(self, ctx):
        rows = collect_ports()
        if rows is None:
            return [skip("net.ports", CAT, "Listening ports", "Socket table is not readable.")]
        ctx.artifacts["ports"] = rows
        res = []
        exposed = [r for r in rows if r["scope"] in ("all", "lan")]
        ev = ["%s %s:%d  %s" % (r["proto"], r["addr"], r["port"], r["process"]) for r in exposed]
        reported = set()
        for r in exposed:
            if r["port"] in RISKY and r["port"] not in reported:
                name, sev, why = RISKY[r["port"]]
                reported.add(r["port"])
                res.append(bad("net.risky_%d" % r["port"], CAT, "%s reachable from the network" % name, sev,
                               "%s (port %d) is listening on %s - it %s." % (name, r["port"], r["addr"], why),
                               "Bind it to 127.0.0.1, firewall it, or stop the service if unused.",
                               ["sudo ss -ltnp 'sport = :%d'" % r["port"],
                                "sudo systemctl disable --now <service-name>"],
                               evidence=["%s %s:%d  %s" % (r["proto"], r["addr"], r["port"], r["process"])]))
        generic = [r for r in exposed if r["port"] not in RISKY and
                   not (r["proto"] == "udp" and r["port"] in BENIGN_UDP)]
        if generic:
            tcp_all = [r for r in generic if r["proto"] == "tcp"]
            sev = "medium" if len(tcp_all) > 5 else "low"
            res.append(warn("net.exposed_services", CAT, "%d other network-facing socket(s)" % len(generic), sev,
                            "These services accept connections from other machines. Make sure each one is intentional.",
                            "Bind unneeded services to localhost or close them.",
                            evidence=["%s %s:%d  %s" % (r["proto"], r["addr"], r["port"], r["process"])
                                      for r in generic][:40]))
        if not exposed:
            res.append(ok("net.exposed_services", CAT, "No network-facing services",
                          "Nothing listens beyond localhost."))
        elif not generic and not reported:
            res.append(ok("net.exposed_services", CAT, "Only expected discovery protocols exposed",
                          "Only DHCP/mDNS/NTP-style sockets are open.", ev[:10]))
        if not ctx.is_root and any(r["process"] == "(unknown)" for r in rows):
            res.append(info("net.ports_note", CAT, "Some process names hidden",
                            "Run as administrator to see which program owns every port."))
        return res


def _firewall_services():
    found = {}
    for unit in ("ufw", "firewalld", "nftables", "iptables", "netfilter-persistent", "shorewall"):
        st = utils.service_state(unit)
        if st == "active":
            found[unit] = st
    return found


class FirewallCheck(Check):
    id = "firewall"
    title = "Firewall"
    category = CAT

    def run(self, ctx):
        services = _firewall_services()
        kernel = None
        if ctx.is_root:
            kernel = self._kernel_rules()
        if kernel is not None:
            policy, nrules, detail = kernel
            if policy == "drop":
                return [ok("net.firewall", CAT, "Firewall active (default deny)",
                           "Incoming traffic is dropped unless a rule allows it.", detail)]
            if nrules > 0:
                return [warn("net.firewall", CAT, "Firewall has rules but default policy is ACCEPT", "medium",
                             "%d rule(s) exist, but anything not matched is allowed in." % nrules,
                             "Set the INPUT default policy to drop/deny.",
                             ["sudo ufw default deny incoming && sudo ufw enable"], evidence=detail)]
            return [bad("net.firewall", CAT, "No active firewall rules", "high",
                        "The kernel packet filter accepts all incoming traffic.",
                        "Enable a firewall such as ufw or firewalld with default-deny incoming.",
                        ["sudo pacman -S ufw && sudo systemctl enable --now ufw && sudo ufw default deny incoming && sudo ufw enable",
                         "sudo apt install ufw && sudo ufw default deny incoming && sudo ufw enable"],
                        evidence=detail)]
        if services:
            return [ok("net.firewall", CAT, "Firewall service running",
                       "Active: %s. (Rule contents need administrator rights to inspect.)" % ", ".join(services))]
        return [warn("net.firewall", CAT, "Firewall could not be confirmed", "medium",
                     "No firewall service is running, and kernel rules can only be read as administrator. "
                     "Re-run as administrator for a definite answer.",
                     "Enable a default-deny firewall.",
                     ["sudo ufw default deny incoming && sudo ufw enable"])]

    def _kernel_rules(self):
        if utils.which("nft"):
            rc, out, err = utils.run(["nft", "list", "ruleset"], timeout=10)
            if rc == 0:
                chains = out.split("chain ")
                policy, rules, drop_found = "accept", 0, False
                for ch in chains[1:]:
                    if "hook input" in ch:
                        if "policy drop" in ch:
                            drop_found = True
                        body = ch.split("{", 1)[-1]
                        rules += sum(1 for l in body.splitlines()
                                     if l.strip() and not l.strip().startswith(("type ", "}", "#", "chain")))
                if drop_found:
                    policy = "drop"
                if out.strip():
                    return policy, rules, ["nftables ruleset: %d input rule(s)" % rules]
        if utils.which("iptables"):
            rc, out, _ = utils.run(["iptables", "-S", "INPUT"], timeout=10)
            if rc == 0:
                pol = [l for l in out.splitlines() if l.startswith("-P INPUT")]
                rules = len([l for l in out.splitlines() if l.startswith("-A INPUT")])
                p = "drop" if pol and ("DROP" in pol[0] or "REJECT" in pol[0]) else "accept"
                return p, rules, (pol or ["-P INPUT ?"]) + ["%d INPUT rule(s)" % rules]
        return None
