from .kernel import KernelCheck, PlatformCheck
from .network import PortsCheck, FirewallCheck
from .ssh import SSHCheck
from .accounts import AccountsCheck
from .filesystem import PermissionsCheck, SuidCheck
from .updates import UpdatesCheck
from .services import ServicesCheck
from .threats import ThreatCheck
from .defense import AntivirusCheck, IntegrityCheck, BrowserCheck

ALL_CHECKS = [UpdatesCheck, PortsCheck, FirewallCheck, SSHCheck, AccountsCheck, PermissionsCheck, SuidCheck,
              KernelCheck, PlatformCheck, ServicesCheck, ThreatCheck, AntivirusCheck, IntegrityCheck, BrowserCheck]

CATEGORIES = ["Updates & Vulnerabilities", "Network Exposure", "Remote Access", "Accounts & Authentication",
              "File System & Permissions", "Kernel & Platform", "Services & Processes", "Threat Indicators",
              "Malware Defense & Integrity", "Browser Privacy"]
