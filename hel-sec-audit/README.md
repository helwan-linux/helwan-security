# Helwan Security Audit (`hel-sec-audit`)

فاحص أمان حقيقي لنظام لينكس — **كل نتيجة بتتقرا من حالة الجهاز الفعلية** (النواة، المنافذ، الصلاحيات، ملفات الإعداد، العمليات، ومدير الحزم). مفيش أي محاكاة.

A real, **read-only** security audit for Linux (built for Helwan Linux / Arch, works on Debian/Ubuntu and Fedora too).

## What it checks (14 modules, ~80 controls)
| Category | Examples |
|---|---|
| Updates & Vulnerabilities | pending updates, security updates, reboot needed, last update age, **real CVE matching** against the Arch Security Tracker (installed version vs fixed version) |
| Network Exposure | every listening socket + owning program, risky services (Telnet, SMB, Redis, Docker API…), firewall default policy |
| Remote Access | effective sshd config: root login, passwords, empty passwords, weak ciphers |
| Accounts & Authentication | UID 0 extras, empty/obsolete password hashes, `NOPASSWD` sudo, SSH keys without passphrase, home privacy, docker group |
| File System & Permissions | shadow/sudoers modes, **SUID/SGID inventory** (GTFOBins-aware), world-writable system files, sticky /tmp, mount options |
| Kernel & Platform | 19 sysctl hardening controls, CPU vulnerability mitigations, Secure Boot, lockdown, AppArmor/SELinux, disk encryption, taint flags |
| Services & Processes | legacy plaintext services, failed units, time sync |
| Threat Indicators | `ld.so.preload` rootkit sign, processes running from /tmp or deleted, miners, reverse-shell connections, malicious cron/autostart lines, SSH brute-force in the journal |
| Malware Defense & Integrity | ClamAV signature age, **package checksum verification** (full scan) |
| Browser Privacy | Firefox / Chromium-family safety settings |

## Honest by design
* Controls that need root show as **Not verified** and are *never* counted as passed. The dashboard shows the verified-coverage percentage.
* Nothing is changed on your system. Fix commands are shown for you to review.
* The CVE lookup downloads a public list; nothing about your machine is uploaded (can be disabled in Settings).

## Use
```bash
hel-sec-audit                       # GUI
hel-sec-audit --cli --profile full  # terminal / cron; add --json out.json --html out.html
sudo hel-sec-audit                  # or use the "Run as administrator" button (polkit)
```
Exit code: 2 = critical issues, 1 = high issues, 0 = otherwise.

Reports: PDF, HTML (self-contained), JSON, text. History and trend are kept in `~/.local/share/hel-sec-audit`.

## Dependencies
`python`, `python-pyqt5`, `python-psutil` (optional: `polkit`, `pacman-contrib`, `clamav`, `debsums`).
License: MIT.
