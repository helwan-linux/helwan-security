"""Headless mode: python main.py --cli [--profile full] [--json FILE] [--html FILE] [--no-online]"""
import argparse
import sys

from core import report
from core.scanner import Scanner, load_settings, save_history


def main(argv):
    ap = argparse.ArgumentParser(prog="hel-sec-audit", description="Helwan Linux security audit")
    ap.add_argument("--cli", action="store_true", help="run without the GUI")
    ap.add_argument("--profile", choices=["quick", "full"], default="quick")
    ap.add_argument("--no-online", action="store_true", help="do not query vulnerability databases")
    ap.add_argument("--json"), ap.add_argument("--html"), ap.add_argument("--text")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)
    s = load_settings()
    sc = Scanner(a.profile, online=not a.no_online and s.get("online", True), disabled=s.get("disabled", []))
    res = sc.run(progress=None if a.quiet else (lambda i, n, t: sys.stderr.write("\r[%d/%d] %-40s" % (i, n, t))))
    sys.stderr.write("\n")
    if a.json:
        open(a.json, "w", encoding="utf-8").write(report.to_json(res))
    if a.html:
        open(a.html, "w", encoding="utf-8").write(report.to_html(res))
    if a.text:
        open(a.text, "w", encoding="utf-8").write(report.to_text(res))
    save_history(res)
    if not a.quiet:
        print(report.to_text(res))
    return 2 if res.counts.get("critical") else 1 if res.counts.get("high") else 0
