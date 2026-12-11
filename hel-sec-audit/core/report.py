"""Report writers: self-contained HTML (modern), Qt-compatible HTML for PDF, JSON, plain text."""
import html
import json

from core.models import SEV_ORDER

SEV_COL = {"critical": "#ff4d6d", "high": "#ff8a3d", "medium": "#f5c542", "low": "#4cc9f0", "info": "#8b95a7"}
ST_LABEL = {"fail": "FAIL", "warn": "WARN", "pass": "PASS", "skip": "NOT VERIFIED", "info": "INFO", "error": "ERROR"}
GRADE_COL = {"A": "#2ee59d", "B": "#8fe388", "C": "#f5c542", "D": "#ff8a3d", "F": "#ff4d6d"}
esc = html.escape


def _group(findings):
    g = {}
    for f in findings:
        g.setdefault(f.category, []).append(f)
    return g


def to_json(result):
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def to_text(result):
    L = ["HELWAN SECURITY AUDIT", "=" * 60,
         "Date: %s   Profile: %s   Privileges: %s" % (result.started, result.profile,
                                                     "administrator" if result.is_root else "standard user"),
         "Score: %d/100 (grade %s)   Coverage: %d%% of controls verified" % (result.score, result.grade, result.coverage),
         "Issues: " + ", ".join("%d %s" % (v, k) for k, v in result.counts.items() if v) or "none", ""]
    for k, v in result.info.items():
        L.append("  %-16s %s" % (k, v))
    for cat, items in _group(result.findings).items():
        L += ["", cat.upper(), "-" * len(cat)]
        for f in items:
            L.append("[%s%s] %s" % (ST_LABEL[f.status], "/" + f.severity.upper() if f.is_issue else "", f.title))
            if f.summary and f.status != "pass":
                L.append("    " + f.summary)
            for e in f.evidence[:12]:
                L.append("      > " + e)
            if f.is_issue and f.remediation:
                L.append("    Fix: " + f.remediation)
            for c in f.fix:
                L.append("      $ " + c)
    return "\n".join(L) + "\n"


def to_html(result):
    """Standalone modern HTML (browser). Dark by default, follows the system light preference."""
    issues = [f for f in result.findings if f.is_issue]
    rows = []
    for cat, items in _group(result.findings).items():
        bad_items = [f for f in items if f.is_issue]
        rows.append('<section><h2>%s <span class="pill">%d issue%s</span></h2>' %
                    (esc(cat), len(bad_items), "" if len(bad_items) == 1 else "s"))
        for f in items:
            col = SEV_COL[f.severity] if f.is_issue else ("#2ee59d" if f.status == "pass" else "#8b95a7")
            body = ""
            if f.summary:
                body += "<p>%s</p>" % esc(f.summary)
            if f.evidence:
                body += "<pre>%s</pre>" % esc("\n".join(f.evidence[:30]))
            if f.is_issue and f.remediation:
                body += '<p class="fix"><b>How to fix:</b> %s</p>' % esc(f.remediation)
            if f.fix:
                body += "<pre class='cmd'>%s</pre>" % esc("\n".join(f.fix))
            tag = ST_LABEL[f.status] + (" · " + f.severity.upper() if f.is_issue else "")
            cls = "issue" if f.is_issue else "ok"
            rows.append('<details class="%s" %s><summary><i style="background:%s"></i><span>%s</span>'
                        '<em style="color:%s">%s</em></summary>%s</details>' %
                        (cls, "open" if f.is_issue and f.severity in ("critical", "high") else "", col, esc(f.title), col, tag, body))
        rows.append("</section>")
    sysrows = "".join("<tr><td>%s</td><td>%s</td></tr>" % (esc(k), esc(str(v))) for k, v in result.info.items())
    chips = "".join('<span class="chip" style="--c:%s"><b>%d</b> %s</span>' % (SEV_COL[k], v, k)
                    for k, v in result.counts.items() if k != "info")
    gc = GRADE_COL[result.grade]
    circ = 2 * 3.14159 * 54
    off = circ * (1 - result.score / 100)
    return """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Helwan Security Audit — %(date)s</title><style>
:root{--bg:#0b1020;--card:#131a2e;--line:#232c47;--tx:#e6ebf5;--mut:#8b95a7;--ac:#5b8cff}
@media(prefers-color-scheme:light){:root{--bg:#f3f5fb;--card:#fff;--line:#dde2ef;--tx:#1a2238;--mut:#5d6881}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.55 system-ui,'Segoe UI',Roboto,sans-serif}
.wrap{max-width:980px;margin:0 auto;padding:32px 20px 64px}
header{display:flex;gap:28px;align-items:center;flex-wrap:wrap;background:linear-gradient(135deg,#1b2a5e,#0f1733);color:#fff;border-radius:20px;padding:28px;margin-bottom:24px}
header h1{margin:0 0 4px;font-size:26px}header p{margin:0;opacity:.75}
.ring{position:relative;width:130px;height:130px}.ring svg{transform:rotate(-90deg)}
.ring div{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.ring b{font-size:34px;line-height:1}.ring span{font-size:12px;opacity:.7}
.chip{display:inline-block;margin:10px 8px 0 0;padding:4px 12px;border-radius:99px;border:1px solid var(--c);color:var(--c);font-size:13px;text-transform:capitalize}
section{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:8px 18px 14px;margin:16px 0}
h2{font-size:17px;margin:14px 0 8px}.pill{font-size:12px;color:var(--mut);font-weight:400;margin-left:8px}
details{border-top:1px solid var(--line);padding:9px 0}details:first-of-type{border-top:0}
summary{cursor:pointer;display:flex;align-items:center;gap:10px;list-style:none}summary::-webkit-details-marker{display:none}
summary i{width:9px;height:9px;border-radius:50%%;flex:none}summary span{flex:1}summary em{font-size:11px;font-style:normal;font-weight:700;letter-spacing:.5px}
details.ok summary span{color:var(--mut)}details p{margin:8px 0 4px 19px}.fix{color:var(--tx)}
pre{margin:8px 0 4px 19px;padding:10px 12px;border-radius:10px;background:rgba(127,140,170,.12);overflow:auto;font:12.5px/1.5 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap}
pre.cmd{border-left:3px solid var(--ac)}table{width:100%%;border-collapse:collapse}td{padding:6px 4px;border-top:1px solid var(--line)}td:first-child{color:var(--mut);width:150px}
footer{color:var(--mut);font-size:12.5px;text-align:center;margin-top:28px}
@media print{body{background:#fff;color:#000}header{color:#fff;-webkit-print-color-adjust:exact;print-color-adjust:exact}details{break-inside:avoid}}
</style></head><body><div class="wrap">
<header><div class="ring"><svg width="130" height="130"><circle cx="65" cy="65" r="54" stroke="rgba(255,255,255,.15)" stroke-width="11" fill="none"/>
<circle cx="65" cy="65" r="54" stroke="%(gc)s" stroke-width="11" fill="none" stroke-linecap="round" stroke-dasharray="%(circ).1f" stroke-dashoffset="%(off).1f"/></svg>
<div><b style="color:%(gc)s">%(score)d</b><span>Grade %(grade)s</span></div></div>
<div><h1>Helwan Security Audit</h1><p>%(date)s · %(profile)s scan · %(dur).0fs · %(priv)s</p>
<p>%(cov)d%% of controls could be verified on this machine</p>%(chips)s</div></header>
<section><h2>System</h2><table>%(sys)s</table></section>
%(rows)s
<footer>Every result above comes from reading this machine's real state (kernel, files, sockets, package manager). Items marked NOT VERIFIED could not be checked without administrator rights and are never counted as passed.<br>Generated by hel-sec-audit · Helwan Linux</footer>
</div></body></html>""" % dict(date=esc(result.started), gc=gc, circ=circ, off=off, score=result.score, grade=result.grade,
                              profile=result.profile, dur=result.duration, cov=result.coverage, chips=chips,
                              priv="administrator" if result.is_root else "standard user", sys=sysrows, rows="\n".join(rows))


def to_pdf_html(result):
    """Simpler markup that Qt's rich-text engine renders well (used for PDF export)."""
    gc = GRADE_COL[result.grade]
    out = ['<html><body style="font-family:Helvetica,Arial,sans-serif;color:#1a2238;font-size:10pt">']
    out.append('<table width="100%%" cellpadding="14" style="background-color:#12204f"><tr>'
               '<td width="90" align="center"><span style="font-size:34pt;font-weight:bold;color:%s">%d</span><br>'
               '<span style="color:#cfd8f3">Grade %s</span></td>'
               '<td><span style="font-size:20pt;color:#ffffff;font-weight:bold">Helwan Security Audit</span><br>'
               '<span style="color:#cfd8f3">%s &middot; %s scan &middot; %s<br>%d%% of controls verified</span></td></tr></table>'
               % (gc, result.score, result.grade, esc(result.started), result.profile,
                  "administrator" if result.is_root else "standard user", result.coverage))
    out.append("<p>" + " &nbsp; ".join('<span style="color:%s"><b>%d</b> %s</span>' % (SEV_COL[k], v, k)
                                        for k, v in result.counts.items() if k != "info") + "</p>")
    out.append('<h3>System</h3><table cellpadding="3" width="100%">')
    for k, v in result.info.items():
        out.append('<tr><td width="25%%" style="color:#5d6881">%s</td><td>%s</td></tr>' % (esc(k), esc(str(v))))
    out.append("</table>")
    for cat, items in _group(result.findings).items():
        n = sum(1 for f in items if f.is_issue)
        out.append('<h3 style="color:#12204f;border-bottom:1px solid #c9d1e6">%s <span style="color:#8b95a7;font-size:9pt">(%d issue%s)</span></h3>'
                   % (esc(cat), n, "" if n == 1 else "s"))
        for f in items:
            col = SEV_COL[f.severity] if f.is_issue else ("#1faa74" if f.status == "pass" else "#8b95a7")
            tag = ST_LABEL[f.status] + (" / " + f.severity.upper() if f.is_issue else "")
            out.append('<p style="margin:3px 0"><span style="color:%s"><b>[%s]</b></span> <b>%s</b>' % (col, tag, esc(f.title)))
            if f.is_issue or f.status == "skip":
                if f.summary:
                    out.append("<br>" + esc(f.summary))
                for e in f.evidence[:8]:
                    out.append('<br><span style="font-family:Courier;font-size:8pt;color:#4a5570">&nbsp;&nbsp;%s</span>' % esc(e))
                if f.remediation:
                    out.append("<br><i>Fix:</i> " + esc(f.remediation))
                for c in f.fix[:3]:
                    out.append('<br><span style="font-family:Courier;font-size:8pt;color:#1b4fd1">&nbsp;&nbsp;$ %s</span>' % esc(c))
            out.append("</p>")
    out.append('<p style="color:#8b95a7;font-size:8pt">Results come from the live state of this machine. "Not verified" '
               'items need administrator rights and are never counted as passed.</p></body></html>')
    return "".join(out)
