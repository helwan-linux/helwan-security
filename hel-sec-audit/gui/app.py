import os
import subprocess
import sys

from PyQt5.QtCore import Qt, QThread, pyqtSignal, QSize, QTimer
from PyQt5.QtGui import QIcon, QColor, QFont, QTextDocument, QPageSize, QGuiApplication
from PyQt5.QtPrintSupport import QPrinter
from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel,
                             QPushButton, QStackedWidget, QFrame, QProgressBar, QTreeWidget, QTreeWidgetItem,
                             QLineEdit, QComboBox, QCheckBox, QTextBrowser, QTableWidget, QTableWidgetItem,
                             QHeaderView, QFileDialog, QMenu, QMessageBox, QScrollArea, QListWidget, QListWidgetItem,
                             QSplitter, QAbstractItemView)

from core import report
from core.checks import ALL_CHECKS, CATEGORIES
from core.models import SEV_ORDER, ISSUE_STATES
from core.scanner import (Scanner, ScanResult, load_settings, save_settings, save_history, load_history, diff)
from gui.theme import THEMES, SEV, GRADE, qss
from gui.widgets import ScoreRing, Sparkline, StackBar, ClickFrame, dot_icon, chip

HERE = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
STATE_COLOR = {"pass": "#2ee59d", "skip": "#8b95a7", "info": "#8b95a7", "error": "#8b95a7"}


class ScanWorker(QThread):
    progress = pyqtSignal(int, int, str)
    done = pyqtSignal(object)
    failed = pyqtSignal(str)
    cancelled = pyqtSignal()

    def __init__(self, profile, online, disabled):
        super().__init__()
        self._stop = False
        self.args = (profile, online, disabled)

    def cancel(self):
        self._stop = True

    def run(self):
        from core.context import Cancelled
        try:
            sc = Scanner(self.args[0], self.args[1], self.args[2], cancel_flag=lambda: self._stop)
            res = sc.run(progress=lambda i, n, t: self.progress.emit(i, n, t))
            self.done.emit(res)
        except Cancelled:
            self.cancelled.emit()
        except Exception as exc:
            self.failed.emit("%s: %s" % (type(exc).__name__, exc))


def h(text, name):
    l = QLabel(text)
    l.setObjectName(name)
    return l


def card(layout_cls=QVBoxLayout, margins=(20, 18, 20, 18), spacing=10):
    f = QFrame()
    f.setObjectName("card")
    lay = layout_cls(f)
    lay.setContentsMargins(*margins)
    lay.setSpacing(spacing)
    return f, lay


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.settings = load_settings()
        self.t = THEMES.get(self.settings["theme"], THEMES["dark"])
        self.result = None
        self.worker = None
        self.setWindowTitle("Helwan Security Audit")
        self.resize(1240, 800)
        self.setMinimumSize(1020, 660)
        icon = os.path.join(HERE, "gui", "assets", "app_icon.png")
        if os.path.exists(icon):
            self.setWindowIcon(QIcon(icon))
        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(self._sidebar())
        right = QVBoxLayout()
        right.setContentsMargins(0, 0, 0, 0)
        right.setSpacing(0)
        self.banner = self._banner()
        right.addWidget(self.banner)
        self.stack = QStackedWidget()
        right.addWidget(self.stack, 1)
        outer.addLayout(right, 1)
        self.p_dash = self._page_dashboard()
        self.p_find = self._page_findings()
        self.p_sys = self._page_system()
        self.p_hist = self._page_history()
        self.p_set = self._page_settings()
        self.p_about = self._page_about()
        for p in (self.p_dash, self.p_find, self.p_sys, self.p_hist, self.p_set, self.p_about):
            self.stack.addWidget(p)
        self.apply_theme()
        self.nav(0)
        hist = load_history(30)
        if hist:
            self.show_result(hist[-1], animate=False, from_history=True)
        self._refresh_history()

    # ---------------------------------------------------------------- layout
    def _sidebar(self):
        w = QWidget()
        w.setObjectName("sidebar")
        w.setFixedWidth(226)
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 22, 14, 16)
        lay.setSpacing(4)
        logo = h("◈  Helwan Security", "logo")
        lay.addWidget(logo)
        sub = h("Audit & hardening", "muted")
        sub.setContentsMargins(26, 0, 0, 18)
        lay.addWidget(sub)
        self.nav_btns = []
        for i, name in enumerate(["Dashboard", "Findings", "System", "History", "Settings", "About"]):
            b = QPushButton("   " + name)
            b.setObjectName("nav")
            b.setCheckable(True)
            b.clicked.connect(lambda _, i=i: self.nav(i))
            lay.addWidget(b)
            self.nav_btns.append(b)
        lay.addStretch()
        self.priv_lbl = QLabel()
        self.priv_lbl.setWordWrap(True)
        self.priv_lbl.setObjectName("muted")
        lay.addWidget(self.priv_lbl)
        return w

    def _banner(self):
        f = QFrame()
        f.setObjectName("banner")
        f.setContentsMargins(0, 0, 0, 0)
        lay = QHBoxLayout(f)
        lay.setContentsMargins(16, 10, 12, 10)
        msg = QLabel("Running as a standard user: some controls (firewall rules, password hashes, sudoers, "
                     "journal) cannot be inspected and will be shown as “Not verified”.")
        msg.setWordWrap(True)
        msg.setStyleSheet("color:#f3d98b;")
        lay.addWidget(msg, 1)
        b = QPushButton("Run as administrator")
        b.clicked.connect(self.elevate)
        lay.addWidget(b)
        x = QPushButton("✕")
        x.setFixedWidth(34)
        x.clicked.connect(f.hide)
        lay.addWidget(x)
        if os.geteuid() == 0:
            f.hide()
        return f

    def nav(self, i):
        self.stack.setCurrentIndex(i)
        for k, b in enumerate(self.nav_btns):
            b.setChecked(k == i)

    # ------------------------------------------------------------ dashboard
    def _page_dashboard(self):
        page = QWidget()
        page.setObjectName("page")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(30, 26, 30, 24)
        lay.setSpacing(18)
        top = QHBoxLayout()
        col = QVBoxLayout()
        col.addWidget(h("Security overview", "h1"))
        self.headline = h("Run a scan to see how secure this machine really is.", "muted")
        self.headline.setWordWrap(True)
        col.addWidget(self.headline)
        top.addLayout(col, 1)
        self.exp_btn = QPushButton("Export report  ▾")
        self.exp_btn.setEnabled(False)
        self.exp_btn.clicked.connect(self.export_menu)
        top.addWidget(self.exp_btn, 0, Qt.AlignTop)
        lay.addLayout(top)

        row = QHBoxLayout()
        row.setSpacing(18)
        c1, l1 = card(margins=(18, 16, 18, 20), spacing=8)
        c1.setFixedWidth(300)
        self.ring = ScoreRing()
        l1.addWidget(self.ring, 1)
        self.chips_row = QHBoxLayout()
        self.chips_row.setSpacing(6)
        l1.addLayout(self.chips_row)
        self.prog = QProgressBar()
        self.prog.setRange(0, 100)
        self.prog.hide()
        l1.addWidget(self.prog)
        self.prog_lbl = h("", "muted")
        self.prog_lbl.setAlignment(Qt.AlignCenter)
        self.prog_lbl.hide()
        l1.addWidget(self.prog_lbl)
        self.profile = QComboBox()
        self.profile.addItem("Quick scan (≈10 s)", "quick")
        self.profile.addItem("Full scan (deep, minutes)", "full")
        self.profile.setCurrentIndex(0 if self.settings.get("profile") != "full" else 1)
        l1.addWidget(self.profile)
        self.scan_btn = QPushButton("Start scan")
        self.scan_btn.setObjectName("primary")
        self.scan_btn.clicked.connect(self.toggle_scan)
        l1.addWidget(self.scan_btn)
        row.addWidget(c1)

        c2, l2 = card(margins=(22, 18, 22, 18))
        l2.addWidget(h("Fix these first", "h2"))
        self.fixfirst = QVBoxLayout()
        self.fixfirst.setSpacing(2)
        l2.addLayout(self.fixfirst)
        self.fix_empty = QLabel("Your top priorities will appear here after the first scan.")
        self.fix_empty.setObjectName("muted")
        self.fixfirst.addWidget(self.fix_empty)
        l2.addStretch()
        self.cov_lbl = h("", "muted")
        self.cov_lbl.setWordWrap(True)
        l2.addWidget(self.cov_lbl)
        row.addWidget(c2, 1)
        lay.addLayout(row, 0)

        lay.addWidget(h("Categories", "h2"))
        grid = QGridLayout()
        grid.setSpacing(12)
        self.cat_cards = {}
        for i, cat in enumerate(CATEGORIES):
            fr = ClickFrame()
            fr.setObjectName("catcard")
            fr.setFixedHeight(92)
            v = QVBoxLayout(fr)
            v.setContentsMargins(16, 12, 16, 12)
            v.setSpacing(5)
            top = QHBoxLayout()
            nm = QLabel(cat)
            nm.setStyleSheet("font-weight:600;")
            st = QLabel("—")
            st.setObjectName("muted")
            top.addWidget(nm, 1)
            top.addWidget(st)
            v.addLayout(top)
            bar = StackBar()
            v.addWidget(bar)
            det = QLabel("not scanned")
            det.setObjectName("muted")
            v.addWidget(det)
            fr.clicked.connect(lambda c=cat: self.open_category(c))
            grid.addWidget(fr, i // 3, i % 3)
            self.cat_cards[cat] = (st, bar, det)
        lay.addLayout(grid)
        lay.addStretch()
        sa = QScrollArea()
        sa.setWidgetResizable(True)
        sa.setFrameShape(QFrame.NoFrame)
        sa.setWidget(page)
        return sa

    # ------------------------------------------------------------- findings
    def _page_findings(self):
        page = QWidget()
        page.setObjectName("page")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(30, 26, 30, 24)
        lay.setSpacing(14)
        lay.addWidget(h("Findings", "h1"))
        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search findings…")
        self.search.textChanged.connect(self.refilter)
        bar.addWidget(self.search, 1)
        self.f_sev = QComboBox()
        self.f_sev.addItem("All severities", "")
        for s in ("critical", "high", "medium", "low"):
            self.f_sev.addItem(s.capitalize(), s)
        self.f_sev.currentIndexChanged.connect(self.refilter)
        bar.addWidget(self.f_sev)
        self.f_cat = QComboBox()
        self.f_cat.addItem("All categories", "")
        for c in CATEGORIES:
            self.f_cat.addItem(c, c)
        self.f_cat.currentIndexChanged.connect(self.refilter)
        bar.addWidget(self.f_cat)
        self.f_pass = QCheckBox("Show passed && info")
        self.f_pass.stateChanged.connect(self.refilter)
        bar.addWidget(self.f_pass)
        lay.addLayout(bar)
        sp = QSplitter(Qt.Horizontal)
        sp.setChildrenCollapsible(False)
        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setIconSize(QSize(12, 12))
        self.tree.setIndentation(14)
        self.tree.currentItemChanged.connect(self.show_detail)
        sp.addWidget(self.tree)
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        self.detail = QTextBrowser()
        self.detail.setOpenExternalLinks(True)
        rl.addWidget(self.detail, 1)
        self.copy_btn = QPushButton("Copy fix commands")
        self.copy_btn.clicked.connect(self.copy_fix)
        self.copy_btn.hide()
        rl.addWidget(self.copy_btn)
        sp.addWidget(right)
        sp.setSizes([430, 560])
        lay.addWidget(sp, 1)
        self._cur_finding = None
        return page

    def refilter(self, *_):
        if not self.result:
            return
        self.tree.clear()
        q = self.search.text().lower().strip()
        sev = self.f_sev.currentData()
        cat = self.f_cat.currentData()
        showpass = self.f_pass.isChecked()
        groups = {}
        first = None
        for f in self.result.findings:
            if not showpass and not f.is_issue and f.status != "skip":
                continue
            if sev and f.severity != sev:
                continue
            if cat and f.category != cat:
                continue
            if q and q not in (f.title + " " + f.summary + " " + " ".join(f.evidence)).lower():
                continue
            g = groups.get(f.category)
            if g is None:
                g = QTreeWidgetItem([f.category])
                g.setFlags(Qt.ItemIsEnabled)
                fnt = g.font(0)
                fnt.setBold(True)
                g.setFont(0, fnt)
                groups[f.category] = g
            it = QTreeWidgetItem([f.title])
            col = SEV[f.severity] if f.is_issue else STATE_COLOR.get(f.status, "#8b95a7")
            it.setIcon(0, dot_icon(col))
            it.setData(0, Qt.UserRole, f)
            g.addChild(it)
            first = first or it
        order = {c: i for i, c in enumerate(CATEGORIES)}
        for c in sorted(groups, key=lambda c: order.get(c, 99)):
            self.tree.addTopLevelItem(groups[c])
            groups[c].setText(0, "%s  (%d)" % (c, groups[c].childCount()))
            groups[c].setExpanded(True)
        if first:
            self.tree.setCurrentItem(first)
        else:
            self.detail.setHtml("<p style='color:%s'>Nothing matches these filters.</p>" % self.t["mut"])
            self.copy_btn.hide()

    def show_detail(self, item, _=None):
        if not item:
            return
        f = item.data(0, Qt.UserRole)
        if f is None:
            return
        self._cur_finding = f
        t = self.t
        col = SEV[f.severity] if f.is_issue else STATE_COLOR.get(f.status, "#8b95a7")
        label = {"fail": "ISSUE", "warn": "WARNING", "pass": "PASSED", "skip": "NOT VERIFIED", "info": "INFO",
                 "error": "COULD NOT RUN"}[f.status]
        if f.is_issue:
            label += " · " + f.severity.upper()
        code = "background-color:%s;font-family:monospace;font-size:12px;white-space:pre-wrap;" % t["card2"]
        html = ["<div style='font-size:12px;color:%s;font-weight:bold;letter-spacing:1px'>%s</div>" % (col, label),
                "<h2 style='margin:4px 0 2px 0'>%s</h2><div style='color:%s'>%s</div><br>" % (
                    report.esc(f.title), t["mut"], report.esc(f.category))]
        if f.summary:
            html.append("<p style='font-size:13px'>%s</p>" % report.esc(f.summary))
        if f.evidence:
            html.append("<p style='color:%s'><b>Evidence from this machine</b></p><pre style='%s'>%s</pre>" % (
                t["mut"], code, report.esc("\n".join(f.evidence[:40]))))
        if f.remediation:
            html.append("<p><b>How to fix</b><br>%s</p>" % report.esc(f.remediation))
        if f.fix:
            html.append("<pre style='%scolor:%s'>%s</pre>" % (code, t["ac"], report.esc("\n".join(f.fix))))
        for r in f.refs:
            html.append("<p><a href='%s' style='color:%s'>%s</a></p>" % (r, t["ac"], r))
        if f.status == "skip":
            html.append("<p style='color:%s'>This control was not counted as passed or failed. Re-run as "
                        "administrator to verify it.</p>" % t["mut"])
        self.detail.setHtml("".join(html))
        self.copy_btn.setVisible(bool(f.fix))

    def copy_fix(self):
        if self._cur_finding and self._cur_finding.fix:
            QGuiApplication.clipboard().setText("\n".join(self._cur_finding.fix))
            self.copy_btn.setText("Copied ✓")
            QTimer.singleShot(1400, lambda: self.copy_btn.setText("Copy fix commands"))

    def open_category(self, cat):
        if not self.result:
            return
        self.f_cat.setCurrentIndex(max(0, self.f_cat.findData(cat)))
        self.f_pass.setChecked(True)
        self.nav(1)
        self.refilter()

    # --------------------------------------------------------------- system
    def _page_system(self):
        page = QWidget()
        page.setObjectName("page")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(30, 26, 30, 24)
        lay.setSpacing(14)
        lay.addWidget(h("System", "h1"))
        self.sys_tbl = QTableWidget(0, 2)
        self.sys_tbl.horizontalHeader().setVisible(False)
        self.sys_tbl.verticalHeader().setVisible(False)
        self.sys_tbl.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.sys_tbl.setColumnWidth(0, 160)
        self.sys_tbl.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.sys_tbl.setSelectionMode(QAbstractItemView.NoSelection)
        self.sys_tbl.setShowGrid(False)
        self.sys_tbl.setMaximumHeight(300)
        lay.addWidget(self.sys_tbl)
        lay.addWidget(h("Listening network sockets", "h2"))
        self.port_tbl = QTableWidget(0, 5)
        self.port_tbl.setHorizontalHeaderLabels(["Proto", "Address", "Port", "Program", "Reachable from"])
        self.port_tbl.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.port_tbl.verticalHeader().setVisible(False)
        self.port_tbl.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.port_tbl.setSelectionBehavior(QAbstractItemView.SelectRows)
        lay.addWidget(self.port_tbl, 1)
        return page

    # -------------------------------------------------------------- history
    def _page_history(self):
        page = QWidget()
        page.setObjectName("page")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(30, 26, 30, 24)
        lay.setSpacing(14)
        lay.addWidget(h("History", "h1"))
        c, cl = card()
        cl.addWidget(h("Score over time", "h2"))
        self.spark = Sparkline()
        cl.addWidget(self.spark)
        lay.addWidget(c)
        self.diff_lbl = QLabel("")
        self.diff_lbl.setWordWrap(True)
        self.diff_lbl.setTextFormat(Qt.RichText)
        lay.addWidget(self.diff_lbl)
        self.hist_list = QListWidget()
        lay.addWidget(self.hist_list, 1)
        return page

    def _refresh_history(self):
        hist = load_history(30)
        self.hist = hist
        self.spark.set_points([r.score for r in hist])
        self.hist_list.clear()
        for r in reversed(hist):
            it = QListWidgetItem("%s    score %d (%s)    %d issues    %s scan%s" % (
                r.started, r.score, r.grade, sum(r.counts.values()), r.profile,
                "" if r.is_root else "    (limited: standard user)"))
            it.setIcon(dot_icon(GRADE.get(r.grade, "#888")))
            self.hist_list.addItem(it)
        if len(hist) >= 2:
            fixed, new = diff(hist[-2], hist[-1])
            self.diff_lbl.setText("<span style='color:%s'>Since the previous scan: <b>%d fixed</b></span> &nbsp;·&nbsp; "
                                  "<span style='color:%s'><b>%d new</b> issue(s)</span>" % (self.t["ok"], len(fixed), SEV["high"], len(new)))
        else:
            self.diff_lbl.setText("")

    # ------------------------------------------------------------- settings
    def _page_settings(self):
        page = QWidget()
        page.setObjectName("page")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(30, 26, 30, 24)
        lay.setSpacing(14)
        lay.addWidget(h("Settings", "h1"))
        c, cl = card()
        cl.addWidget(h("Checks to run", "h2"))
        self.check_boxes = {}
        for cls in ALL_CHECKS:
            cb = QCheckBox("%s%s" % (cls.title, "   (full scan only)" if cls.full_only else ""))
            cb.setChecked(cls.id not in self.settings["disabled"])
            cb.stateChanged.connect(self.save_prefs)
            cl.addWidget(cb)
            self.check_boxes[cls.id] = cb
        lay.addWidget(c)
        c2, c2l = card()
        c2l.addWidget(h("Options", "h2"))
        self.cb_online = QCheckBox("Look up known vulnerabilities (CVEs) online — downloads the public Arch Security Tracker; "
                                   "nothing about your system is sent")
        self.cb_online.setChecked(self.settings["online"])
        self.cb_online.stateChanged.connect(self.save_prefs)
        c2l.addWidget(self.cb_online)
        r = QHBoxLayout()
        r.addWidget(QLabel("Theme"))
        self.theme_cb = QComboBox()
        self.theme_cb.addItem("Dark", "dark")
        self.theme_cb.addItem("Light", "light")
        self.theme_cb.setCurrentIndex(0 if self.settings["theme"] == "dark" else 1)
        self.theme_cb.currentIndexChanged.connect(self.change_theme)
        r.addWidget(self.theme_cb)
        r.addStretch()
        c2l.addLayout(r)
        lay.addWidget(c2)
        lay.addStretch()
        return page

    def save_prefs(self, *_):
        self.settings["disabled"] = [k for k, cb in self.check_boxes.items() if not cb.isChecked()]
        self.settings["online"] = self.cb_online.isChecked()
        self.settings["profile"] = self.profile.currentData()
        save_settings(self.settings)

    def change_theme(self):
        self.settings["theme"] = self.theme_cb.currentData()
        self.t = THEMES[self.settings["theme"]]
        save_settings(self.settings)
        self.apply_theme()
        if self._cur_finding:
            it = self.tree.currentItem()
            self.show_detail(it)

    def apply_theme(self):
        t = self.t
        self.setStyleSheet(qss(t))
        self.ring.colors = dict(line=t["line"], tx=t["tx"], mut=t["mut"])
        self.ring.update()
        self.spark.colors = dict(line=t["line"], ac=t["ac"], mut=t["mut"])
        self.spark.update()
        self.priv_lbl.setText(("● Administrator mode" if os.geteuid() == 0 else "● Standard user (limited)"))
        self.priv_lbl.setStyleSheet("color:%s;padding:4px 10px;" % (t["ok"] if os.geteuid() == 0 else "#f3b44b"))

    # ---------------------------------------------------------------- about
    def _page_about(self):
        page = QWidget()
        page.setObjectName("page")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(30, 26, 30, 24)
        lay.addWidget(h("About", "h1"))
        c, cl = card()
        tb = QLabel(
            "<h2 style='margin:0'>Helwan Security Audit</h2>"
            "<p style='color:%s'>Version 1.0 · part of the Helwan Linux project · MIT license</p>"
            "<p>Every result is read from the live state of this machine: kernel parameters, sockets, file permissions, "
            "configuration files, running processes and your package manager. Nothing is simulated.</p>"
            "<p><b>Honest by design.</b> If a control cannot be checked (for example without administrator rights), it is shown "
            "as <i>Not verified</i> and never counted as passed. The coverage figure tells you how much of the audit was actually verifiable.</p>"
            "<p><b>Read-only.</b> The tool never changes your system. Fix commands are shown for you to review and run.</p>"
            "<p style='color:%s'>Tip: run from a terminal with <code>hel-sec-audit --cli --profile full</code> for scripts and cron.</p>"
            % (self.t["mut"], self.t["mut"]))
        tb.setWordWrap(True)
        tb.setTextFormat(Qt.RichText)
        cl.addWidget(tb)
        lay.addWidget(c)
        lay.addStretch()
        return page

    # ----------------------------------------------------------------- scan
    def toggle_scan(self):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.scan_btn.setEnabled(False)
            self.scan_btn.setText("Cancelling…")
            return
        self.save_prefs()
        self.worker = ScanWorker(self.profile.currentData(), self.settings["online"], self.settings["disabled"])
        self.worker.progress.connect(self.on_progress)
        self.worker.done.connect(self.on_done)
        self.worker.failed.connect(self.on_failed)
        self.worker.cancelled.connect(self.on_cancel)
        self.prog.setValue(0)
        self.prog.show()
        self.prog_lbl.show()
        self.prog_lbl.setText("Starting…")
        self.profile.setEnabled(False)
        self.scan_btn.setText("Cancel scan")
        self.worker.start()

    def on_progress(self, i, n, title):
        self.prog.setValue(int(100 * i / max(1, n)))
        self.prog_lbl.setText("Checking: %s" % title if i < n else "Finishing…")

    def _scan_ui_reset(self):
        self.prog.hide()
        self.prog_lbl.hide()
        self.profile.setEnabled(True)
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Scan again" if self.result else "Start scan")

    def on_done(self, res):
        self._scan_ui_reset()
        save_history(res)
        self.show_result(res)
        self._refresh_history()

    def on_failed(self, msg):
        self._scan_ui_reset()
        QMessageBox.critical(self, "Scan failed", msg)

    def on_cancel(self):
        self._scan_ui_reset()

    def show_result(self, res, animate=True, from_history=False):
        self.result = res
        self.scan_btn.setText("Scan again")
        self.exp_btn.setEnabled(True)
        n_issue = sum(res.counts.values())
        self.ring.set_score(res.score, res.grade, "%d%% verified" % res.coverage) if animate else (
            setattr(self.ring, "grade", res.grade), setattr(self.ring, "sub", "%d%% verified" % res.coverage),
            setattr(self.ring, "_v", float(res.score)), self.ring.update())
        crit, high = res.counts.get("critical", 0), res.counts.get("high", 0)
        if crit:
            hl = "%d critical issue%s need immediate attention." % (crit, "" if crit == 1 else "s")
        elif high:
            hl = "%d high-risk issue%s found. Start with the list on the right." % (high, "" if high == 1 else "s")
        elif n_issue:
            hl = "No serious problems. %d smaller hardening opportunities found." % n_issue
        else:
            hl = "Excellent — every verified control passed."
        when = ("Last scan %s%s" % (res.started, " (loaded from history)" if from_history else ""))
        self.headline.setText(hl + "  " + when)
        while self.chips_row.count():
            w = self.chips_row.takeAt(0).widget()
            if w:
                w.deleteLater()
        self.chips_row.addStretch()
        for s in ("critical", "high", "medium", "low"):
            if res.counts.get(s):
                self.chips_row.addWidget(chip("%d %s" % (res.counts[s], s), SEV[s]))
        self.chips_row.addStretch()
        # fix first
        while self.fixfirst.count():
            w = self.fixfirst.takeAt(0).widget()
            if w:
                w.deleteLater()
        top = [f for f in res.findings if f.is_issue][:7]
        if not top:
            ok = QLabel("Nothing to fix. Keep your system updated and re-scan regularly.")
            ok.setStyleSheet("color:%s" % self.t["ok"])
            self.fixfirst.addWidget(ok)
        for f in top:
            b = QPushButton("  " + f.title)
            b.setIcon(dot_icon(SEV[f.severity]))
            b.setStyleSheet("QPushButton{text-align:left;border:none;background:transparent;padding:7px 6px;border-radius:8px;}"
                            "QPushButton:hover{background:%s}" % self.t["card2"])
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(lambda _, f=f: self.jump_to(f))
            self.fixfirst.addWidget(b)
        skipped = sum(1 for f in res.findings if f.status == "skip")
        self.cov_lbl.setText("%d of %d controls verified on this machine%s." % (
            sum(1 for f in res.findings if f.status in ("pass", "fail", "warn")),
            sum(1 for f in res.findings if f.status in ("pass", "fail", "warn", "skip", "error")),
            ("; %d need administrator rights to verify" % skipped) if skipped else ""))
        # categories
        for cat, (st, bar, det) in self.cat_cards.items():
            items = [f for f in res.findings if f.category == cat]
            if not items:
                st.setText("off")
                bar.set_parts([])
                det.setText("not scanned")
                continue
            iss = [f for f in items if f.is_issue]
            worst = min((SEV_ORDER[f.severity] for f in iss), default=9)
            passed = sum(1 for f in items if f.status == "pass")
            unk = sum(1 for f in items if f.status in ("skip", "error"))
            if iss:
                sev = [k for k, v in SEV_ORDER.items() if v == worst][0]
                st.setText("%d issue%s" % (len(iss), "" if len(iss) == 1 else "s"))
                st.setStyleSheet("color:%s;font-weight:700;" % SEV[sev])
            else:
                st.setText("✓ secure")
                st.setStyleSheet("color:%s;font-weight:700;" % self.t["ok"])
            bar.set_parts([(passed, "#2ee59d"), (len([f for f in iss if f.severity in ("low", "medium")]), "#f5c542"),
                           (len([f for f in iss if f.severity in ("high", "critical")]), "#ff4d6d"), (unk, "#566079")])
            det.setText("%d passed · %d issues%s" % (passed, len(iss), " · %d not verified" % unk if unk else ""))
        # system + ports
        self.sys_tbl.setRowCount(len(res.info))
        for i, (k, v) in enumerate(res.info.items()):
            a = QTableWidgetItem(k)
            a.setForeground(QColor(self.t["mut"]))
            self.sys_tbl.setItem(i, 0, a)
            self.sys_tbl.setItem(i, 1, QTableWidgetItem(str(v)))
        self.port_tbl.setRowCount(len(res.ports))
        scope = {"all": "Anyone (all interfaces)", "lan": "Local network", "local": "This machine only"}
        for i, r in enumerate(res.ports):
            vals = [r["proto"].upper(), r["addr"], str(r["port"]), r["process"], scope.get(r["scope"], r["scope"])]
            for j, v in enumerate(vals):
                it = QTableWidgetItem(v)
                if j == 4:
                    it.setForeground(QColor({"all": SEV["high"], "lan": SEV["medium"], "local": self.t["ok"]}.get(r["scope"], "#888")))
                self.port_tbl.setItem(i, j, it)
        self.refilter()

    def jump_to(self, f):
        self.f_cat.setCurrentIndex(0)
        self.f_sev.setCurrentIndex(0)
        self.search.setText("")
        self.nav(1)
        self.refilter()
        for i in range(self.tree.topLevelItemCount()):
            g = self.tree.topLevelItem(i)
            for j in range(g.childCount()):
                if g.child(j).data(0, Qt.UserRole).key == f.key:
                    self.tree.setCurrentItem(g.child(j))
                    return

    # --------------------------------------------------------------- export
    def export_menu(self):
        m = QMenu(self)
        m.addAction("PDF report…", lambda: self.export("pdf"))
        m.addAction("HTML report (shareable)…", lambda: self.export("html"))
        m.addAction("JSON (machine-readable)…", lambda: self.export("json"))
        m.addAction("Plain text…", lambda: self.export("txt"))
        m.exec_(self.exp_btn.mapToGlobal(self.exp_btn.rect().bottomLeft()))

    def export(self, kind):
        if not self.result:
            return
        stamp = self.result.started.replace(":", "").replace("-", "").replace(" ", "_")
        base = os.path.join(os.path.expanduser("~"), "helwan-security-%s.%s" % (stamp, kind))
        path, _ = QFileDialog.getSaveFileName(self, "Save report", base, "*." + kind)
        if not path:
            return
        try:
            if kind == "pdf":
                doc = QTextDocument()
                doc.setHtml(report.to_pdf_html(self.result))
                pr = QPrinter(QPrinter.HighResolution)
                pr.setOutputFormat(QPrinter.PdfFormat)
                pr.setPageSize(QPageSize(QPageSize.A4))
                pr.setOutputFileName(path)
                doc.print_(pr)
            else:
                data = {"html": report.to_html, "json": report.to_json, "txt": report.to_text}[kind](self.result)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(data)
            QMessageBox.information(self, "Report saved", path)
        except OSError as exc:
            QMessageBox.critical(self, "Could not save", str(exc))

    # -------------------------------------------------------------- elevate
    def elevate(self):
        if not shutil_which("pkexec"):
            QMessageBox.information(self, "pkexec not found",
                                    "Install polkit, or start the app with:\n\n  sudo hel-sec-audit")
            return
        env = ["env"] + ["%s=%s" % (k, os.environ[k]) for k in ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY",
                                                                 "XDG_RUNTIME_DIR", "QT_QPA_PLATFORM") if k in os.environ]
        try:
            subprocess.Popen(["pkexec"] + env + [sys.executable, os.path.join(HERE, "main.py")])
            QTimer.singleShot(1500, self.close)
        except OSError as exc:
            QMessageBox.critical(self, "Could not elevate", str(exc))


def shutil_which(x):
    import shutil
    return shutil.which(x)


def run():
    app = QApplication(sys.argv)
    app.setApplicationName("Helwan Security Audit")
    w = MainWindow()
    w.show()
    return app.exec_()
