THEMES = {
    "dark": dict(bg="#0b1020", side="#0e1530", card="#131a2e", card2="#18213a", line="#232c47", tx="#e6ebf5",
                 mut="#8b95a7", ac="#5b8cff", ac2="#7a5bff", ok="#2ee59d", sel="#1c2a55", input="#0f1630"),
    "light": dict(bg="#f3f5fb", side="#ffffff", card="#ffffff", card2="#f0f3fa", line="#dde2ef", tx="#1a2238",
                  mut="#5d6881", ac="#3d6cf0", ac2="#6a4bf0", ok="#12a974", sel="#dfe8ff", input="#ffffff"),
}
SEV = {"critical": "#ff4d6d", "high": "#ff8a3d", "medium": "#f5c542", "low": "#4cc9f0", "info": "#8b95a7"}
GRADE = {"A": "#2ee59d", "B": "#8fe388", "C": "#f5c542", "D": "#ff8a3d", "F": "#ff4d6d"}


def qss(t):
    return """
* { font-family: 'Inter','Segoe UI','Noto Sans','Cantarell',sans-serif; font-size: 13px; }
QMainWindow, QWidget#root, QStackedWidget, QWidget#page { background: %(bg)s; color: %(tx)s; }
QWidget { color: %(tx)s; }
QWidget#sidebar { background: %(side)s; border-right: 1px solid %(line)s; }
QLabel#logo { font-size: 17px; font-weight: 700; }
QLabel#muted, QLabel[muted="true"] { color: %(mut)s; }
QLabel#h1 { font-size: 24px; font-weight: 700; }
QLabel#h2 { font-size: 15px; font-weight: 600; }
QPushButton#nav { text-align: left; padding: 11px 16px; border: none; border-radius: 10px; color: %(mut)s; background: transparent; font-weight: 500; }
QPushButton#nav:hover { background: %(card2)s; color: %(tx)s; }
QPushButton#nav:checked { background: %(sel)s; color: %(tx)s; font-weight: 700; }
QPushButton { background: %(card2)s; border: 1px solid %(line)s; border-radius: 10px; padding: 8px 16px; }
QPushButton:hover { border-color: %(ac)s; }
QPushButton#primary { background: qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 %(ac)s,stop:1 %(ac2)s); color: white; border: none; font-weight: 700; padding: 13px 26px; font-size: 14px; border-radius: 12px; }
QPushButton#primary:hover { background: qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 %(ac2)s,stop:1 %(ac)s); }
QPushButton#primary:disabled { background: %(line)s; color: %(mut)s; }
QPushButton#danger { background: transparent; border: 1px solid #ff4d6d; color: #ff4d6d; }
QFrame#card { background: %(card)s; border: 1px solid %(line)s; border-radius: 16px; }
QFrame#catcard { background: %(card)s; border: 1px solid %(line)s; border-radius: 14px; }
QFrame#catcard:hover { border-color: %(ac)s; background: %(card2)s; }
QFrame#banner { background: #2a2010; border: 1px solid #6b5316; border-radius: 12px; }
QLineEdit, QComboBox { background: %(input)s; border: 1px solid %(line)s; border-radius: 10px; padding: 8px 12px; }
QLineEdit:focus, QComboBox:focus { border-color: %(ac)s; }
QComboBox::drop-down { border: none; width: 22px; }
QComboBox QAbstractItemView { background: %(card)s; border: 1px solid %(line)s; selection-background-color: %(sel)s; color: %(tx)s; }
QTreeWidget, QTableWidget, QListWidget, QTextBrowser { background: %(card)s; border: 1px solid %(line)s; border-radius: 14px; outline: 0; }
QTreeWidget::item { padding: 6px 4px; border-radius: 6px; }
QTreeWidget::item:selected, QListWidget::item:selected { background: %(sel)s; color: %(tx)s; }
QTreeWidget::branch { background: transparent; }
QTreeWidget::branch:selected { background: %(sel)s; }
QTreeWidget::item:hover { background: %(card2)s; }
QHeaderView::section { background: %(card2)s; color: %(mut)s; border: none; padding: 8px; font-weight: 600; }
QTableWidget { gridline-color: %(line)s; }
QProgressBar { background: %(line)s; border: none; border-radius: 5px; height: 10px; text-align: center; color: transparent; }
QProgressBar::chunk { border-radius: 5px; background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 %(ac)s,stop:1 %(ac2)s); }
QCheckBox { spacing: 10px; padding: 5px 0; }
QCheckBox::indicator { width: 18px; height: 18px; border-radius: 5px; border: 1px solid %(mut)s; background: %(input)s; }
QCheckBox::indicator:checked { background: %(ac)s; border-color: %(ac)s; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: %(line)s; border-radius: 4px; min-height: 30px; }
QScrollBar::handle:vertical:hover { background: %(mut)s; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
QScrollBar:horizontal { height: 10px; background: transparent; } QScrollBar::handle:horizontal { background: %(line)s; border-radius: 4px; }
QMenu { background: %(card)s; border: 1px solid %(line)s; padding: 6px; border-radius: 10px; }
QMenu::item { padding: 8px 22px; border-radius: 6px; } QMenu::item:selected { background: %(sel)s; }
QToolTip { background: %(card)s; color: %(tx)s; border: 1px solid %(line)s; padding: 6px; }
""" % t
