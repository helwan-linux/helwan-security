from PyQt5.QtCore import Qt, QRectF, QPointF, QPropertyAnimation, QEasingCurve, pyqtProperty, pyqtSignal, QSize
from PyQt5.QtGui import QPainter, QColor, QPen, QFont, QLinearGradient, QPainterPath, QPixmap, QIcon, QBrush
from PyQt5.QtWidgets import QWidget, QFrame, QVBoxLayout, QHBoxLayout, QLabel

from gui.theme import SEV, GRADE


def dot_icon(color, size=12):
    pm = QPixmap(size, size)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    p.setBrush(QColor(color))
    p.setPen(Qt.NoPen)
    p.drawEllipse(1, 1, size - 2, size - 2)
    p.end()
    return QIcon(pm)


class ScoreRing(QWidget):
    """Animated circular security score."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._v = 0.0
        self.target = 0
        self.grade = "-"
        self.sub = "No scan yet"
        self.colors = dict(line="#232c47", tx="#e6ebf5", mut="#8b95a7")
        self.setMinimumSize(210, 210)
        self.anim = QPropertyAnimation(self, b"value", self)
        self.anim.setDuration(1100)
        self.anim.setEasingCurve(QEasingCurve.OutCubic)

    def getv(self):
        return self._v

    def setv(self, v):
        self._v = v
        self.update()

    value = pyqtProperty(float, getv, setv)

    def set_score(self, score, grade, sub):
        self.grade, self.sub, self.target = grade, sub, score
        self.anim.stop()
        self.anim.setStartValue(0.0)
        self.anim.setEndValue(float(score))
        self.anim.start()

    def clear(self):
        self.anim.stop()
        self._v, self.grade, self.sub = 0.0, "-", "No scan yet"
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        side = min(self.width(), self.height()) - 22
        r = QRectF((self.width() - side) / 2, (self.height() - side) / 2, side, side)
        w = max(12, side * 0.075)
        p.setPen(QPen(QColor(self.colors["line"]), w, Qt.SolidLine, Qt.RoundCap))
        p.drawArc(r, 0, 360 * 16)
        col = QColor(GRADE.get(self.grade, "#5b8cff"))
        grad = QLinearGradient(r.topLeft(), r.bottomRight())
        grad.setColorAt(0, col.lighter(125))
        grad.setColorAt(1, col)
        p.setPen(QPen(QBrush(grad), w, Qt.SolidLine, Qt.RoundCap))
        if self._v > 0.5:
            p.drawArc(r, 90 * 16, -int(360 * 16 * self._v / 100.0))
        p.setPen(QColor(self.colors["tx"]))
        f = QFont(self.font())
        f.setPixelSize(int(side * 0.28))
        f.setBold(True)
        p.setFont(f)
        shown = "--" if self.grade == "-" else str(int(round(self._v)))
        p.drawText(QRectF(r.left(), r.top() + side * 0.20, side, side * 0.35), Qt.AlignCenter, shown)
        f.setPixelSize(int(side * 0.11))
        p.setFont(f)
        p.setPen(col if self.grade != "-" else QColor(self.colors["mut"]))
        p.drawText(QRectF(r.left(), r.top() + side * 0.52, side, side * 0.14), Qt.AlignCenter,
                   "GRADE " + self.grade if self.grade != "-" else "")
        f.setBold(False)
        f.setPixelSize(int(side * 0.065))
        p.setFont(f)
        p.setPen(QColor(self.colors["mut"]))
        p.drawText(QRectF(r.left(), r.top() + side * 0.67, side, side * 0.12), Qt.AlignCenter, self.sub)


class Sparkline(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.points = []
        self.colors = dict(line="#232c47", ac="#5b8cff", mut="#8b95a7")
        self.setMinimumHeight(120)

    def set_points(self, pts):
        self.points = pts
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        r = QRectF(self.rect()).adjusted(34, 12, -12, -22)
        p.setPen(QPen(QColor(self.colors["line"]), 1))
        f = QFont(self.font())
        f.setPixelSize(10)
        p.setFont(f)
        for v in (0, 50, 100):
            y = r.bottom() - r.height() * v / 100
            p.drawLine(QPointF(r.left(), y), QPointF(r.right(), y))
            p.setPen(QColor(self.colors["mut"]))
            p.drawText(QRectF(0, y - 8, 28, 16), Qt.AlignRight | Qt.AlignVCenter, str(v))
            p.setPen(QPen(QColor(self.colors["line"]), 1))
        n = len(self.points)
        if n == 0:
            p.setPen(QColor(self.colors["mut"]))
            p.drawText(self.rect(), Qt.AlignCenter, "Run scans to see your trend")
            return
        xs = [r.left() + (r.width() * i / max(1, n - 1) if n > 1 else r.width() / 2) for i in range(n)]
        ys = [r.bottom() - r.height() * s / 100 for s in self.points]
        path = QPainterPath(QPointF(xs[0], ys[0]))
        for x, y in zip(xs[1:], ys[1:]):
            path.lineTo(x, y)
        fill = QPainterPath(path)
        fill.lineTo(xs[-1], r.bottom())
        fill.lineTo(xs[0], r.bottom())
        c = QColor(self.colors["ac"])
        g = QLinearGradient(0, r.top(), 0, r.bottom())
        c.setAlpha(90)
        g.setColorAt(0, c)
        c.setAlpha(0)
        g.setColorAt(1, c)
        p.fillPath(fill, g)
        p.setPen(QPen(QColor(self.colors["ac"]), 2.5, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        p.drawPath(path)
        p.setBrush(QColor(self.colors["ac"]))
        for x, y in zip(xs, ys):
            p.drawEllipse(QPointF(x, y), 4, 4)


class StackBar(QWidget):
    """Thin segmented bar: passed / issues / not-verified."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.parts = []
        self.setFixedHeight(8)

    def set_parts(self, parts):
        self.parts = parts
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        total = sum(v for v, _ in self.parts) or 1
        path = QPainterPath()
        path.addRoundedRect(QRectF(self.rect()), 4, 4)
        p.setClipPath(path)
        p.fillRect(self.rect(), QColor("#232c47"))
        x = 0.0
        for v, col in self.parts:
            w = self.width() * v / total
            p.fillRect(QRectF(x, 0, w, self.height()), QColor(col))
            x += w


class ClickFrame(QFrame):
    clicked = pyqtSignal()

    def mouseReleaseEvent(self, e):
        if e.button() == Qt.LeftButton:
            self.clicked.emit()
        super().mouseReleaseEvent(e)

    def enterEvent(self, e):
        self.setCursor(Qt.PointingHandCursor)
        super().enterEvent(e)


def chip(text, color):
    l = QLabel(text)
    l.setStyleSheet("QLabel{color:%s;border:1px solid %s;border-radius:11px;padding:3px 11px;font-weight:600;}" % (color, color))
    return l
