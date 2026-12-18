"""Shared pieces of the release tool's window: style, threads, small helpers."""

import datetime as _dt
import os
import sys
import traceback

from PySide6.QtCore import QObject, Qt, QThread, Signal
from PySide6.QtWidgets import (
    QFileDialog, QFrame, QGraphicsDropShadowEffect,
    QLabel, QMainWindow, QScrollArea, QTableWidgetItem, QVBoxLayout,
)

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import linux                # noqa: E402
import publisher as pb       # noqa: E402
import settingsync as ss     # noqa: E402
from routeros import SSHRouter  # noqa: E402



FA_DIGITS = str.maketrans("0123456789.", "۰۱۲۳۴۵۶۷۸۹٫")


def fa(x):
    return str(x).translate(FA_DIGITS)


def resource(name):
    base = getattr(sys, "_MEIPASS", None)   # inside the PyInstaller .exe
    for d in ([base] if base else []) + [HERE, os.path.join(HERE, "..", "icon")]:
        p = os.path.join(d, name)
        if os.path.exists(p):
            return p
    return None


STYLE = """
QWidget { color: #FFFFFF; font-size: 10.5pt; }
#Root {
    background: qlineargradient(x1:0, y1:0, x2:0.6, y2:1, stop:0 #0A2540, stop:1 #0B5563);
}
#Card {
    background: rgba(255,255,255,0.07);
    border: 1px solid rgba(255,255,255,0.16);
    border-radius: 18px;
}
#CardTitle { font-size: 12pt; font-weight: bold; }
#Title { font-size: 19pt; font-weight: bold; }
#Subtitle, #Hint { color: rgba(255,255,255,0.65); }
#Hint { font-size: 9.5pt; }
#Drop {
    background: rgba(255,255,255,0.04);
    border: 2px dashed rgba(46,230,197,0.55);
    border-radius: 14px;
    min-height: 92px;
}
#Drop[hover="true"] { background: rgba(46,230,197,0.12); border-color: #2EE6C5; }
#Drop[loaded="true"] { border-style: solid; border-color: #2EE6C5; }
#DropText { font-size: 11pt; }
QPushButton {
    background: rgba(255,255,255,0.08);
    border: 1px solid rgba(255,255,255,0.22);
    border-radius: 18px;
    padding: 8px 18px;
}
QPushButton:hover { background: rgba(255,255,255,0.14); }
QPushButton:disabled { color: rgba(255,255,255,0.35); }
#Primary {
    background: #2EE6C5; color: #04211C; border: none;
    font-size: 12.5pt; font-weight: bold; border-radius: 24px; padding: 12px;
}
#Primary:hover { background: #5CF2D6; }
#Primary:disabled { background: rgba(46,230,197,0.35); color: rgba(4,33,28,0.6); }
#Gear { border-radius: 18px; padding: 6px 12px; font-size: 13pt; }
QLineEdit, QSpinBox, QPlainTextEdit {
    background: rgba(255,255,255,0.07);
    border: 1px solid rgba(255,255,255,0.22);
    border-radius: 10px; padding: 6px 10px;
    selection-background-color: #00A58E;
}
QLineEdit:focus, QSpinBox:focus, QPlainTextEdit:focus { border-color: #2EE6C5; }
QCheckBox::indicator { width: 18px; height: 18px; }
QProgressBar {
    background: rgba(255,255,255,0.12); border: none; border-radius: 4px; height: 8px;
}
QProgressBar::chunk { background: #2EE6C5; border-radius: 4px; }
#Log { background: rgba(0,0,0,0.18); border-radius: 12px; font-size: 10pt; }
QDialog { background: #12324A; }
QTableWidget {
    background: rgba(0,0,0,0.15); border: 1px solid rgba(255,255,255,0.16); border-radius: 12px;
    gridline-color: rgba(255,255,255,0.08); selection-background-color: rgba(46,230,197,0.25);
}
QHeaderView { background: #0E3A52; border: none; }
QHeaderView::section { background: #0E3A52; color: #E6F4F1; border: none;
    border-bottom: 1px solid rgba(255,255,255,0.16); padding: 6px; font-weight: bold; }
QTableCornerButton::section { background: #0E3A52; border: none; }
QScrollBar:horizontal, QScrollBar:vertical { background: transparent; border: none; margin: 0; }
QScrollBar:horizontal { height: 10px; }
QScrollBar:vertical { width: 10px; }
QScrollBar::handle { background: rgba(255,255,255,0.28); border-radius: 5px; min-width: 30px; min-height: 30px; }
QScrollBar::handle:hover { background: rgba(46,230,197,0.6); }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; border: none; background: none; }
QScrollBar::add-page, QScrollBar::sub-page { background: none; }
QMenu { background: #0E3A52; border: 1px solid rgba(255,255,255,0.18); padding: 4px; }
QMenu::item { padding: 6px 18px; border-radius: 6px; }
QMenu::item:selected { background: #00A58E; }
QToolTip { background: #12324A; color: #FFFFFF; border: 1px solid rgba(255,255,255,0.2); }
QTabWidget::pane { border: none; }
QTabBar::tab {
    background: rgba(255,255,255,0.06); color: rgba(255,255,255,0.75);
    border: 1px solid rgba(255,255,255,0.16); border-radius: 14px;
    padding: 7px 20px; margin: 0 4px 10px 4px;
}
QTabBar::tab:selected { background: #2EE6C5; color: #04211C; font-weight: bold; border: none; }
QListWidget {
    background: rgba(0,0,0,0.15); border: 1px solid rgba(255,255,255,0.16);
    border-radius: 12px; padding: 4px;
}
QListWidget::item { padding: 8px; border-radius: 8px; }
QListWidget::item:selected { background: rgba(46,230,197,0.25); color: #FFFFFF; }
QComboBox {
    background: rgba(255,255,255,0.07); border: 1px solid rgba(255,255,255,0.22);
    border-radius: 10px; padding: 6px 10px;
}
QComboBox QAbstractItemView { background: #12324A; selection-background-color: #00A58E; }
#Warn { background: rgba(255,170,60,0.18); border: 1px solid rgba(255,170,60,0.6);
        border-radius: 12px; padding: 8px 12px; }
QMessageBox { background: #12324A; }
"""


def dark_palette(app):
    """Fusion with a dark palette: Windows' own style (light mode) painted table
    headers, scroll bars, menus and some dialogs white under our white text."""
    from PySide6.QtGui import QColor, QPalette
    app.setStyle("Fusion")
    p = QPalette()
    for role, color in ((QPalette.Window, "#0B2F45"), (QPalette.WindowText, "#FFFFFF"),
                        (QPalette.Base, "#0E3A52"), (QPalette.AlternateBase, "#12445F"),
                        (QPalette.Text, "#FFFFFF"), (QPalette.Button, "#12445F"),
                        (QPalette.ButtonText, "#FFFFFF"), (QPalette.ToolTipBase, "#12324A"),
                        (QPalette.ToolTipText, "#FFFFFF"), (QPalette.Highlight, "#00A58E"),
                        (QPalette.HighlightedText, "#FFFFFF"), (QPalette.PlaceholderText, "#8FB3C4"),
                        (QPalette.Link, "#2EE6C5")):
        p.setColor(role, QColor(color))
    p.setColor(QPalette.Disabled, QPalette.Text, QColor("#7F9BAA"))
    p.setColor(QPalette.Disabled, QPalette.ButtonText, QColor("#7F9BAA"))
    p.setColor(QPalette.Disabled, QPalette.WindowText, QColor("#7F9BAA"))
    app.setPalette(p)


# ------------------------------------------------------------------ background work

class Worker(QObject):
    log = Signal(str)
    progress = Signal(int, int)
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, fn):
        super().__init__()
        self.fn = fn

    def run(self):
        try:
            self.done.emit(self.fn(self.log.emit, lambda a, b: self.progress.emit(a, b)))
        except pb.ReleaseError as e:
            self.failed.emit(str(e))
        except Exception as e:  # unexpected: keep details for a bug report
            self.failed.emit("خطای پیش‌بینی‌نشده: %s\n\n%s" % (e, traceback.format_exc(limit=3)))


class Relay(QObject):
    """Lives in the GUI thread, so the worker's signals reach the callbacks
    there (queued). Connecting a signal straight to a plain function runs it
    in the worker thread, and a message box opened there freezes the window."""

    def __init__(self, parent, on_done, on_failed, on_log, on_progress):
        super().__init__(parent)
        self.f = (on_done, on_failed, on_log, on_progress)

    def done(self, result):
        self.f[0](result)

    def failed(self, text):
        self.f[1](text)

    def log(self, text):
        if self.f[2]:
            self.f[2](text)

    def progress(self, a, b):
        if self.f[3]:
            self.f[3](a, b)


class _SyncStop:
    """A job not run: the settings changed under it (see _with_sync)."""

    def __init__(self, kind, conflict=None):
        self.kind, self.conflict = kind, conflict


def _main_of(owner):
    main = owner if isinstance(owner, QMainWindow) else getattr(owner, "main", None)
    return main if hasattr(main, "settings") and hasattr(main, "settings_changed") else None


def _with_sync(settings, fn):
    """Before the job: the shared copy of the settings on the main router
    (settingsync). A newer copy from the phone stops the job: what the user
    picked may have changed."""
    def job(log, progress):
        try:
            res = ss.sync(settings, log=log)
        except ss.SyncConflict as c:
            return _SyncStop("conflict", c)
        except Exception as e:   # noqa: BLE001 - offline router, ...: work on with this device's copy
            log("⚠ همگام‌سازی تنظیمات با روتر اصلی انجام نشد (%s)؛ با تنظیمات همین کامپیوتر ادامه می‌دهم."
                % str(e)[:200])
            res = None
        if res == "pulled":
            return _SyncStop("pulled")
        return fn(log, progress)
    return job


def _after_sync(main, on_done, on_failed):
    def done(res):
        if not isinstance(res, _SyncStop):
            return on_done(res)
        if res.kind == "pulled":
            main.settings_changed()
            return on_failed("تنظیمات تازه‌تری از گوشی روی روتر اصلی بود و دریافت شد.\n"
                             "صفحه‌ها به‌روز شد؛ لطفاً همان کار را دوباره بزنید.")
        on_failed("کار انجام نشد: اول باید معلوم شود کدام نسخه‌ی تنظیمات بماند.")
        main.ask_sync_conflict(res.conflict)
    return done


def run_in_thread(owner, fn, on_done, on_failed, on_log=None, on_progress=None, sync=True):
    main = _main_of(owner) if sync else None
    if main is not None:
        fn = _with_sync(main.settings, fn)
        on_done = _after_sync(main, on_done, on_failed)
    thread = QThread(owner)
    worker = Worker(fn)
    worker.moveToThread(thread)
    relay = Relay(owner, on_done, on_failed, on_log, on_progress)
    thread.started.connect(worker.run)
    worker.done.connect(relay.done, Qt.QueuedConnection)
    worker.failed.connect(relay.failed, Qt.QueuedConnection)
    worker.log.connect(relay.log, Qt.QueuedConnection)
    worker.progress.connect(relay.progress, Qt.QueuedConnection)
    thread.finished.connect(relay.deleteLater)
    for sig in (worker.done, worker.failed):
        sig.connect(thread.quit)
    thread.finished.connect(worker.deleteLater)
    thread.finished.connect(thread.deleteLater)
    owner._jobs = getattr(owner, "_jobs", []) + [(thread, worker)]
    thread.start()


# ------------------------------------------------------------------ widgets

def card(title):
    frame = QFrame()
    frame.setObjectName("Card")
    shadow = QGraphicsDropShadowEffect(blurRadius=24, xOffset=0, yOffset=4)
    shadow.setColor(Qt.black)
    frame.setGraphicsEffect(shadow)
    lay = QVBoxLayout(frame)
    lay.setContentsMargins(18, 14, 18, 16)
    lay.setSpacing(10)
    t = QLabel(title)
    t.setObjectName("CardTitle")
    lay.addWidget(t)
    return frame, lay


class DropArea(QFrame):
    fileDropped = Signal(str)

    def __init__(self):
        super().__init__()
        self.setObjectName("Drop")
        self.setAcceptDrops(True)
        self.setCursor(Qt.PointingHandCursor)
        lay = QVBoxLayout(self)
        self.text = QLabel("فایل بیلد را اینجا بکشید یا کلیک کنید")
        self.text.setObjectName("DropText")
        self.text.setAlignment(Qt.AlignCenter)
        self.sub = QLabel("فایل zip دانلودشده از GitHub (مثل persian-vpn-16.zip) یا فایل APK")
        self.sub.setObjectName("Hint")
        self.sub.setAlignment(Qt.AlignCenter)
        lay.addStretch()
        lay.addWidget(self.text)
        lay.addWidget(self.sub)
        lay.addStretch()

    def _restyle(self, **props):
        for k, v in props.items():
            self.setProperty(k, v)
        self.style().unpolish(self)
        self.style().polish(self)

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()
            self._restyle(hover="true")

    def dragLeaveEvent(self, e):
        self._restyle(hover="false")

    def dropEvent(self, e):
        self._restyle(hover="false")
        urls = e.mimeData().urls()
        if urls:
            self.fileDropped.emit(urls[0].toLocalFile())

    def mousePressEvent(self, e):
        path, _ = QFileDialog.getOpenFileName(self, "انتخاب فایل بیلد", "",
                                              "بیلد (*.zip *.apk)")
        if path:
            self.fileDropped.emit(path)

    def show_build(self, build):
        self.text.setText("✓  " + build.source)
        self.sub.setText("%s مگابایت" % fa("%.1f" % (len(build.apk) / 1048576)))
        self._restyle(loaded="true")


# ------------------------------------------------------------------ routers

ROLES = [("main", "اصلی (یوزر منیجر)"), ("um2", "یوزر منیجر دوم (پشتیبان)"),
         ("secondary", "فرعی (SSTP)"), ("linux", "سرور لینوکس (Xray و AmneziaWG)")]
UM_ROLES = ("main", "um2")


def ago(iso):
    try:
        t = _dt.datetime.fromisoformat(iso)
    except (TypeError, ValueError):
        return "هرگز"
    mins = int((_dt.datetime.now().astimezone() - t).total_seconds() // 60)
    if mins < 1:
        return "همین الان"
    if mins < 60:
        return "%s دقیقه پیش" % fa(mins)
    if mins < 48 * 60:
        return "%s ساعت پیش" % fa(mins // 60)
    return "%s روز پیش" % fa(mins // 1440)


# ------------------------------------------------------------------ shared bits of the router pages

def linux_connector(r):
    def connect():
        return linux.LinuxHost(r["host"], r["port"], r["user"], r["password"], r.get("hostkey", "")).connect()
    return connect


def router_connector(r):
    def connect():
        return SSHRouter(r["host"], r["port"], r["user"], r["password"], r.get("hostkey", "")).connect()
    return connect


def scrolled(page):
    """A tab page inside a frameless scroll area."""
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.NoFrame)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
    area.setStyleSheet("QScrollArea { background: transparent; } QScrollArea > QWidget > QWidget { background: transparent; }")
    area.setWidget(page)
    return area


def human_size(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%d %s" if unit == "B" else "%.1f %s") % (n, unit)
        n /= 1024


def router_label(r):
    return "%s  (%s)" % (r.get("name") or r["id"], r["host"])


def pc_package(name, version):
    """Package from mikrotik.com via this PC (when the router cannot download it)."""
    import io
    import urllib.request
    import zipfile
    url = "https://download.mikrotik.com/routeros/%s/all_packages-x86-%s.zip" % (version, version)
    try:
        with urllib.request.urlopen(url, timeout=300) as resp:
            data = resp.read()
    except OSError as e:
        raise pb.ReleaseError("دانلود پکیج‌ها از mikrotik.com ناموفق بود: %s" % e)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for n in z.namelist():
            if n.endswith("%s-%s.npk" % (name, version)):
                return z.read(n)
    raise pb.ReleaseError("پکیج %s در فایل mikrotik.com نبود." % name)


# ------------------------------------------------------------------ monitoring

ROLE_SHORT = {"main": "میکروتیک اصلی", "um2": "یوزر منیجر دوم", "secondary": "میکروتیک فرعی", "linux": "لینوکس"}
STATE_FA = {"running": "✓", "active": "✓", "stopped": "✗ متوقف", "failed": "✗ خطا", "inactive": "✗"}


def item(text, align=Qt.AlignCenter):
    it = QTableWidgetItem(str(text))
    it.setTextAlignment(align)
    it.setFlags(it.flags() & ~Qt.ItemIsEditable)
    return it
