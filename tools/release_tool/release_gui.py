"""Persian VPN release tool (Windows GUI).

Drop the build file (or fetch the newest one from GitHub), write the
release notes, press one button: the tool signs the new config, uploads
config + APK to the router and updates the repository on GitHub.
"""

import datetime as _dt
import os
import subprocess
import sys
import tempfile

from PySide6.QtCore import Qt, QThread, QTimer
from PySide6.QtGui import QFont, QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QDialog, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QMainWindow, QMessageBox,
    QPlainTextEdit, QProgressBar, QPushButton, QSpinBox, QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget,
)

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import backup as bk          # noqa: E402
import provision as pv      # noqa: E402
import publisher as pb       # noqa: E402
import selfupdate as su      # noqa: E402
import settings as st        # noqa: E402
import settingsync as ss     # noqa: E402
from settings import Settings  # noqa: E402
from gui_base import DropArea, STYLE, _SyncStop, card, dark_palette, fa, resource, run_in_thread, scrolled  # noqa: E402
from gui_dialogs import BotSettingsDialog, RouterDialog, SettingsDialog  # noqa: E402
from gui_servers import ServersPage  # noqa: E402
from gui_services import ServicesPage  # noqa: E402
from gui_newserver import NewServerPage  # noqa: E402
from gui_monitor import MonitorPage  # noqa: E402




def _features_job(settings):
    def job(log, progress):
        try:
            up = su.Updater(settings.token, settings.repo)
            return up, up.check()
        except su.UpdateError as e:
            raise pb.ReleaseError(str(e))
    return job


def _restart():
    """Start the tool again (with the new code) and close this one."""
    args = sys.argv[1:] if getattr(sys, "frozen", False) else [os.path.abspath(sys.argv[0])] + sys.argv[1:]
    # a onefile .exe started by itself would otherwise reuse this process's
    # unpacked folder, which is deleted as soon as this one closes
    env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
    flags = 0x00000008 | 0x00000200 if os.name == "nt" else 0   # DETACHED_PROCESS | NEW_PROCESS_GROUP
    subprocess.Popen([sys.executable] + args, env=env, close_fds=True, creationflags=flags)
    QApplication.instance().quit()


class FeaturesMixin:
    """"Get new features": only the changed source files (selfupdate.py)."""

    def check_features(self, silent):
        if getattr(self, "_checking_features", False):
            return
        if silent and not (self.settings.token and self.settings.repo):
            return
        self._checking_features = True
        if not silent:
            self.btn_new.setText("⏳ بررسی…")

        def done(result):
            self._checking_features = False
            up, plan = result
            if silent:
                if not plan.up_to_date and not plan.needs_new_exe:
                    self.btn_new.setText("⬇ امکانات جدید آماده است")
                    self.btn_new.setStyleSheet("background:#16a34a;")
                return
            self.btn_new.setText("⬇ امکانات جدید")
            self.offer_features(up, plan)

        def failed(err):
            self._checking_features = False
            self.btn_new.setText("⬇ امکانات جدید")
            if not silent:
                QMessageBox.warning(self, "امکانات جدید", err)
        run_in_thread(self, _features_job(self.settings), done, failed, sync=False)

    def offer_features(self, up, plan):
        actions_url = "https://github.com/%s/actions/workflows/%s" % (self.settings.repo, su.WORKFLOW)
        if plan.needs_new_exe:
            QMessageBox.information(
                self, "امکانات جدید",
                "نسخه‌ی جدید به کتابخانه‌های تازه‌ای نیاز دارد که فقط با دانلود کامل برنامه می‌آیند.\n"
                "یک بار فایل PersianVPN-Release را از GitHub دریافت کنید:\n%s" % actions_url)
            return
        if plan.up_to_date:
            QMessageBox.information(self, "امکانات جدید",
                                    "برنامه به‌روز است (%s)." % su.version_text())
            return
        what = "%s فایل، حدود %s کیلوبایت" % (fa(len(plan.changes)), fa(max(1, plan.size // 1024)))
        note = "" if plan.tested else "\n⚠ تست خودکار این نسخه قابل بررسی نبود (توکن به Actions دسترسی ندارد)."
        if QMessageBox.question(
                self, "امکانات جدید",
                "نسخه‌ی جدید آماده است%s: %s.\nدریافت شود و برنامه دوباره باز شود؟%s"
                % (" (#%s)" % fa(plan.run) if plan.run else "", what, note)) != QMessageBox.Yes:
            return
        if self.busy:
            return QMessageBox.warning(self, "امکانات جدید", "اول کار در حال اجرا تمام شود.")

        def job(log, progress):
            try:
                return up.apply(plan, log)
            except (su.UpdateError, OSError) as e:
                raise pb.ReleaseError("دریافت امکانات جدید ناموفق بود: %s" % e)

        def done(_files):
            QMessageBox.information(self, "امکانات جدید", "دریافت شد. برنامه دوباره باز می‌شود.")
            _restart()
        self.btn_new.setText("⏳ دریافت…")
        run_in_thread(self, job, done,
                      lambda e: (self.btn_new.setText("⬇ امکانات جدید"),
                                 QMessageBox.warning(self, "امکانات جدید", e)),
                      lambda line: self.btn_new.setText("⏳ " + line[:30]), sync=False)


# ------------------------------------------------------------------ main window

class MainWindow(QMainWindow, FeaturesMixin):
    def __init__(self):
        super().__init__()
        self.settings = Settings.load()
        self.build = None
        self.busy = False

        self.setWindowTitle("Persian VPN — مدیریت")
        icon = resource("icon-512.png")
        if icon:
            self.setWindowIcon(QIcon(icon))
        self.setLayoutDirection(Qt.RightToLeft)
        self.resize(760, 860)
        screen = QApplication.primaryScreen()
        if screen is not None:                    # never taller than the screen (taskbar left out)
            free = screen.availableGeometry()
            self.resize(min(760, free.width() - 40), min(860, free.height() - 60))
            self.move(free.x() + (free.width() - self.width()) // 2, free.y() + 10)

        root = QWidget()
        root.setObjectName("Root")
        self.setCentralWidget(root)
        lay = QVBoxLayout(root)
        lay.setContentsMargins(26, 20, 26, 22)
        lay.setSpacing(14)

        # header
        head = QHBoxLayout()
        if icon:
            logo = QLabel()
            logo.setPixmap(QPixmap(icon).scaled(56, 56, Qt.KeepAspectRatio, Qt.SmoothTransformation))
            head.addWidget(logo)
        titles = QVBoxLayout()
        t = QLabel("Persian VPN")
        t.setObjectName("Title")
        sub = QLabel("انتشار نسخه، تنظیمات سرور و بکاپ روترها")
        sub.setObjectName("Subtitle")
        titles.addWidget(t)
        titles.addWidget(sub)
        head.addLayout(titles, 1)
        self.btn_new = QPushButton("⬇ امکانات جدید")
        self.btn_new.setToolTip("دریافت فقط کدهای تغییرکرده از GitHub، بدون دانلود دوباره‌ی کل برنامه\n"
                                + su.version_text())
        self.btn_new.clicked.connect(lambda: self.check_features(False))
        head.addWidget(self.btn_new, 0, Qt.AlignTop)
        QTimer.singleShot(2000, lambda: self.check_features(True))
        ss.install_hook()                         # every save goes to the shared copy on the main router
        QTimer.singleShot(3000, self.sync_at_start)
        phone = QPushButton("📱 انتقال به گوشی")
        phone.setToolTip("همه‌ی تنظیمات، رمزها و کلید امضا در یک فایل رمزدار برای برنامه‌ی اندروید «Persian Admin»")
        phone.clicked.connect(self.transfer_to_phone)
        head.addWidget(phone, 0, Qt.AlignTop)
        gear = QPushButton("⚙")
        gear.setObjectName("Gear")
        gear.setToolTip("تنظیمات")
        gear.clicked.connect(self.open_settings)
        head.addWidget(gear, 0, Qt.AlignTop)
        lay.addLayout(head)
        self.warn = QLabel("")
        self.warn.setObjectName("Warn")
        self.warn.setWordWrap(True)
        self.warn.hide()
        lay.addWidget(self.warn)

        self.tabs = QTabWidget()
        lay.addWidget(self.tabs, 1)
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)
        # every page scrolls: on a laptop screen the lower buttons stay reachable
        self.tabs.addTab(scrolled(page), "انتشار")
        self.servers = ServersPage(self)
        self.tabs.addTab(scrolled(self.servers), "سرورها و بکاپ")
        self.services = ServicesPage(self)
        self.tabs.addTab(scrolled(self.services), "سرویس‌ها و بات")
        self.newserver = NewServerPage(self)
        self.tabs.addTab(scrolled(self.newserver), "سرور جدید")
        self.monitor = MonitorPage(self)
        self.tabs.addTab(scrolled(self.monitor), "مانیتورینگ")
        self.tabs.currentChanged.connect(lambda _: (self.services.reload(), self.newserver.reload()))

        # 1. build
        c1, l1 = card("۱. فایل برنامه")
        self.drop = DropArea()
        self.drop.fileDropped.connect(self.load_build)
        l1.addWidget(self.drop)
        row = QHBoxLayout()
        self.btn_fetch = QPushButton("⤓  دریافت آخرین بیلد از GitHub")
        self.btn_fetch.clicked.connect(self.fetch_latest)
        row.addWidget(self.btn_fetch)
        row.addStretch()
        row.addWidget(QLabel("شماره‌ی نسخه:"))
        self.code = QSpinBox()
        self.code.setRange(1, 1000000)
        self.code.setLayoutDirection(Qt.LeftToRight)
        self.code.valueChanged.connect(lambda v: self.name.setText("1.0.%d" % v))
        row.addWidget(self.code)
        row.addWidget(QLabel("نام نسخه:"))
        self.name = QLineEdit()
        self.name.setLayoutDirection(Qt.LeftToRight)
        self.name.setFixedWidth(90)
        row.addWidget(self.name)
        l1.addLayout(row)
        self.published = QLabel("")
        self.published.setObjectName("Hint")
        l1.addWidget(self.published)
        lay.addWidget(c1)

        # 2. notes
        c2, l2 = card("۲. توضیحات نسخه (به کاربرها نمایش داده می‌شود)")
        self.notes = QPlainTextEdit()
        self.notes.setPlaceholderText("مثلاً: رفع قطع و وصل شدن اتصال، نمایش حجم در نوتیفیکیشن")
        self.notes.setFixedHeight(84)
        l2.addWidget(self.notes)
        lay.addWidget(c2)

        # 3. publish
        c3, l3 = card("۳. انتشار")
        opts = QHBoxLayout()
        self.chk_router = QCheckBox("ارسال به روتر")
        self.chk_router.setChecked(True)
        self.chk_github = QCheckBox("به‌روزرسانی GitHub")
        self.chk_github.setChecked(True)
        opts.addWidget(self.chk_router)
        opts.addWidget(self.chk_github)
        opts.addStretch()
        l3.addLayout(opts)
        self.chk_beta = QCheckBox("🧪 آزمایشی: اول فقط برای یوزرهای تست (اندروید و ویندوز)")
        self.chk_beta.setChecked(True)
        self.chk_beta.setToolTip("یوزرهای تست در ⚙ تنظیمات. بقیه همان نسخه‌ی فعلی را دارند تا «انتشار عمومی» را بزنید.")
        l3.addWidget(self.chk_beta)
        self.chk_required = QCheckBox("⚠ آپدیت اجباری: نسخه‌های قدیمی‌تر دیگر وصل نمی‌شوند تا به‌روز کنند")
        self.chk_required.setToolTip("برای انتشار عمومی (و «انتشار عمومی نسخه‌ی آزمایشی»). "
                                     "فقط روی نسخه‌هایی اثر دارد که این امکان را می‌شناسند (اندروید ۱۴۲ و ویندوز ۲۴ به بعد).")
        l3.addWidget(self.chk_required)
        self.beta_box = QFrame()
        bl = QVBoxLayout(self.beta_box)
        bl.setContentsMargins(0, 0, 0, 0)
        self.beta_info = QLabel("")
        self.beta_info.setWordWrap(True)
        bl.addWidget(self.beta_info)
        brow = QHBoxLayout()
        self.btn_promote = QPushButton("✅ انتشار عمومی نسخه‌ی آزمایشی اندروید")
        self.btn_promote.clicked.connect(lambda: self.promote(False))
        self.btn_promote_win = QPushButton("✅ انتشار عمومی نسخه‌ی آزمایشی ویندوز")
        self.btn_promote_win.clicked.connect(lambda: self.promote(True))
        brow.addWidget(self.btn_promote)
        brow.addWidget(self.btn_promote_win)
        bl.addLayout(brow)
        l3.addWidget(self.beta_box)
        self.btn_go = QPushButton("امضا و انتشار")
        self.btn_go.setObjectName("Primary")
        self.btn_go.setCursor(Qt.PointingHandCursor)
        self.btn_go.clicked.connect(self.publish)
        l3.addWidget(self.btn_go)
        self.btn_cfg = QPushButton("⇄  انتشار فقط تنظیمات سرور (بدون نسخه‌ی جدید)")
        self.btn_cfg.setCursor(Qt.PointingHandCursor)
        self.btn_cfg.setToolTip("بعد از تغییر سرورها در config.json پوشه‌ی کاری")
        self.btn_cfg.clicked.connect(self.publish_config_only)
        l3.addWidget(self.btn_cfg)
        self.btn_protos = QPushButton("🎛  پروتکل‌های فعال برای کاربران…")
        self.btn_protos.setCursor(Qt.PointingHandCursor)
        self.btn_protos.setToolTip("کدام پروتکل‌ها به اپ‌ها داده شود (برای پیدا کردن پروتکل مشکل‌ساز، یکی‌یکی)")
        self.btn_protos.clicked.connect(self.choose_protocols)
        l3.addWidget(self.btn_protos)
        self.btn_win = QPushButton("🖥  انتشار نسخه‌ی ویندوز…")
        self.btn_win.setCursor(Qt.PointingHandCursor)
        self.btn_win.setToolTip("فایل «PersianVPN-Windows» از GitHub (بخش Actions ← Windows client)")
        self.btn_win.clicked.connect(self.publish_windows)
        l3.addWidget(self.btn_win)
        self.btn_adopt = QPushButton("⤓  دریافت تنظیمات منتشرشده (اگر از دستگاه دیگری منتشر کرده‌اید)")
        self.btn_adopt.setCursor(Qt.PointingHandCursor)
        self.btn_adopt.clicked.connect(self.adopt_published)
        l3.addWidget(self.btn_adopt)
        self.btn_force = QPushButton("⚠  اجباری کردن نسخه‌های فعلی (بدون نسخه‌ی جدید)")
        self.btn_force.setCursor(Qt.PointingHandCursor)
        self.btn_force.setToolTip("هر کس نسخه‌ی قدیمی‌تر از نسخه‌ی منتشرشده‌ی فعلی دارد، تا به‌روز نکند وصل نمی‌شود")
        self.btn_force.clicked.connect(self.require_current)
        l3.addWidget(self.btn_force)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setMaximumHeight(8)
        self.bar.hide()
        l3.addWidget(self.bar)
        self.log = QPlainTextEdit()
        self.log.setObjectName("Log")
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(130)
        l3.addWidget(self.log)
        lay.addWidget(c3, 1)

        self.refresh_state()
        self.check_backups()

    # ---------------------------------------------------------------- state

    def workspace(self):
        return pb.Workspace(self.settings.workspace)

    def refresh_state(self):
        try:
            ws = self.workspace()
            ws.check()
            last = ws.published_version_code()
            self.published.setText("آخرین نسخه‌ی منتشرشده: %s" % (fa(last) if last else "—"))
            if not self.build and self.code.value() <= last:
                self.code.setValue(last + 1)
        except pb.ReleaseError as e:
            self.published.setText("⚠ " + str(e) + " (از ⚙ پوشه‌ی کاری را تنظیم کنید)")
        has_token = bool(self.settings.token)
        self.btn_fetch.setEnabled(has_token and not self.busy)
        self.chk_github.setEnabled(has_token)
        if not has_token:
            self.chk_github.setChecked(False)
            self.chk_github.setToolTip("ابتدا توکن GitHub را در تنظیمات وارد کنید")
        self.btn_go.setEnabled(self.build is not None and not self.busy)
        self.btn_cfg.setEnabled(not self.busy)
        try:
            beta, wbeta = pb.beta_status(self.workspace())
        except (pb.ReleaseError, OSError, ValueError):
            beta = wbeta = None
        parts = []
        if beta:
            parts.append("اندروید %s" % fa(beta.get("version_name") or beta["version_code"]))
        if wbeta:
            parts.append("ویندوز %s" % fa(wbeta["version_code"]))
        self.beta_box.setVisible(bool(parts))
        self.beta_info.setText("🧪 در حال تست (فقط یوزرهای تست): %s" % "، ".join(parts))
        self.btn_promote.setVisible(bool(beta))
        self.btn_promote_win.setVisible(bool(wbeta))
        self.btn_promote.setEnabled(not self.busy)
        self.btn_promote_win.setEnabled(not self.busy)

    def say(self, line):
        self.log.appendPlainText(line)

    def set_busy(self, busy):
        self.busy = busy
        self.drop.setEnabled(not busy)
        self.bar.setVisible(busy)
        self.bar.setRange(0, 0)
        self.refresh_state()

    def on_progress(self, done, total):
        if total:
            self.bar.setRange(0, total)
            self.bar.setValue(done)

    def fail(self, text):
        self.set_busy(False)
        self.say("✗ " + text)
        QMessageBox.warning(self, "خطا", text)

    # ---------------------------------------------------------------- actions

    # ---------------------------------------------------------------- settings sync with the phone

    def settings_changed(self):
        """The settings were replaced by the shared copy: show them."""
        self.refresh_state()
        self.servers.reload()
        self.services.reload()
        self.newserver.reload()
        self.check_backups()

    def sync_at_start(self):
        def job(log, progress):
            try:
                return ss.sync(self.settings, force=True, log=log)
            except ss.SyncConflict as c:
                return _SyncStop("conflict", c)

        def done(res):
            if isinstance(res, _SyncStop):
                return self.ask_sync_conflict(res.conflict)
            if res == "pulled":
                self.settings_changed()
        run_in_thread(self, job, done, lambda e: self.say("⚠ همگام‌سازی تنظیمات با روتر اصلی: " + e),
                      self.say, None, sync=False)

    def ask_sync_conflict(self, conflict):
        other = conflict.remote.get("device_name") or "دستگاه دیگر"
        box = QMessageBox(self)
        box.setWindowTitle("همگام‌سازی تنظیمات")
        box.setIcon(QMessageBox.Question)
        box.setText("تنظیمات این کامپیوتر و %s (%s) هر دو تغییر کرده‌اند:\n\n%s\n\nکدام نسخه بماند؟ "
                    "نسخه‌ی کنار گذاشته‌شده در پوشه‌ی sync_old برنامه نگه داشته می‌شود."
                    % (other, conflict.remote.get("time", ""), conflict.summary))
        take = box.addButton("نسخه‌ی %s" % other, QMessageBox.AcceptRole)
        keep = box.addButton("نسخه‌ی این کامپیوتر", QMessageBox.AcceptRole)
        box.addButton("فعلاً هیچ‌کدام", QMessageBox.RejectRole)
        box.exec()
        if box.clickedButton() not in (take, keep):
            return
        use_remote = box.clickedButton() is take

        def done(_):
            self.settings_changed()
            QMessageBox.information(self, "همگام‌سازی تنظیمات", "انجام شد؛ حالا کار را دوباره بزنید.")
        run_in_thread(self, lambda log, progress: ss.resolve_now(self.settings, conflict, use_remote, log),
                      done, lambda e: QMessageBox.warning(self, "همگام‌سازی تنظیمات", e), self.say, None,
                      sync=False)

    def open_settings(self):
        if SettingsDialog(self, self.settings).exec():
            self.refresh_state()
            self.servers.reload()
            self.check_backups()

    def transfer_to_phone(self):
        """Everything the phone version needs, in one file locked with a fresh
        password that is shown here (and never stored)."""
        import secrets as _secrets
        import toolbackup
        alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
        pw = "-".join("".join(_secrets.choice(alphabet) for _ in range(4)) for _ in range(4))
        start = os.path.join(os.path.expanduser("~"), "Desktop", "persian-admin%s" % bk.EXT)
        path, _ = QFileDialog.getSaveFileName(self, "فایل انتقال به گوشی", start, "Persian VPN (*%s)" % bk.EXT)
        if not path:
            return
        try:
            blob = toolbackup.export_bytes(self.settings, pw)
            with open(path, "wb") as f:
                f.write(blob)
        except (pb.ReleaseError, OSError) as e:
            return self.fail(str(e))
        box = QMessageBox(self)
        box.setWindowTitle("انتقال به گوشی")
        box.setTextInteractionFlags(Qt.TextSelectableByMouse)
        box.setText(
            "فایل ساخته شد:\n%s\n\n"
            "رمز فایل (فقط همین‌جا نشان داده می‌شود؛ جایی ذخیره نمی‌شود):\n\n    %s\n\n"
            "۱. برنامه‌ی Persian Admin را روی گوشی نصب و باز کنید.\n"
            "۲. این فایل را به گوشی بفرستید (مثلاً تلگرام ← Saved Messages، یا کابل).\n"
            "۳. در برنامه «وارد کردن از فایل» را بزنید، فایل را انتخاب کنید و این رمز را وارد کنید.\n"
            "۴. بعد از وارد کردن، فایل را از تلگرام و این کامپیوتر پاک کنید.\n\n"
            "در فایل: تنظیمات، رمز روترها و سرورها، توکن GitHub، config.json و کلید امضا." % (path, pw))
        box.exec()

    def check_backups(self):
        """Warn when a scheduled backup failed or none is recent."""
        status = st.load_status()
        problems = []
        limit = _dt.timedelta(hours=self.settings.backup_hours * 3)
        now = _dt.datetime.now().astimezone()
        for r in self.settings.routers:
            s = status.get(r["id"], {})
            name = r.get("name") or r["host"]
            if s and not s.get("ok"):
                problems.append("آخرین بکاپ «%s» ناموفق بود: %s" % (name, s.get("error", "")[:160]))
            elif self.settings.auto_backup:
                try:
                    last = _dt.datetime.fromisoformat(s.get("last_ok", ""))
                    if now - last > limit:
                        problems.append("بکاپ «%s» قدیمی است (%s)." % (name, fa(s["last_ok"][:16].replace("T", " "))))
                except ValueError:
                    problems.append("هنوز هیچ بکاپی از «%s» گرفته نشده است." % name)
        if self.settings.routers and not self.settings.backup_password:
            problems.append("رمز بکاپ تنظیم نشده است (⚙).")
        self.warn.setText("⚠ " + "\n⚠ ".join(problems) if problems else "")
        self.warn.setVisible(bool(problems))

    def load_build(self, path):
        try:
            build = pb.read_build(path)
        except (pb.ReleaseError, OSError) as e:
            return self.fail(str(e))
        self.build = build
        self.drop.show_build(build)
        if build.version_code:
            self.code.setValue(build.version_code)
        self.say("فایل بارگذاری شد: %s" % build.source)
        self.refresh_state()

    def fetch_latest(self):
        gh = pb.GitHubClient(self.settings.token, self.settings.repo)
        tmp = tempfile.mkdtemp(prefix="pvpn-")

        def job(log, progress):
            found = gh.latest_build()
            if not found:
                raise pb.ReleaseError("هیچ بیلد قابل‌دانلودی در GitHub پیدا نشد.")
            n, art = found
            log("دانلود بیلد %s…" % fa(n))
            return gh.download_artifact(art, tmp, progress)

        self.set_busy(True)
        run_in_thread(self, job,
                      lambda path: (self.set_busy(False), self.load_build(path)),
                      self.fail, self.say, self.on_progress)

    def publish(self):
        if not self.build:
            return
        code, name = self.code.value(), self.name.text().strip()
        if self.build.version_code and code != self.build.version_code:
            ok = QMessageBox.question(
                self, "تأیید",
                "شماره‌ی نسخه (%s) با شماره‌ی فایل بیلد (%s) یکی نیست.\n"
                "اگر یکی نباشند، گوشی‌ها فایل را رد می‌کنند. ادامه می‌دهید؟"
                % (fa(code), fa(self.build.version_code)))
            if ok != QMessageBox.Yes:
                return
        github = public = None
        if self.chk_github.isChecked():
            github = pb.GitHubClient(self.settings.token, self.settings.repo)
            if self.settings.public_repo:
                public = pb.GitHubClient(self.settings.token, self.settings.public_repo)
        ws, build, notes = self.workspace(), self.build, self.notes.toPlainText()
        send_router = self.chk_router.isChecked()
        testers = self.testers_or_none()
        if testers is False:
            return

        required = testers is None and self.chk_required.isChecked()
        if required and QMessageBox.question(
                self, "آپدیت اجباری", "با این انتشار، نسخه‌های قدیمی‌تر برنامه دیگر وصل نمی‌شوند تا به‌روز کنند.\n"
                "ادامه می‌دهید؟") != QMessageBox.Yes:
            return

        def job(log, progress):
            return pb.release(ws, build, code, name, notes, send_router=send_router,
                              github=github, public_github=public, log=log, progress=progress,
                              testers=testers, required=required)

        def done(cfg):
            self.set_busy(False)
            if testers is not None:
                v = fa(cfg["app_update_beta"]["version_name"])
                self.say("✓ نسخه‌ی آزمایشی %s منتشر شد (فقط برای: %s)." % (v, "، ".join(testers)))
                QMessageBox.information(
                    self, "نسخه‌ی آزمایشی",
                    "نسخه‌ی %s فقط برای یوزرهای تست منتشر شد (%s).\n"
                    "روی گوشی خودتان برنامه را باز کنید و به‌روزرسانی «آزمایشی» را نصب کنید.\n"
                    "اگر سالم بود، «✅ انتشار عمومی نسخه‌ی آزمایشی اندروید» را بزنید." % (v, "، ".join(testers)))
                self.build = None
                self.drop.text.setText("فایل بیلد را اینجا بکشید یا کلیک کنید")
                self.drop.sub.setText("فایل zip دانلودشده از GitHub یا فایل APK")
                self.drop._restyle(loaded="false")
                self.notes.clear()
                self.refresh_state()
                return
            self.say("✓ انتشار نسخه‌ی %s کامل شد." % fa(cfg["app_update"]["version_name"]))
            if cfg.get("_public_failed"):
                QMessageBox.warning(self, "هشدار",
                    "نسخه منتشر شد، ولی مخزن عمومی پشتیبان به‌روز نشد:\n%s\n\n"
                    "معمولاً یعنی توکن به مخزن عمومی دسترسی ندارد." % cfg["_public_failed"])
            QMessageBox.information(
                self, "انجام شد",
                "نسخه‌ی %s منتشر شد.\nکاربرها با باز کردن برنامه، پیام به‌روزرسانی را می‌بینند."
                % fa(cfg["app_update"]["version_name"]))
            self.build = None
            self.drop.text.setText("فایل بیلد را اینجا بکشید یا کلیک کنید")
            self.drop.sub.setText("فایل zip دانلودشده از GitHub یا فایل APK")
            self.drop._restyle(loaded="false")
            self.notes.clear()
            self.refresh_state()

        self.log.clear()
        self.set_busy(True)
        run_in_thread(self, job, done, self.fail, self.say, self.on_progress)

    def publish_windows(self):
        ws = self.workspace()
        try:
            ws.check()
        except (pb.ReleaseError, OSError) as e:
            return self.fail(str(e))
        box = QMessageBox(self)
        box.setWindowTitle("انتشار نسخه‌ی ویندوز")
        box.setText("آخرین نسخه‌ی اپ ویندوز از GitHub دریافت و منتشر شود؟")
        b_gh = box.addButton("دریافت از GitHub", QMessageBox.AcceptRole)
        b_file = box.addButton("انتخاب فایل zip…", QMessageBox.ActionRole)
        box.addButton("انصراف", QMessageBox.RejectRole)
        box.exec()
        if box.clickedButton() is b_file:
            path, _ = QFileDialog.getOpenFileName(self, "فایل PersianVPN-Windows از GitHub", "", "zip (*.zip)")
            if not path:
                return
            try:
                win = pb.read_windows_build(path)
            except pb.ReleaseError as e:
                return self.fail(str(e))
            return self._publish_windows(ws, win)
        if box.clickedButton() is not b_gh:
            return
        if not (self.settings.token and self.settings.repo):
            return self.fail("برای دریافت از GitHub، توکن و نام مخزن را در تنظیمات وارد کنید.")
        gh = pb.GitHubClient(self.settings.token, self.settings.repo)
        tmp = tempfile.mkdtemp(prefix="pvwin-")

        def fetch(log, progress):
            art = gh.latest_windows()
            if not art:
                raise pb.ReleaseError("نسخه‌ی ویندوزی در GitHub پیدا نشد (یا قدیمی و پاک شده است).")
            log("دانلود اپ ویندوز از GitHub…")
            return pb.read_windows_build(gh.download_artifact(art, tmp, progress))

        def fetched(win):
            self.set_busy(False)
            self._publish_windows(ws, win)

        self.log.clear()
        self.set_busy(True)
        run_in_thread(self, fetch, fetched, self.fail, self.say, self.on_progress)

    def _publish_windows(self, ws, win):
        from PySide6.QtWidgets import QInputDialog
        try:
            now = int((ws.load_config().get("windows_update") or {}).get("version_code", 0))
        except (pb.ReleaseError, OSError, ValueError):
            now = 0
        if now and win.version_code <= now:
            if QMessageBox.question(
                    self, "نسخه‌ی ویندوز",
                    "نسخه‌ی %s همین الان منتشر شده است (آخرین روی GitHub: %s).\nدوباره منتشر شود؟"
                    % (fa(now), fa(win.version_code))) != QMessageBox.Yes:
                return
        notes, ok = QInputDialog.getMultiLineText(
            self, "نسخه‌ی ویندوز %s" % fa(win.version_code),
            "نسخه‌ی منتشرشده‌ی فعلی: %s\nتوضیح تغییرات (اختیاری؛ به کاربر نشان داده می‌شود):"
            % (fa(now) if now else "—"))
        if not ok:
            return
        github = public = None
        if self.chk_github.isChecked():
            github = pb.GitHubClient(self.settings.token, self.settings.repo)
            if self.settings.public_repo:
                public = pb.GitHubClient(self.settings.token, self.settings.public_repo)
        send_router = self.chk_router.isChecked()
        testers = self.testers_or_none()
        if testers is False:
            return

        def job(log, progress):
            return pb.release_config_only(ws, send_router=send_router, github=github, public_github=public,
                                          log=log, progress=progress, win=win, win_notes=notes,
                                          win_testers=testers,
                                          win_required=testers is None and self.chk_required.isChecked())

        def done(cfg):
            self.set_busy(False)
            if testers is not None:
                self.say("✓ نسخه‌ی آزمایشی ویندوز %d فقط برای یوزرهای تست منتشر شد." % win.version_code)
                QMessageBox.information(self, "نسخه‌ی آزمایشی",
                    "نسخه‌ی ویندوز %s فقط برای یوزرهای تست منتشر شد.\n"
                    "اگر سالم بود، «✅ انتشار عمومی نسخه‌ی آزمایشی ویندوز» را بزنید." % fa(win.version_code))
                self.refresh_state()
                return
            self.say("✓ نسخه‌ی ویندوز %d منتشر شد (تنظیمات %s)." % (win.version_code, fa(cfg["version"])))
            QMessageBox.information(self, "انجام شد",
                "نسخه‌ی ویندوز منتشر شد.\nبرنامه‌های ویندوز موقع باز شدن پیشنهاد به‌روزرسانی می‌دهند.\n\n"
                "برای نصب اول، فایل PersianVPN.exe داخل همان zip را به کاربران بدهید.")
            self.refresh_state()

        self.log.clear()
        self.set_busy(True)
        run_in_thread(self, job, done, self.fail, self.say, self.on_progress)

    def adopt_published(self):
        github = pb.GitHubClient(self.settings.token, self.settings.repo) if self.settings.token else None
        ws = self.workspace()

        def job(log, progress):
            v = pb.adopt_published(ws, github, log)
            pb.sync_workspace(ws, log, progress)
            return v

        def done(v):
            self.set_busy(False)
            self.refresh_state()
            QMessageBox.information(self, "تنظیمات منتشرشده",
                                    "پوشه‌ی کاری به‌روز شد (نسخه‌ی %s)." % fa(v) if v else
                                    "پوشه‌ی کاری همین الان هم آخرین تنظیمات منتشرشده را دارد.")
        self.log.clear()
        self.set_busy(True)
        run_in_thread(self, job, done, self.fail, self.say, self.on_progress)

    def require_current(self):
        try:
            cfg = self.workspace().load_config()
        except (pb.ReleaseError, OSError, ValueError) as e:
            return QMessageBox.warning(self, "خطا", str(e))
        app = (cfg.get("app_update") or {}).get("version_code")
        win = (cfg.get("windows_update") or {}).get("version_code")
        if not app and not win:
            return QMessageBox.warning(self, "خطا", "هنوز نسخه‌ای منتشر نشده است.")
        if QMessageBox.question(self, "آپدیت اجباری",
                "از این به بعد هر کس نسخه‌ی قدیمی‌تر از این‌ها را دارد، تا برنامه را به‌روز نکند وصل نمی‌شود:\n"
                "• اندروید: %s\n• ویندوز: %s\n\n"
                "فقط روی نسخه‌هایی اثر دارد که این امکان را می‌شناسند (اندروید ۱۴۲ و ویندوز ۲۴ به بعد). ادامه؟"
                % (fa(app) if app else "—", fa(win) if win else "—")) != QMessageBox.Yes:
            return
        github = public = None
        if self.chk_github.isChecked():
            github = pb.GitHubClient(self.settings.token, self.settings.repo)
            if self.settings.public_repo:
                public = pb.GitHubClient(self.settings.token, self.settings.public_repo)
        ws, send_router = self.workspace(), self.chk_router.isChecked()

        def job(log, progress):
            return pb.release_config_only(ws, send_router=send_router, github=github, public_github=public,
                                          log=log, progress=progress, require_app=bool(app), win_required=bool(win))

        def done(cfg):
            self.set_busy(False)
            self.say("✓ آپدیت اجباری شد (تنظیمات %s)." % fa(cfg["version"]))
            QMessageBox.information(self, "انجام شد", "نسخه‌های قدیمی‌تر از این به بعد باید به‌روز شوند.")
            self.refresh_state()

        self.log.clear()
        self.set_busy(True)
        run_in_thread(self, job, done, self.fail, self.say, self.on_progress)

    def testers_or_none(self):
        """Usernames for a test release, None for a public one, False = cancelled."""
        if not self.chk_beta.isChecked():
            if QMessageBox.question(
                    self, "انتشار عمومی",
                    "تیک «آزمایشی» برداشته شده: این نسخه همین الان برای همه‌ی کاربران منتشر می‌شود.\nادامه؟"
                    ) != QMessageBox.Yes:
                return False
            return None
        if not self.settings.testers:
            QMessageBox.warning(self, "یوزرهای تست",
                                "اول یوزرهای تست (مثلاً یوزر خودتان) را در ⚙ تنظیمات وارد کنید.")
            return False
        return list(self.settings.testers)

    def promote(self, windows):
        what = "ویندوز" if windows else "اندروید"
        if QMessageBox.question(
                self, "انتشار عمومی",
                "نسخه‌ی آزمایشی %s، همان فایلی که تست کردید، برای همه‌ی کاربران منتشر شود؟" % what
                ) != QMessageBox.Yes:
            return
        github = public = None
        if self.chk_github.isChecked():
            github = pb.GitHubClient(self.settings.token, self.settings.repo)
            if self.settings.public_repo:
                public = pb.GitHubClient(self.settings.token, self.settings.public_repo)
        ws, send_router = self.workspace(), self.chk_router.isChecked()
        fn = pb.promote_win_beta if windows else pb.promote_beta

        required = self.chk_required.isChecked()

        def job(log, progress):
            return fn(ws, send_router=send_router, github=github, public_github=public, log=log, progress=progress,
                      required=required)

        def done(cfg):
            self.set_busy(False)
            self.say("✓ نسخه‌ی %s برای همه منتشر شد." % what)
            QMessageBox.information(self, "انجام شد", "نسخه‌ی %s برای همه‌ی کاربران منتشر شد." % what)
            self.refresh_state()

        self.log.clear()
        self.set_busy(True)
        run_in_thread(self, job, done, self.fail, self.say, self.on_progress)

    def choose_protocols(self):
        """Which protocols the apps get (all Linux servers); turned on one at a
        time to find the one that gets the servers noticed."""
        ws = self.workspace()
        try:
            ws.check()
            cfg = ws.load_config()
        except (pb.ReleaseError, OSError, ValueError) as e:
            return self.fail(str(e))
        off = set(pv.protocols_off(cfg))
        d = QDialog(self)
        d.setWindowTitle("پروتکل‌های فعال برای کاربران")
        lay = QVBoxLayout(d)
        note = QLabel("فقط پروتکل‌های تیک‌خورده به اپ‌ها داده می‌شود (روی همه‌ی سرورهای لینوکس).\n"
                      "هیچ‌کدام: همه روی SSTP. سرورها دست نمی‌خورند و اپ‌ها لازم نیست آپدیت شوند.\n"
                      "Hysteria2 و Shadowsocks روی سرورهایی که از قبل منتشر نشده‌اند، بعد از یک بار\n"
                      "«تنظیمات تازه‌ی Xray» اضافه می‌شوند.")
        note.setWordWrap(True)
        lay.addWidget(note)
        boxes = {}
        for t, label in pv.PROTOCOL_KINDS:
            b = QCheckBox(label)
            b.setChecked(t not in off)
            boxes[t] = b
            lay.addWidget(b)
        row = QHBoxLayout()
        ok = QPushButton("ذخیره و انتشار")
        ok.setObjectName("Primary")
        cancel = QPushButton("انصراف")
        ok.clicked.connect(d.accept)
        cancel.clicked.connect(d.reject)
        row.addWidget(ok)
        row.addWidget(cancel)
        lay.addLayout(row)
        if not d.exec():
            return
        new_off = [t for t, b in boxes.items() if not b.isChecked()]
        on = [label for t, label in pv.PROTOCOL_KINDS if boxes[t].isChecked()]
        send_router = self.chk_router.isChecked()
        github = public = None
        if self.chk_github.isChecked():
            github = pb.GitHubClient(self.settings.token, self.settings.repo)
            if self.settings.public_repo:
                public = pb.GitHubClient(self.settings.token, self.settings.public_repo)
        if not send_router and github is None:
            return self.fail("حداقل یکی از «ارسال به روتر» یا «به‌روزرسانی GitHub» را انتخاب کنید.")

        def job(log, progress):
            log("پروتکل‌های فعال: %s" % ("، ".join(on) or "هیچ‌کدام (همه روی SSTP)"))
            return pb.release_config_only(ws, send_router=send_router, github=github, public_github=public,
                                          log=log, progress=progress, protocols_off=new_off)

        def done(cfg):
            self.set_busy(False)
            self.say("✓ پروتکل‌های فعال: %s — تنظیمات نسخه‌ی %s منتشر شد."
                     % ("، ".join(on) or "هیچ‌کدام", fa(cfg["version"])))
            self.refresh_state()

        self.log.clear()
        self.set_busy(True)
        run_in_thread(self, job, done, self.fail, self.say, self.on_progress)

    def publish_config_only(self):
        ws = self.workspace()
        try:
            ws.check()
            cfg = ws.load_config()
        except (pb.ReleaseError, OSError, ValueError) as e:
            return self.fail(str(e))
        servers = "\n".join("  • %s  (%s:%s)" % (s.get("name", ""), s.get("host", ""), s.get("port", 443))
                             for s in cfg.get("servers", []))
        router = (cfg.get("config_urls") or ["—"])[0].split("/v1/")[0]
        send_router = self.chk_router.isChecked()
        github = public = None
        if self.chk_github.isChecked():
            github = pb.GitHubClient(self.settings.token, self.settings.repo)
            if self.settings.public_repo:
                public = pb.GitHubClient(self.settings.token, self.settings.public_repo)
        if not send_router and github is None:
            return self.fail("حداقل یکی از «ارسال به روتر» یا «به‌روزرسانی GitHub» را انتخاب کنید.")
        where = []
        if send_router:
            where.append("روتر: " + router)
        if github is not None:
            where.append("GitHub" + (" + مخزن عمومی" if public else ""))
        ok = QMessageBox.question(
            self, "تأیید",
            "این سرورها از config.json برای همه‌ی کاربران منتشر می‌شوند:\n\n%s\n\nمقصد: %s\n\nادامه می‌دهید؟"
            % (servers or "  (خالی!)", "، ".join(where)))
        if ok != QMessageBox.Yes:
            return

        def job(log, progress):
            return pb.release_config_only(ws, send_router=send_router, github=github,
                                          public_github=public, log=log, progress=progress)

        def done(cfg):
            self.set_busy(False)
            self.say("✓ تنظیمات سرور (نسخه‌ی %s) منتشر شد." % fa(cfg["version"]))
            if cfg.get("_public_failed"):
                QMessageBox.warning(self, "هشدار",
                    "تنظیمات منتشر شد، ولی مخزن عمومی پشتیبان به‌روز نشد:\n%s" % cfg["_public_failed"])
            QMessageBox.information(self, "انجام شد",
                "تنظیمات جدید منتشر شد.\nگوشی‌ها با باز کردن برنامه آن را دریافت می‌کنند.")
            self.refresh_state()

        self.log.clear()
        self.set_busy(True)
        run_in_thread(self, job, done, self.fail, self.say, self.on_progress)


def make_app(argv):
    app = QApplication(argv)
    app.setLayoutDirection(Qt.RightToLeft)
    # Vazirmatn if installed, otherwise Windows fonts with good Persian glyphs
    f = QFont("Segoe UI", 10)
    f.setFamilies(["Vazirmatn", "Segoe UI", "Tahoma"])
    app.setFont(f)
    dark_palette(app)
    app.setStyleSheet(STYLE)
    return app


def smoke():
    """CI check: build the whole window offscreen and close it."""
    app = make_app(sys.argv[:1])
    w = MainWindow()
    w.show()
    app.processEvents()
    SettingsDialog(w, w.settings)  # dialogs build too
    RouterDialog(w, {"id": "r1"})
    BotSettingsDialog(w, {})
    shots = os.environ.get("PV_SHOTS")        # CI: pictures of every tab, to look at the colours
    if shots:
        os.makedirs(shots, exist_ok=True)
        w.resize(760, 860)
        t = w.monitor.table
        t.setRowCount(2)
        for r, row in enumerate([["91.207.18.201", "میکروتیک اصلی", "روشن", "58%", "61%", "3d05:08:00", "55", ""],
                                 ["ubu 2", "لینوکس", "روشن", "15%", "43%", "0d3h55m", "25", "WG: 24  SS: 1"]]):
            for c, v in enumerate(row[:t.columnCount()]):
                t.setItem(r, c, QTableWidgetItem(v))
    for i in range(w.tabs.count()):
        w.tabs.setCurrentIndex(i)
        app.processEvents()
        if shots:
            w.grab().save(os.path.join(shots, "tool-tab%d.png" % i))
    if shots:
        d = SettingsDialog(w, w.settings)
        d.show()
        app.processEvents()
        d.grab().save(os.path.join(shots, "tool-settings.png"))
        d.close()
    w.tabs.setCurrentIndex(1)
    app.processEvents()
    # callbacks of background work must run in the GUI thread
    seen = {}
    run_in_thread(w, lambda log, progress: (log("x"), 42)[1],
                  lambda r: seen.update(done=QThread.currentThread() is app.thread(), r=r),
                  lambda e: seen.update(err=e),
                  lambda line: seen.update(log=QThread.currentThread() is app.thread()), sync=False)
    import time
    end = time.time() + 10
    while "done" not in seen and "err" not in seen and time.time() < end:
        app.processEvents()
        time.sleep(0.01)
    if seen.get("done") is not True or seen.get("r") != 42 or seen.get("log") is not True:
        if sys.stdout:
            print("smoke FAILED: callbacks not in GUI thread: %r" % seen)
        return _quit(app, 3)
    w.close()
    if sys.stdout:            # a windowed .exe has no console
        print("smoke OK")
        sys.stdout.flush()
    return _quit(app, 0)


def _quit(app, code):
    """Exit without Python's late teardown of Qt objects.

    Interpreter shutdown destroys PySide objects in arbitrary order; with
    PySide6 6.12 on Windows this ends the process with code 1 even after a
    clean run (CI, 2026-11-08). Settings are written when saved, so there is
    nothing left to flush here.
    """
    for w in app.topLevelWidgets():
        w.close()
    app.processEvents()
    if sys.stderr:
        sys.stderr.flush()
    os._exit(code)


def main():
    if "--backup-all" in sys.argv:          # Windows scheduled task: no window
        return bk.run_scheduled()
    if "--smoke" in sys.argv:
        return smoke()
    app = make_app(sys.argv)
    w = MainWindow()
    w.show()
    if not os.path.isdir(w.settings.workspace or ""):
        w.open_settings()
    return _quit(app, app.exec())


if __name__ == "__main__":
    sys.exit(main())
