"""The release tool's dialogs: settings, a router, the bot's settings."""

import re
import os
import sys

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
    QPushButton, QSpinBox, QVBoxLayout,
)

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import backup as bk          # noqa: E402
import publisher as pb       # noqa: E402
import services as sv        # noqa: E402
from gui_base import ROLES, run_in_thread  # noqa: E402




# ------------------------------------------------------------------ settings dialog

class SettingsDialog(QDialog):
    def __init__(self, parent, settings):
        super().__init__(parent)
        self.settings = settings
        self.setWindowTitle("تنظیمات")
        self.setLayoutDirection(Qt.RightToLeft)
        self.setMinimumWidth(560)
        lay = QVBoxLayout(self)
        lay.setSpacing(8)

        lay.addWidget(QLabel("پوشه‌ی کاری (همان پوشه‌ی tools که config.json و کلید خصوصی در آن است):"))
        row = QHBoxLayout()
        self.ws = QLineEdit(settings.workspace)
        self.ws.setLayoutDirection(Qt.LeftToRight)
        browse = QPushButton("انتخاب…")
        browse.clicked.connect(self.pick_folder)
        row.addWidget(self.ws, 1)
        row.addWidget(browse)
        lay.addLayout(row)

        lay.addWidget(QLabel("مخزن GitHub:"))
        self.repo = QLineEdit(settings.repo)
        self.repo.setLayoutDirection(Qt.LeftToRight)
        lay.addWidget(self.repo)

        lay.addWidget(QLabel("مخزن عمومی پشتیبان (وقتی روتر در دسترس نیست، اپ تنظیمات را از اینجا می‌خواند):"))
        self.public_repo = QLineEdit(settings.public_repo)
        self.public_repo.setLayoutDirection(Qt.LeftToRight)
        self.public_repo.setPlaceholderText("خالی = بدون پشتیبان")
        lay.addWidget(self.public_repo)

        lay.addWidget(QLabel("یوزرهای تست (نسخه‌ی آزمایشی فقط به این‌ها پیشنهاد می‌شود؛ با کاما جدا کنید):"))
        self.testers = QLineEdit("، ".join(settings.testers))
        self.testers.setLayoutDirection(Qt.LeftToRight)
        self.testers.setPlaceholderText("mohammad, ali")
        lay.addWidget(self.testers)

        lay.addWidget(QLabel("توکن GitHub (رمزنگاری‌شده روی همین ویندوز ذخیره می‌شود):"))
        self.token = QLineEdit(settings.token)
        self.token.setEchoMode(QLineEdit.Password)
        self.token.setLayoutDirection(Qt.LeftToRight)
        self.token.setPlaceholderText("github_pat_…")
        lay.addWidget(self.token)

        lay.addWidget(QLabel("مخزن خصوصی بکاپ روترها:"))
        self.backup_repo = QLineEdit(settings.backup_repo)
        self.backup_repo.setLayoutDirection(Qt.LeftToRight)
        lay.addWidget(self.backup_repo)

        lay.addWidget(QLabel("رمز بکاپ (بدون این رمز، بکاپ‌ها باز نمی‌شوند؛ جای امنی بیرون از این کامپیوتر یادداشتش کنید):"))
        prow = QHBoxLayout()
        self.bpass = QLineEdit(settings.backup_password)
        self.bpass.setEchoMode(QLineEdit.Password)
        self.bpass.setLayoutDirection(Qt.LeftToRight)
        self.bpass.setPlaceholderText("رمز بکاپ")
        self.bpass2 = QLineEdit(settings.backup_password)
        self.bpass2.setEchoMode(QLineEdit.Password)
        self.bpass2.setLayoutDirection(Qt.LeftToRight)
        self.bpass2.setPlaceholderText("تکرار رمز")
        prow.addWidget(self.bpass)
        prow.addWidget(self.bpass2)
        lay.addLayout(prow)

        arow = QHBoxLayout()
        self.auto = QCheckBox("بکاپ خودکار هر")
        self.auto.setChecked(settings.auto_backup)
        self.hours = QSpinBox()
        self.hours.setRange(1, 24)
        self.hours.setValue(settings.backup_hours)
        arow.addWidget(self.auto)
        arow.addWidget(self.hours)
        arow.addWidget(QLabel("ساعت (وقتی این کامپیوتر روشن است)"))
        arow.addStretch()
        lay.addLayout(arow)

        tests = QHBoxLayout()
        self.btn_router = QPushButton("بررسی اتصال روتر")
        self.btn_router.clicked.connect(self.test_router)
        self.btn_gh = QPushButton("بررسی GitHub")
        self.btn_gh.clicked.connect(self.test_github)
        tests.addWidget(self.btn_router)
        tests.addWidget(self.btn_gh)
        lay.addLayout(tests)
        self.result = QLabel("")
        self.result.setWordWrap(True)
        self.result.setObjectName("Hint")
        lay.addWidget(self.result)

        buttons = QHBoxLayout()
        save = QPushButton("ذخیره")
        save.setObjectName("Primary")
        save.clicked.connect(self.save)
        cancel = QPushButton("انصراف")
        cancel.clicked.connect(self.reject)
        buttons.addWidget(save, 1)
        buttons.addWidget(cancel)
        lay.addLayout(buttons)

    def pick_folder(self):
        d = QFileDialog.getExistingDirectory(self, "پوشه‌ی کاری", self.ws.text())
        if d:
            self.ws.setText(d)

    def _say(self, text, ok):
        self.result.setText(("✓ " if ok else "✗ ") + text)

    def test_router(self):
        def job(log, progress):
            ws = pb.Workspace(self.ws.text().strip())
            ws.check()
            client = pb.RouterClient(ws.load_config())
            if not client.health():
                raise pb.ReleaseError("روتر جواب داد ولی سرویس سالم نیست.")
            return "%s:%s" % (client.host, client.port)
        self.result.setText("در حال بررسی روتر…")
        run_in_thread(self, job, lambda r: self._say("روتر در دسترس است و گواهی‌اش درست است (%s)." % r, True),
                      lambda e: self._say(e, False))

    def test_github(self):
        def job(log, progress):
            names = [pb.GitHubClient(self.token.text(), self.repo.text()).check()]
            if self.public_repo.text().strip():
                names.append(pb.GitHubClient(self.token.text(), self.public_repo.text()).check())
            if self.backup_repo.text().strip():
                names.append(pb.GitHubClient(self.token.text(), self.backup_repo.text()).check())
            return " و ".join(names)
        self.result.setText("در حال بررسی GitHub…")
        run_in_thread(self, job, lambda r: self._say("دسترسی به مخزن %s برقرار است." % r, True),
                      lambda e: self._say(e, False))

    def save(self):
        if self.bpass.text() != self.bpass2.text():
            return QMessageBox.warning(self, "خطا", "رمز بکاپ و تکرارش یکی نیستند.")
        if self.bpass.text() and len(self.bpass.text()) < 10:
            return QMessageBox.warning(self, "خطا", "رمز بکاپ حداقل ۱۰ حرف باشد.")
        if self.settings.backup_password and self.bpass.text() != self.settings.backup_password:
            ok = QMessageBox.question(self, "تأیید",
                "رمز بکاپ عوض می‌شود. بکاپ‌های قبلی فقط با رمز قبلی باز می‌شوند. ادامه می‌دهید؟")
            if ok != QMessageBox.Yes:
                return
        auto, hours = self.auto.isChecked(), self.hours.value()
        if auto and not self.bpass.text():
            return QMessageBox.warning(self, "خطا", "برای بکاپ خودکار اول رمز بکاپ را بگذارید.")
        if sys.platform == "win32" and (auto != self.settings.auto_backup or hours != self.settings.backup_hours):
            try:
                bk.set_schedule(auto, hours)
            except pb.ReleaseError as e:
                return QMessageBox.warning(self, "خطا", str(e))
        self.settings.auto_backup, self.settings.backup_hours = auto, hours
        self.settings.backup_repo = self.backup_repo.text().strip()
        self.settings.backup_password = self.bpass.text()
        self.settings.workspace = self.ws.text().strip()
        self.settings.repo = self.repo.text().strip()
        self.settings.public_repo = self.public_repo.text().strip()
        self.settings.token = self.token.text().strip()
        self.settings.testers = [t.strip() for t in re.split(r"[,،\s]+", self.testers.text()) if t.strip()]
        self.settings.save()
        self.accept()


class RouterDialog(QDialog):
    def __init__(self, parent, router):
        super().__init__(parent)
        self.router = dict(router)
        self.setWindowTitle("مشخصات روتر")
        self.setLayoutDirection(Qt.RightToLeft)
        self.setMinimumWidth(480)
        lay = QVBoxLayout(self)

        def field(label, widget):
            lay.addWidget(QLabel(label))
            lay.addWidget(widget)
            return widget

        self.name = field("نام (برای خودتان):", QLineEdit(router.get("name", "")))
        self.role = QComboBox()
        for key, label in ROLES:
            self.role.addItem(label, key)
        self.role.setCurrentIndex(max(0, [k for k, _ in ROLES].index(router.get("role") or "main")))
        field("نقش:", self.role)
        row = QHBoxLayout()
        self.host = QLineEdit(router.get("host", ""))
        self.host.setLayoutDirection(Qt.LeftToRight)
        self.host.setPlaceholderText("IP یا دامنه")
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(int(router.get("port") or 22))
        row.addWidget(self.host, 1)
        row.addWidget(QLabel("پورت SSH:"))
        row.addWidget(self.port)
        lay.addWidget(QLabel("آدرس:"))
        lay.addLayout(row)
        self.user = field("نام کاربری روتر:", QLineEdit(router.get("user") or "pvtool"))
        self.user.setLayoutDirection(Qt.LeftToRight)
        self.password = field("رمز (رمزنگاری‌شده روی همین ویندوز ذخیره می‌شود):", QLineEdit(router.get("password", "")))
        self.password.setEchoMode(QLineEdit.Password)
        self.password.setLayoutDirection(Qt.LeftToRight)

        krow = QHBoxLayout()
        self.key = QLabel(router.get("hostkey") or "کلید SSH: بعد از اولین اتصال ثبت می‌شود")
        self.key.setObjectName("Hint")
        self.key.setWordWrap(True)
        forget = QPushButton("فراموش کردن کلید")
        forget.setToolTip("فقط وقتی روتر را از نو نصب کرده‌اید")
        forget.clicked.connect(self.forget_key)
        krow.addWidget(self.key, 1)
        krow.addWidget(forget)
        lay.addLayout(krow)

        hint = QLabel("روتر: کاربر را بسازید:  /user add name=pvtool group=full password=…\n"
                      "سرور لینوکس: کاربر root و رمز آن.")
        hint.setObjectName("Hint")
        hint.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lay.addWidget(hint)

        buttons = QHBoxLayout()
        save = QPushButton("ذخیره")
        save.setObjectName("Primary")
        save.clicked.connect(self.save)
        cancel = QPushButton("انصراف")
        cancel.clicked.connect(self.reject)
        buttons.addWidget(save, 1)
        buttons.addWidget(cancel)
        lay.addLayout(buttons)

    def forget_key(self):
        self.router["hostkey"] = ""
        self.key.setText("کلید SSH: در اتصال بعدی دوباره ثبت می‌شود")

    def save(self):
        if not self.host.text().strip() or not self.password.text():
            return QMessageBox.warning(self, "خطا", "آدرس و رمز لازم است.")
        old_host = self.router.get("host")
        self.router.update(name=self.name.text().strip(), role=self.role.currentData(),
                           host=self.host.text().strip(), port=self.port.value(),
                           user=self.user.text().strip(), password=self.password.text())
        if old_host and old_host != self.router["host"]:
            self.router["hostkey"] = ""      # another machine, another key
        self.accept()


# ------------------------------------------------------------------ services & bot

class BotSettingsDialog(QDialog):
    FIELDS = [("BOT_TOKEN", "توکن بات (از BotFather)"), ("ADMIN_IDS", "شناسه‌ی عددی ادمین‌ها (با کاما)"),
              ("USERNAME_PREFIX", "پیشوند نام یوزر جدید"), ("USERNAME_DIGITS", "تعداد رقم نام یوزر"),
              ("PASSWORD_LENGTH", "طول رمز یوزر"), ("STOCK_PREFIX", "فروش یوزرهای آماده با این پیشوند (خالی = همه)"),
              ("INVITE_TTL_HOURS", "اعتبار لینک دعوت (ساعت)"),
              ("REPORT_HOUR", "ساعت گزارش شبانه‌ی فروش (۰ تا ۲۳ به وقت تهران، یا off)")]

    def __init__(self, parent, values, title="تنظیمات بات"):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setLayoutDirection(Qt.RightToLeft)
        self.setMinimumWidth(520)
        self.values = dict(values)
        lay = QVBoxLayout(self)
        self.edits = {}
        for key, label in self.FIELDS:
            lay.addWidget(QLabel(label + ":"))
            e = QLineEdit(self.values.get(key, dict(sv.BOT_DEFAULTS).get(key, "")))
            e.setLayoutDirection(Qt.LeftToRight)
            if key == "BOT_TOKEN":
                e.setEchoMode(QLineEdit.Password)
            self.edits[key] = e
            lay.addWidget(e)
        buttons = QHBoxLayout()
        save = QPushButton("ذخیره")
        save.setObjectName("Primary")
        save.clicked.connect(self.save)
        cancel = QPushButton("انصراف")
        cancel.clicked.connect(self.reject)
        buttons.addWidget(save, 1)
        buttons.addWidget(cancel)
        lay.addLayout(buttons)

    def save(self):
        for key, e in self.edits.items():
            self.values[key] = e.text().strip()
        try:
            sv.check_bot_values(self.values)
        except pb.ReleaseError as e:
            return QMessageBox.warning(self, "خطا", str(e))
        self.accept()
