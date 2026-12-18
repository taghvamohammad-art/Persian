"""The release tool's «سرورها و بکاپ» tab."""

import datetime as _dt
import os
import subprocess
import sys

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog, QHBoxLayout, QLineEdit, QListWidget, QListWidgetItem, QMessageBox,
    QPlainTextEdit, QProgressBar, QPushButton, QVBoxLayout, QWidget,
)

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import backup as bk          # noqa: E402
import linux                # noqa: E402
import provision as pv      # noqa: E402
import publisher as pb       # noqa: E402
import services as sv        # noqa: E402
import settings as st        # noqa: E402
from routeros import SSHRouter  # noqa: E402
from gui_base import ROLES, UM_ROLES, ago, card, fa, router_connector, run_in_thread  # noqa: E402
from gui_dialogs import RouterDialog  # noqa: E402




class ServersPage(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        self.busy = False
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)

        c1, l1 = card("روترها")
        self.list = QListWidget()
        self.list.setMinimumHeight(140)
        self.list.currentRowChanged.connect(lambda _: self.show_backups())
        self.list.itemDoubleClicked.connect(lambda _: self.edit())
        l1.addWidget(self.list)
        row = QHBoxLayout()
        self.btn_add = QPushButton("＋ افزودن")
        self.btn_add.clicked.connect(self.add)
        self.btn_edit = QPushButton("ویرایش")
        self.btn_edit.clicked.connect(self.edit)
        self.btn_del = QPushButton("حذف")
        self.btn_del.clicked.connect(self.delete)
        self.btn_test = QPushButton("بررسی اتصال")
        self.btn_test.clicked.connect(self.test)
        for b in (self.btn_add, self.btn_edit, self.btn_del, self.btn_test):
            row.addWidget(b)
        row.addStretch()
        l1.addLayout(row)
        lay.addWidget(c1)

        c2, l2 = card("بکاپ")
        brow = QHBoxLayout()
        self.btn_one = QPushButton("بکاپ از همین روتر")
        self.btn_one.clicked.connect(lambda: self.backup(only_selected=True))
        self.btn_all = QPushButton("بکاپ از همه")
        self.btn_all.setObjectName("Primary")
        self.btn_all.setCursor(Qt.PointingHandCursor)
        self.btn_all.clicked.connect(lambda: self.backup(only_selected=False))
        brow.addWidget(self.btn_all, 1)
        brow.addWidget(self.btn_one)
        l2.addLayout(brow)
        self.backups = QListWidget()
        self.backups.setMinimumHeight(110)
        l2.addWidget(self.backups)
        frow = QHBoxLayout()
        self.btn_folder = QPushButton("باز کردن پوشه")
        self.btn_folder.clicked.connect(self.open_folder)
        self.btn_verify = QPushButton("بررسی بکاپ انتخاب‌شده")
        self.btn_verify.clicked.connect(self.verify)
        frow.addWidget(self.btn_folder)
        frow.addWidget(self.btn_verify)
        frow.addStretch()
        self.btn_export = QPushButton("خروجی تنظیمات برنامه…")
        self.btn_export.setToolTip("همه‌ی تنظیمات، رمزها، کلیدهای سرور لینوکس، config.json و کلید امضا در یک فایل رمزدار؛\n"
                                   "برای اجرای برنامه روی کامپیوتر دیگر.")
        self.btn_export.clicked.connect(self.export_tool)
        self.btn_import = QPushButton("وارد کردن تنظیمات…")
        self.btn_import.clicked.connect(self.import_tool)
        frow.addWidget(self.btn_export)
        frow.addWidget(self.btn_import)
        l2.addLayout(frow)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setMaximumHeight(8)
        self.bar.hide()
        l2.addWidget(self.bar)
        self.log = QPlainTextEdit()
        self.log.setObjectName("Log")
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(110)
        l2.addWidget(self.log)
        lay.addWidget(c2, 1)
        self.reload()

    @property
    def settings(self):
        return self.main.settings

    def ask_password(self, title, text, twice=False):
        from PySide6.QtWidgets import QInputDialog
        pw, ok = QInputDialog.getText(self, title, text, QLineEdit.Password, self.settings.backup_password)
        if not ok or not pw:
            return None
        if twice and pw != self.settings.backup_password:
            again, ok = QInputDialog.getText(self, title, "تکرار رمز:", QLineEdit.Password)
            if not ok or again != pw:
                self.fail("دو رمز یکی نیستند.")
                return None
        return pw

    def export_tool(self):
        import toolbackup
        pw = self.ask_password("خروجی تنظیمات برنامه",
                               "رمز فایل (پیش‌فرض: همان رمز بکاپ). بدون این رمز فایل باز نمی‌شود:", twice=True)
        if not pw:
            return
        path, _ = QFileDialog.getSaveFileName(self, "ذخیره‌ی خروجی تنظیمات",
                                              "persian-vpn-tool-%s%s" % (bk.stamp(), bk.EXT),
                                              "Persian VPN (*%s)" % bk.EXT)
        if not path:
            return
        try:
            blob = toolbackup.export_bytes(self.settings, pw)
            with open(path, "wb") as f:
                f.write(blob)
        except (pb.ReleaseError, OSError) as e:
            return self.fail(str(e))
        QMessageBox.information(self, "انجام شد",
            "خروجی ذخیره شد:\n%s\n\nاین فایل کلید امضا و همه‌ی رمزها را دارد؛ فقط با فلش یا انتقال مستقیم "
            "جابه‌جایش کنید و رمزش را جایی جدا نگه دارید." % path)

    def import_tool(self):
        import toolbackup
        path, _ = QFileDialog.getOpenFileName(self, "فایل خروجی تنظیمات برنامه", "",
                                              "Persian VPN (*%s);;All files (*)" % bk.EXT)
        if not path:
            return
        pw = self.ask_password("وارد کردن تنظیمات", "رمز این فایل:")
        if not pw:
            return
        try:
            with open(path, "rb") as f:
                data = toolbackup.read(f.read(), pw)
        except (pb.ReleaseError, OSError) as e:
            return self.fail(str(e))
        default = self.settings.workspace or data["settings"].get("workspace") or st.DEFAULT_WORKSPACES[0]
        ws = QFileDialog.getExistingDirectory(self, "پوشه‌ی کاری (جای config.json و کلید امضا)", default)
        if not ws:
            return
        n = len(data["settings"].get("routers", []))
        if QMessageBox.question(self, "تأیید",
                "تنظیمات فعلی این برنامه با محتوای فایل (ساخته‌شده در %s، %d سرور) جایگزین می‌شود و "
                "config.json و کلید امضا در «%s» نوشته می‌شوند (نسخه‌ی قبلی با پسوند .bak می‌ماند).\nادامه؟"
                % (data.get("created", "?"), n, ws)) != QMessageBox.Yes:
            return
        try:
            written = toolbackup.apply(data, self.settings, ws)
        except (pb.ReleaseError, OSError) as e:
            return self.fail(str(e))
        if self.settings.auto_backup:
            try:
                bk.set_schedule(True, self.settings.backup_hours)
            except Exception:
                pass
        self.reload()
        QMessageBox.information(self, "انجام شد",
            "تنظیمات وارد شد (%s).\nبرنامه را یک بار ببندید و دوباره باز کنید.%s"
            % ("، ".join(written) or "بدون فایل پوشه‌ی کاری",
               "\n\nبکاپ خودکار روی این کامپیوتر روشن شد؛ روی کامپیوتر قبلی خاموشش کنید."
               if self.settings.auto_backup else ""))

    def current(self):
        i = self.list.currentRow()
        return self.settings.routers[i] if 0 <= i < len(self.settings.routers) else None

    def reload(self):
        status = st.load_status()
        row = max(0, self.list.currentRow())
        self.list.clear()
        for r in self.settings.routers:
            s = status.get(r["id"], {})
            mark = "✓" if s.get("ok") else ("✗" if s else "•")
            role = dict(ROLES).get(r.get("role"), "")
            text = "%s  %s   —   %s:%s   —   %s   —   آخرین بکاپ: %s" % (
                mark, r.get("name") or r["id"], r["host"], fa(r.get("port", 22)), role, ago(s.get("last_ok")))
            item = QListWidgetItem(text)
            if s and not s.get("ok"):
                item.setToolTip(s.get("error", ""))
            self.list.addItem(item)
        if self.settings.routers:
            self.list.setCurrentRow(min(row, len(self.settings.routers) - 1))
        self.show_backups()
        self.update_buttons()

    def update_buttons(self):
        has, sel = bool(self.settings.routers), self.current() is not None
        for b in (self.btn_edit, self.btn_del, self.btn_test, self.btn_one, self.btn_verify, self.btn_folder):
            b.setEnabled(sel and not self.busy)
        self.btn_all.setEnabled(has and not self.busy)
        self.btn_add.setEnabled(not self.busy)

    def show_backups(self):
        self.backups.clear()
        r = self.current()
        if not r:
            return
        for name in bk.LocalStore(self.settings.backup_dir()).list(r["id"]):
            m = bk.STAMP_RE.search(name)
            label = name
            if m:
                t = _dt.datetime.strptime(m.group(1), "%Y%m%d-%H%M%S")
                label = "%s   (%s)" % (fa(t.strftime("%Y-%m-%d %H:%M")), name)
            item = QListWidgetItem(label)
            item.setData(Qt.UserRole, name)
            self.backups.addItem(item)
        self.update_buttons()

    def set_busy(self, busy):
        self.busy = busy
        self.bar.setVisible(busy)
        self.bar.setRange(0, 0)
        self.update_buttons()

    def on_progress(self, done, total):
        if total:
            self.bar.setRange(0, total)
            self.bar.setValue(done)

    def fail(self, text):
        self.set_busy(False)
        self.log.appendPlainText("✗ " + text)
        QMessageBox.warning(self, "خطا", text)

    # ---------------------------------------------------------------- actions

    def add(self):
        d = RouterDialog(self, {"id": self.settings.new_router_id(),
                                "role": "secondary" if self.settings.routers else "main"})
        if d.exec():
            self.settings.routers.append(d.router)
            self.settings.save()
            self.reload()
            self.list.setCurrentRow(len(self.settings.routers) - 1)

    def edit(self):
        r = self.current()
        if not r:
            return
        d = RouterDialog(self, r)
        if d.exec():
            r.update(d.router)
            self.settings.save()
            self.reload()

    def delete(self):
        r = self.current()
        if not r:
            return
        if r.get("role") == "linux":
            return self.delete_linux(r)
        if QMessageBox.question(self, "تأیید", "روتر «%s» از لیست حذف شود؟\n(بکاپ‌هایش پاک نمی‌شوند)"
                                % (r.get("name") or r["host"])) == QMessageBox.Yes:
            self.settings.routers.remove(r)
            self.settings.save()
            self.reload()

    def delete_linux(self, r):
        """A Linux server leaves the apps first (signed config), then the bot's
        list, then this tool; the server itself is left as it is."""
        ws = pb.Workspace(self.settings.workspace)
        try:
            ws.check()
            new_cfg, listed = pv.remove_linux_server(ws.load_config(), r["host"])
        except (pb.ReleaseError, OSError, ValueError) as e:
            return self.fail(str(e))
        label = r.get("name") or r["host"]
        if QMessageBox.question(self, "حذف سرور لینوکس",
                ("سرور «%s»:\n" % label) +
                ("• از تنظیمات اپ برداشته می‌شود و تنظیمات امضا و منتشر می‌شود (گوشی‌ها با باز کردن برنامه دیگر "
                 "سراغش نمی‌روند)\n" if listed else "• در تنظیمات اپ نیست\n") +
                "• از لیست «آنلاین‌ها»ی بات برداشته می‌شود\n• از لیست این ابزار حذف می‌شود\n\n"
                "خود سرور دست نمی‌خورد. اگر تانل پشتیبان SSTP روی این سرور است، اول آن را «برداشتن» "
                "و بعد با سرور جدید «بررسی و راه‌اندازی» کنید.\nادامه؟") != QMessageBox.Yes:
            return
        others = [x for x in self.settings.routers if x is not r]
        ums = [x for x in others if x.get("role") in UM_ROLES]
        github = public = None
        if self.settings.token:
            github = pb.GitHubClient(self.settings.token, self.settings.repo)
            if self.settings.public_repo:
                public = pb.GitHubClient(self.settings.token, self.settings.public_repo)
        if listed:
            import json
            import shutil
            before = ws.path("config.before-%s.json" % bk.stamp())
            shutil.copy(ws.path("config.json"), before)
            with open(ws.path("config.json"), "w", encoding="utf-8") as f:
                json.dump(new_cfg, f, ensure_ascii=False, indent=2)

        def job(log, progress):
            cfg = None
            if listed:
                try:
                    cfg = pb.release_config_only(ws, send_router=True, github=github, public_github=public,
                                                 log=log, progress=progress)
                except Exception:
                    shutil.copy(before, ws.path("config.json"))   # not published: nothing changed
                    raise
            value = linux.bot_linux_status(others)
            for u in ums:
                try:
                    with router_connector(u)() as c:
                        if sv.set_bot_env(c, {"LINUX_STATUS": value}, log):
                            log("✓ بات دیگر سراغ این سرور نمی‌رود.")
                except Exception as e:   # noqa: BLE001
                    log("⚠ تنظیم بات روی %s نشد: %s" % (u["host"], str(e).splitlines()[0]))
            return cfg

        def done(cfg):
            self.set_busy(False)
            self.settings.routers.remove(r)
            self.settings.save()
            self.reload()
            QMessageBox.information(self, "انجام شد", "سرور «%s» حذف شد.%s" % (
                label, "\nتنظیمات جدید اپ: نسخه‌ی %s" % fa(cfg["version"]) if cfg else ""))
        self.set_busy(True)
        run_in_thread(self, job, done, self.fail, self.log.appendPlainText, self.on_progress)

    def test(self):
        r = self.current()
        if not r:
            return
        cfg = dict(r)

        def job(log, progress):
            if cfg.get("role") == "linux":
                with linux.LinuxHost(cfg["host"], cfg["port"], cfg["user"], cfg["password"],
                                     cfg.get("hostkey", "")) as c:
                    os_name = c.run(". /etc/os-release; echo $PRETTY_NAME").strip()
                    return c.seen_hostkey, os_name, c.run("hostname").strip()
            with SSHRouter(cfg["host"], cfg["port"], cfg["user"], cfg["password"], cfg.get("hostkey", "")) as c:
                res = c.run("/system resource print")
                ident = c.run("/system identity print")
                return c.seen_hostkey, "RouterOS " + bk.parse_version(res), ident.split(":", 1)[-1].strip()

        def done(out):
            key, ver, ident = out
            self.set_busy(False)
            new = not r.get("hostkey")
            if new:
                if QMessageBox.question(self, "کلید SSH روتر",
                        "اولین اتصال به این روتر.\nاثر انگشت کلید SSH:\n%s\n\n"
                        "اگر مطمئن هستید این همان روتر شماست، تأیید کنید." % key) != QMessageBox.Yes:
                    return
                r["hostkey"] = key
                self.settings.save()
            self.log.appendPlainText("✓ %s: %s (%s)" % (r.get("name") or r["host"], ver, ident))
            QMessageBox.information(self, "انجام شد", "اتصال برقرار است.\n%s — %s" % (ver, ident))

        self.log.clear()
        self.log.appendPlainText("اتصال به %s:%s…" % (r["host"], r["port"]))
        self.set_busy(True)
        run_in_thread(self, job, done, self.fail, self.log.appendPlainText, self.on_progress)

    def backup(self, only_selected):
        if not self.settings.backup_password:
            return self.fail("اول رمز بکاپ را در ⚙ تنظیمات بگذارید.")
        only = None
        if only_selected:
            r = self.current()
            if not r:
                return
            only = {r["id"]}
        settings = self.settings

        def job(log, progress):
            return bk.backup_all(settings, log, progress, only=only)

        def done(results):
            self.set_busy(False)
            self.reload()
            self.main.check_backups()
            bad = [r for r in results.values() if not r["ok"]]
            warns = sum(len(r.get("warnings", [])) for r in results.values())
            no_gh = [r for r in results.values() if r["ok"] and not r.get("github")]
            if bad:
                QMessageBox.warning(self, "خطا", "\n\n".join(r["error"] for r in bad))
            else:
                msg = "بکاپ کامل شد."
                if warns:
                    msg += "\n%s هشدار (در گزارش پایین)." % fa(warns)
                if no_gh:
                    msg += "\nبه GitHub فرستاده نشد (توکن یا مخزن بکاپ تنظیم نیست)."
                QMessageBox.information(self, "انجام شد", msg)

        self.log.clear()
        self.set_busy(True)
        run_in_thread(self, job, done, self.fail, self.log.appendPlainText, self.on_progress)

    def open_folder(self):
        r = self.current()
        if not r:
            return
        d = bk.LocalStore(self.settings.backup_dir()).dir(r["id"])
        os.makedirs(d, exist_ok=True)
        if sys.platform == "win32":
            os.startfile(d)
        else:
            subprocess.Popen(["xdg-open", d])

    def verify(self):
        item, r = self.backups.currentItem(), self.current()
        if not item or not r:
            return self.fail("یک بکاپ را از لیست انتخاب کنید.")
        path = os.path.join(bk.LocalStore(self.settings.backup_dir()).dir(r["id"]), item.data(Qt.UserRole))
        password = self.settings.backup_password

        def job(log, progress):
            return bk.open_backup(path, password)

        def done(res):
            m, parts = res
            self.set_busy(False)
            files = [p for p in parts if p.startswith("files/")]
            lines = ["✓ بکاپ سالم است و با رمز فعلی باز می‌شود.",
                     "روتر: %s (%s) — RouterOS %s" % (m.get("router_name", ""), m.get("host", ""), m.get("routeros", "")),
                     "زمان: %s" % fa(m.get("created", "")[:16].replace("T", " ")),
                     "تنظیمات کامل: %s" % ("✓" if "export.rsc" in parts else "✗"),
                     "یوزر منیجر: %s" % ("✓" if any(p.startswith("um/") for p in parts) else "—"),
                     "گواهی‌ها: %s" % fa(len(m.get("certificates", []))),
                     "فایل‌ها: %s" % fa(len(files)),
                     "بکاپ باینری: %s" % ("✓" if "system.backup" in parts else "—")]
            if m.get("warnings"):
                lines.append("هشدارها:\n  " + "\n  ".join(m["warnings"]))
            self.log.setPlainText("\n".join(lines))

        self.log.clear()
        self.set_busy(True)
        run_in_thread(self, job, done, self.fail, self.log.appendPlainText, self.on_progress)
