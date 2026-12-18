"""The release tool's router pages: the base page and «سرویس‌ها»."""

import re
import os
import sys
import time

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication, QComboBox, QFileDialog, QHBoxLayout, QLabel, QMessageBox,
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
from gui_base import UM_ROLES, card, fa, human_size, linux_connector, router_connector, router_label, run_in_thread  # noqa: E402
from gui_dialogs import BotSettingsDialog  # noqa: E402




class RouterPage(QWidget):
    """Base of the pages that work on one router: log, progress, busy state."""

    def __init__(self, main):
        super().__init__()
        self.main = main
        self.busy = False
        self.buttons = []
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setMaximumHeight(8)
        self.bar.hide()
        self.log = QPlainTextEdit()
        self.log.setObjectName("Log")
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(140)

    @property
    def settings(self):
        return self.main.settings

    def button(self, text, slot, primary=False):
        b = QPushButton(text)
        if primary:
            b.setObjectName("Primary")
        b.setCursor(Qt.PointingHandCursor)
        b.clicked.connect(slot)
        self.buttons.append(b)
        return b

    def router_combo(self, roles=None):
        c = QComboBox()
        c.setLayoutDirection(Qt.LeftToRight)
        c.roles = roles
        return c

    def fill_routers(self, combo):
        cur = combo.currentData()
        combo.clear()
        for r in self.settings.routers:
            if combo.roles is None or r.get("role") in combo.roles:
                combo.addItem(router_label(r), r["id"])
        i = combo.findData(cur)
        if i >= 0:
            combo.setCurrentIndex(i)

    def chosen(self, combo):
        return self.settings.router(combo.currentData()) if combo.currentData() else None

    def set_busy(self, busy):
        self.busy = busy
        self.bar.setVisible(busy)
        self.bar.setRange(0, 0)
        for b in self.buttons:
            b.setEnabled(not busy and getattr(b, "allowed", True))

    def on_progress(self, done, total):
        if total:
            self.bar.setRange(0, total)
            self.bar.setValue(done)

    def fail(self, text):
        self.set_busy(False)
        self.log.appendPlainText("✗ " + text)
        QMessageBox.warning(self, "خطا", text)

    def run(self, job, done, clear=True):
        if clear:
            self.log.clear()
        self.set_busy(True)

        def finished(res):
            self.set_busy(False)
            done(res)
        run_in_thread(self, job, finished, self.fail, self.log.appendPlainText, self.on_progress)


class ServicesPage(RouterPage):
    def __init__(self, main):
        super().__init__(main)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)

        row = QHBoxLayout()
        row.addWidget(QLabel("روتر اصلی:"))
        self.combo = self.router_combo(("main",))
        row.addWidget(self.combo, 1)
        lay.addLayout(row)

        c1, l1 = card("سرویس وضعیت (umstatus)")
        hint = QLabel("نسخه‌ی همراه این برنامه و کلید عمومی امضا را روی روتر می‌گذارد و سرویس را دوباره راه می‌اندازد.")
        hint.setObjectName("Hint")
        hint.setWordWrap(True)
        l1.addWidget(hint)
        l1.addWidget(self.button("به‌روزرسانی umstatus", self.update_umstatus))
        lay.addWidget(c1)

        c2, l2 = card("بات تلگرام")
        self.bot_state = QLabel("")
        l2.addWidget(self.bot_state)
        r1 = QHBoxLayout()
        r1.addWidget(self.button("وضعیت و گزارش", self.bot_refresh))
        r1.addWidget(self.button("راه‌اندازی دوباره", self.bot_restart))
        r1.addWidget(self.button("تنظیمات بات", self.bot_settings))
        r1.addWidget(self.button("به‌روزرسانی کد از GitHub", self.bot_update))
        l2.addLayout(r1)
        l2.addWidget(self.button("نصب بات روی روتر / انتقال از سرور ویندوز", self.bot_install, primary=True))
        lay.addWidget(c2)

        c6, l6 = card("سرورهای لینوکس (pv-agent)")
        hint6 = QLabel("pv-agent: فقط کد عوض می‌شود؛ یوزرها و تنظیمات دست نمی‌خورند. Xray: سرورها یکی‌یکی؛ "
                       "یوزرهای پروتکل‌های Xray چند ثانیه قطع و خودکار وصل می‌شوند.")
        hint6.setObjectName("Hint")
        hint6.setWordWrap(True)
        l6.addWidget(hint6)
        r6 = QHBoxLayout()
        r6.addWidget(self.button("به‌روزرسانی pv-agent همه‌ی سرورها", self.update_agents))
        r6.addWidget(self.button("به‌روزرسانی Xray همه‌ی سرورها", self.update_xrays))
        l6.addLayout(r6)
        l6.addWidget(self.button("تنظیمات تازه‌ی Xray روی سرورها و انتشار برای اپ", self.refresh_servers))
        l6.addWidget(self.button("🔍 عیب‌یابی یک کاربر (از دید سرور)", self.user_check))
        r7 = QHBoxLayout()
        r7.addWidget(self.button("🔧 حالت تعمیر: فقط تسترها روی لینوکس", lambda: self.maintenance(True)))
        r7.addWidget(self.button("✅ پایان تعمیر: همه به لینوکس", lambda: self.maintenance(False)))
        l6.addLayout(r7)
        r8 = QHBoxLayout()
        r8.addWidget(self.button("🧪 پروتکل‌های آزمایشی + خروجی برای اپ تست", lambda: self.lab(True)))
        r8.addWidget(self.button("حذف پروتکل‌های آزمایشی", lambda: self.lab(False)))
        l6.addLayout(r8)
        l6.addWidget(self.button("📈 سرعت و بار خود سرور", self.server_speed))
        l6.addWidget(self.button("🌐 IPهای اضافه‌ی یک سرور لینوکس", self.extra_ips))
        lay.addWidget(c6)

        c4, l4 = card("یوزر منیجر دوم (پشتیبان)")
        r4 = QHBoxLayout()
        r4.addWidget(QLabel("روتر دوم:"))
        self.um2_combo = self.router_combo(("um2",))
        r4.addWidget(self.um2_combo, 1)
        l4.addLayout(r4)
        hint4 = QLabel("دیتابیس یوزر منیجر روتر اصلی هر ۵ دقیقه روی این روتر کپی می‌شود (یوزرها، شارژها، حجم مصرفی). "
                       "اگر پکیج user-manager رویش نیست نصب می‌شود (یک ریستارت). نقش «یوزر منیجر دوم» را در تب "
                       "«سرورها و بکاپ» برایش انتخاب کنید.")
        hint4.setObjectName("Hint")
        hint4.setWordWrap(True)
        l4.addWidget(hint4)
        l4.addWidget(self.button("راه‌اندازی / تازه کردن همگام‌سازی", self.setup_um2))
        lay.addWidget(c4)

        c5, l5 = card("تانل پشتیبان SSTP (AmneziaWG)")
        r5 = QHBoxLayout()
        r5.addWidget(QLabel("سرور لینوکس:"))
        self.bt_combo = self.router_combo(("linux",))
        r5.addWidget(self.bt_combo, 1)
        l5.addLayout(r5)
        hint5 = QLabel("ترافیک کاربران SSTP مثل الان از تانل GRE می‌رود؛ اگر GRE قطع شد خودکار از AmneziaWG به این "
                       "سرور لینوکس می‌رود و با برگشتن GRE، برمی‌گردد. چیزی از تنظیمات فعلی پاک نمی‌شود؛ قبل از "
                       "اعمال، تغییرات نشان داده می‌شود.")
        hint5.setObjectName("Hint")
        hint5.setWordWrap(True)
        l5.addWidget(hint5)
        self.bt_state = QLabel("")
        self.bt_state.setWordWrap(True)
        l5.addWidget(self.bt_state)
        r5b = QHBoxLayout()
        r5b.addWidget(self.button("بررسی و راه‌اندازی", self.backup_setup, primary=True))
        r5b.addWidget(self.button("وضعیت", self.backup_status))
        r5b.addWidget(self.button("برداشتن", self.backup_remove))
        l5.addLayout(r5b)
        lay.addWidget(c5)

        c3, l3 = card("گزارش")
        l3.addWidget(self.bar)
        l3.addWidget(self.log)
        lay.addWidget(c3, 1)
        self.reload()

    def reload(self):
        self.fill_routers(self.combo)
        self.fill_routers(self.um2_combo)
        self.fill_routers(self.bt_combo)

    def backup_setup(self):
        import backuptunnel as bt
        r = self.target()
        if not r:
            return
        tgt = self.chosen(self.bt_combo)
        if not tgt:
            return self.fail("در تب «سرورها و بکاپ» سرور لینوکس را تعریف و از تب «سرور جدید» نصب کنید.")
        params = st.decrypt_blob(tgt.get("params")) or {}
        if not (params.get("awg") or {}).get("priv"):
            return self.fail("روی این سرور لینوکس AmneziaWG نصب نشده است (از تب «سرور جدید» نصبش کنید).")

        def look(log, progress):
            with router_connector(r)() as c:
                return bt.inspect(c)

        def confirm(plan):
            if not plan.ok:
                return self.fail("راه‌اندازی خودکار ممکن نیست:\n" + "\n".join(plan.problems))
            if QMessageBox.question(self, "تانل پشتیبان", bt.describe(plan, tgt["host"]) + "\n\nادامه؟") \
                    != QMessageBox.Yes:
                return

            def job(log, progress):
                with router_connector(r)() as c:
                    return bt.setup(c, linux_connector(tgt), params, tgt["host"], log=log)

            def done(p):
                tgt["params"] = st.encrypt_blob(p)
                self.settings.save()
                QMessageBox.information(self, "انجام شد", "تانل پشتیبان آماده است. «وضعیت» را بزنید تا اتصال "
                                        "به سرور لینوکس (handshake) را ببینید.")
                self.backup_status()
            self.run(job, done, clear=False)
        self.run(look, confirm)

    def backup_status(self):
        import backuptunnel as bt
        r = self.target()
        if not r:
            return
        tgt = self.chosen(self.bt_combo)

        def job(log, progress):
            with router_connector(r)() as c:
                s = bt.status(c)
            if s.get("installed") and tgt:
                params = st.decrypt_blob(tgt.get("params")) or {}
                static = (params.get("awg") or {}).get("static") or {}
                if static:
                    with linux_connector(tgt)() as h:
                        s["linux"] = linux.static_peer_status(h, next(iter(static)))
                        s["icmp"] = linux.icmp_status(h)
            return s

        def done(s):
            if not s.get("installed"):
                self.bt_state.setText("تانل پشتیبان راه‌اندازی نشده است.")
                return
            lines = []
            hs = s.get("handshake")
            lines.append("اتصال به سرور لینوکس: %s" % ("✓ آخرین handshake %s پیش" % hs if hs else "✗ هنوز وصل نشده"))
            lines.append("حجم از تانل پشتیبان: دریافت %s، ارسال %s" % (human_size(s.get("rx", 0)),
                                                                  human_size(s.get("tx", 0))))
            for table, via in sorted((s.get("using") or {}).items()):
                if table != "main":
                    lines.append("جدول %s الان از: %s" % (table, "AmneziaWG (پشتیبان)" if via == "AmneziaWG"
                                                           else "GRE (%s)" % via))
            lines.append("کانتینر رله: %s" % s.get("relay"))
            lx = s.get("linux")
            if lx:
                lines.append("سرور لینوکس از روتر: %s، دریافت %s، ارسال %s" % (
                    "✓ handshake %d ثانیه پیش" % lx[0] if lx[0] is not None else "✗ handshake نشده",
                    human_size(lx[1]), human_size(lx[2])))
            for l in s.get("diag") or []:
                lines.append("بررسی: " + l)
            for l in s.get("log") or []:
                lines.append("رله: " + l)
            lines.append("راه رله به سرور لینوکس: %s" % ("پینگ (ICMP) — UDP بسته است" if s.get("carrier") == "ICMP"
                                                          else "UDP (عادی)"))
            if s.get("icmp"):
                lines.append("پشتیبان پینگ روی لینوکس (pv-icmp): %s" % ("✓ فعال" if s["icmp"] == "active" else
                                                                      "نصب نشده — «بررسی و راه‌اندازی» را دوباره بزنید"
                                                                      if s["icmp"] in ("none", "inactive") else s["icmp"]))
            self.bt_state.setText("\n".join(lines))
        self.run(job, done)

    def backup_remove(self):
        import backuptunnel as bt
        r = self.target()
        if not r:
            return
        if QMessageBox.question(self, "برداشتن تانل پشتیبان",
                                "همه‌ی چیزهایی که تانل پشتیبان ساخته از روتر برداشته می‌شود و تنظیمات GRE مثل "
                                "قبل می‌شود. ادامه؟") != QMessageBox.Yes:
            return

        def job(log, progress):
            with router_connector(r)() as c:
                bt.remove(c, log)
        self.run(job, lambda _: self.bt_state.setText("تانل پشتیبان برداشته شد."))

    def setup_um2(self):
        import um2
        main = self.target()
        if not main:
            return
        sec = self.chosen(self.um2_combo)
        if not sec:
            return self.fail("در تب «سرورها و بکاپ» روتر دوم را با نقش «یوزر منیجر دوم» تعریف کنید.")
        if QMessageBox.question(self, "یوزر منیجر دوم",
                "دیتابیس یوزر منیجر %s هر ۵ دقیقه روی %s کپی می‌شود و هرچه روی %s هست جایگزین می‌شود.\n"
                "اگر پکیج user-manager روی آن نیست، نصب می‌شود و روتر یک بار ری‌استارت می‌شود.\nادامه؟"
                % (main["host"], sec["host"], sec["host"])) != QMessageBox.Yes:
            return

        def job(log, progress):
            return um2.setup_um2(router_connector(main), router_connector(sec), main["host"], log=log)

        def done(res):
            QMessageBox.information(self, "انجام شد",
                "یوزر منیجر دوم همگام شد (%d یوزر).\n\nحالا سرور لینوکس را یک بار دیگر از تب «سرور جدید» اجرا "
                "کنید تا اگر روتر اصلی جواب نداد، سراغ این یکی برود." % res["users"])
        self.run(job, done)

    def target(self):
        r = self.chosen(self.combo)
        if not r:
            self.fail("اول در تب «سرورها و بکاپ» روتر اصلی را تعریف کنید.")
        return r

    def update_umstatus(self):
        r = self.target()
        if not r:
            return
        key = None
        try:
            with open(pb.Workspace(self.settings.workspace).path("config_key.public.txt"), "rb") as f:
                key = f.read()
        except OSError:
            pass

        def job(log, progress):
            with router_connector(r)() as c:
                sv.update_umstatus(c, key, log)
        self.run(job, lambda _: QMessageBox.information(self, "انجام شد", "umstatus به‌روز شد."))

    def update_agents(self):
        servers = [r for r in self.settings.routers if r.get("role") == "linux"]
        if not servers:
            return QMessageBox.warning(self, "خطا", "سرور لینوکسی تعریف نشده است.")

        def job(log, progress):
            bad = []
            for r in servers:
                log("— %s" % r["host"])
                try:
                    with linux_connector(r)() as h:
                        linux.update_agent(h, log)
                except Exception as e:   # noqa: BLE001 - the others still get it
                    log("✗ %s" % e)
                    bad.append(r["host"])
            return bad

        def done(bad):
            if bad:
                QMessageBox.warning(self, "ناقص", "این سرورها به‌روز نشدند: %s" % "، ".join(bad))
            else:
                QMessageBox.information(self, "انجام شد", "pv-agent همه‌ی سرورها به‌روز شد.")
        self.run(job, done)

    def server_speed(self):
        servers = [r for r in self.settings.routers if r.get("role") == "linux"]
        if not servers:
            return QMessageBox.warning(self, "خطا", "سرور لینوکسی تعریف نشده است.")

        def job(log, progress):
            for r in servers:
                log("— %s" % (r.get("name") or r["host"]))
                try:
                    with linux_connector(r)() as h:
                        linux.server_speed(h, log)
                except Exception as e:   # noqa: BLE001
                    log("✗ %s" % e)
        self.run(job, lambda _: None)

    def lab(self, install):
        """xray-lab (every protocol worth trying) on the Linux servers, and the
        export for the test app (copied, and saved in the workspace)."""
        import lab
        servers = [r for r in self.settings.routers if r.get("role") == "linux" and r.get("params")]
        if not servers:
            return QMessageBox.warning(self, "خطا", "سرور لینوکسی (با تنظیمات ذخیره‌شده) تعریف نشده است.")
        if len(servers) > 1:
            from PySide6.QtWidgets import QInputDialog
            labels = ["همه‌ی سرورها"] + [r.get("name") or r["host"] for r in servers]
            pick, ok = QInputDialog.getItem(self, "پروتکل‌های آزمایشی", "کدام سرور لینوکس؟", labels, 0, False)
            if not ok:
                return
            if pick != labels[0]:
                servers = [servers[labels.index(pick) - 1]]
        if install and QMessageBox.question(
                self, "پروتکل‌های آزمایشی",
                "روی %d سرور یک Xray جدا (xray-lab) با حدود ۲۰ پروتکل آزمایشی و یک حساب تست نصب می‌شود؛ "
                "Xray اصلی، pv-agent و کاربرها دست نمی‌خورند.\nبعد خروجی برای «اپ تست» کپی می‌شود.\nادامه؟"
                % len(servers)) != QMessageBox.Yes:
            return
        published = {}
        try:
            for e in pb.Workspace(self.settings.workspace).load_config().get("linux_servers", []):
                published[e.get("host")] = e
        except Exception:   # noqa: BLE001 - then the entries are built from the params
            pass

        def job(log, progress):
            items, saved = [], {}
            for r in servers:
                log("— %s" % (r.get("name") or r["host"]))
                p = st.decrypt_blob(r.get("params")) or {}
                try:
                    with linux_connector(r)() as h:
                        if not install:
                            lab.remove_lab(h, log)
                            continue
                        p, outs = lab.setup_lab(h, p, r["host"], log)
                    saved[r["id"]] = p
                    name = re.sub(r"[^A-Za-z0-9_-]", "-", r.get("name") or r["id"])
                    entry = published.get(r["host"]) or linux.server_entry(name, r["host"], p)
                    items.append({"name": entry.get("name", name), "server": entry, "lab": outs})
                except Exception as e:   # noqa: BLE001 - the others still go on
                    log("✗ %s" % e)
            return items, saved

        def done(res):
            items, saved = res
            for r in self.settings.routers:
                if r.get("id") in saved:
                    r["params"] = st.encrypt_blob(saved[r["id"]])
            self.settings.save()
            if not install:
                return QMessageBox.information(self, "انجام شد", "پروتکل‌های آزمایشی برداشته شدند.")
            if not items:
                return QMessageBox.warning(self, "خطا", "روی هیچ سروری نصب نشد؛ گزارش پایین صفحه را ببینید.")
            text = lab.export(items)
            QApplication.clipboard().setText(text)
            path = pb.Workspace(self.settings.workspace).path("test-app-servers.json")
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
            except OSError:
                path = "(ذخیره نشد)"
            QMessageBox.information(self, "آماده", "خروجی %d سرور کپی شد و در این فایل هم هست:\n%s\n\n"
                                    "آن را (مثلاً در «پیام‌های ذخیره‌شده»ی تلگرام) برای گوشی بفرستید؛ در «اپ تست» "
                                    "متن را کپی و «چسباندن سرورها» را بزنید، یا از تلگرام با «اشتراک» به اپ تست بفرستید."
                                    % (len(items), path))
        self.run(job, done)

    def maintenance(self, on):
        """«فقط تسترها»: everyone but the testers off the Linux servers (to SSTP)."""
        servers = [r for r in self.settings.routers if r.get("role") == "linux"]
        if not servers:
            return QMessageBox.warning(self, "خطا", "سرور لینوکسی تعریف نشده است.")
        testers = list(self.settings.testers)
        if on and not testers:
            return QMessageBox.warning(self, "خطا", "یوزرهای تست را در تنظیمات (⚙) وارد کنید.")
        if len(servers) > 1:
            from PySide6.QtWidgets import QInputDialog
            labels = ["همه‌ی سرورها"] + [r.get("name") or r["host"] for r in servers]
            pick, ok = QInputDialog.getItem(self, "حالت تعمیر" if on else "پایان تعمیر", "کدام سرور لینوکس؟",
                                            labels, 0, False)
            if not ok:
                return
            if pick != labels[0]:
                servers = [servers[labels.index(pick) - 1]]
        if on:
            text = ("روی %d سرور لینوکس فقط این یوزرها پذیرفته می‌شوند: %s\n\n"
                    "بقیه‌ی کاربرها تا حدود ۲ دقیقه خودکار روی SSTP میکروتیک می‌روند (یک قطعی کوتاه). "
                    "به CPU روتر اصلی دقت کنید.\nادامه؟" % (len(servers), "، ".join(testers)))
        else:
            text = ("همه‌ی کاربرها دوباره روی %d سرور لینوکس پذیرفته می‌شوند.\n"
                    "کسانی که روی SSTP رفته‌اند، با نسخه‌ی جدید اپ ظرف چند دقیقه خودکار برمی‌گردند؛ "
                    "نسخه‌های قدیمی با قطع و وصل بعدی.\nادامه؟" % len(servers))
        if QMessageBox.question(self, "حالت تعمیر", text) != QMessageBox.Yes:
            return

        def job(log, progress):
            bad = []
            for r in servers:
                log("— %s" % (r.get("name") or r["host"]))
                try:
                    with linux_connector(r)() as h:
                        linux.set_maintenance(h, testers if on else None, log)
                except Exception as e:   # noqa: BLE001 - the others still get it
                    log("✗ %s" % e)
                    bad.append(r["host"])
            return bad

        def done(bad):
            if bad:
                QMessageBox.warning(self, "ناقص", "روی این سرورها انجام نشد: %s" % "، ".join(bad))
            else:
                QMessageBox.information(self, "انجام شد", "حالت تعمیر روشن شد." if on else "حالت تعمیر خاموش شد.")
        self.run(job, done)

    def user_check(self):
        from PySide6.QtWidgets import QInputDialog
        servers = [r for r in self.settings.routers if r.get("role") == "linux"]
        if not servers:
            return QMessageBox.warning(self, "خطا", "سرور لینوکسی تعریف نشده است.")
        user, ok = QInputDialog.getText(self, "عیب‌یابی یک کاربر", "نام کاربری:")
        if not ok or not user.strip():
            return
        ip, ok = QInputDialog.getText(self, "عیب‌یابی یک کاربر",
                                      "IP گوشی او (اختیاری، از بخش ① صفحه‌ی تست):")
        if not ok:
            return
        QMessageBox.information(self, "عیب‌یابی یک کاربر",
                                "بعد از «OK»، ۲۵ ثانیه وقت دارید: روی گوشی آن کاربر VPN را قطع و دوباره وصل کنید.")

        def job(log, progress):
            for r in servers:
                log("— %s" % (r.get("name") or r["host"]))
                p = st.decrypt_blob(r.get("params")) or {}
                try:
                    with linux_connector(r)() as h:
                        for line in linux.user_check(h, p, user, ip, log=log):
                            log(line)
                except Exception as e:   # noqa: BLE001
                    log("✗ %s" % e)
        self.run(job, lambda _: None)

    def refresh_servers(self):
        servers = [r for r in self.settings.routers if r.get("role") == "linux" and r.get("params")]
        if not servers:
            return QMessageBox.warning(self, "خطا", "سرور لینوکسی (با تنظیمات ذخیره‌شده) تعریف نشده است.")
        ws = pb.Workspace(self.settings.workspace)
        try:
            ws.check()
            ws.load_config()
        except (pb.ReleaseError, OSError, ValueError) as e:
            return QMessageBox.warning(self, "خطا", str(e))
        if QMessageBox.question(self, "تنظیمات تازه‌ی Xray", "تنظیمات تازه‌ی Xray (از جمله مبهم‌سازی Salamander برای Hysteria2) روی %d سرور لینوکس اعمال و تنظیمات اپ دوباره منتشر می‌شود. کاربران پروتکل‌های Xray هر سرور چند ثانیه قطع و خودکار وصل می‌شوند؛ Hysteria2 در نسخه‌های قدیمی اپ دیگر کار نمی‌کند (در ایران هم کار نمی‌کرد). ادامه؟" % len(servers)) != QMessageBox.Yes:
            return
        github = public = None
        if self.settings.token:
            github = pb.GitHubClient(self.settings.token, self.settings.repo)
            if self.settings.public_repo:
                public = pb.GitHubClient(self.settings.token, self.settings.public_repo)

        ums = [u for u in self.settings.routers if u.get("role") in UM_ROLES]
        ums.sort(key=lambda u: u.get("role") != "main")

        def job(log, progress):
            import json
            import shutil
            new_cfg = ws.load_config()
            # full entries (with the protocols turned off for the apps too)
            entries = {e.get("host"): e for e in new_cfg.get("linux_servers", [])}
            entries.update({e.get("host"): e for e in new_cfg.get("linux_servers_all", []) if e.get("host") in entries})
            done = {}
            for r in servers:
                log("— %s" % r["host"])
                p = st.decrypt_blob(r.get("params")) or {}
                with linux_connector(r)() as h:
                    try:
                        name = re.sub(r"[^A-Za-z0-9_-]", "-", r.get("name") or r["id"])
                        linux.fix_agent_access(h, [(router_connector(u), u["host"]) for u in ums], name,
                                               r["host"], p, log)
                    except Exception as e:   # noqa: BLE001 - the rest of the refresh still runs
                        log("⚠ دسترسی جداگانه به یوزر منیجر ثبت نشد: %s" % str(e)[-300:])
                    p = linux.refresh_xray_config(h, p, log)
                    time.sleep(5)   # pv-agent's first round after the restart
                    try:
                        log("گزارش سلامت %s:" % (r.get("name") or r["host"]))
                        linux.server_health(h, log)
                    except Exception as e:   # noqa: BLE001 - only a report
                        log("⚠ گزارش سلامت گرفته نشد: %s" % str(e)[-200:])
                done[r["id"]] = p
                if r["host"] in entries:
                    main = linux.refreshed_entry(entries[r["host"]], p)
                    new_cfg = pv.add_linux_server(new_cfg, main)
                    # the extra addresses: old entries out, the current ones in
                    new_cfg["linux_servers"] = [e for e in new_cfg["linux_servers"]
                                                if e.get("extra_of") != main["name"]]
                    awg = any(x.get("type") == "amneziawg" for x in main["protocols"])
                    for e in linux.extra_entries(main["name"], p, awg):
                        new_cfg = pv.add_linux_server(new_cfg, e)
                        log("  + IP اضافه %s (%s)" % (e["host"], e["name"]))
                else:
                    log("⚠ %s در تنظیمات اپ نیست؛ فقط خود سرور به‌روز شد." % r["host"])
            before = ws.path("config.before-%s.json" % bk.stamp())
            shutil.copy(ws.path("config.json"), before)
            with open(ws.path("config.json"), "w", encoding="utf-8") as f:
                json.dump(new_cfg, f, ensure_ascii=False, indent=2)
            try:
                cfg = pb.release_config_only(ws, send_router=True, github=github, public_github=public,
                                             log=log, progress=progress)
            except Exception:
                shutil.copy(before, ws.path("config.json"))
                raise
            return done, cfg

        def done(res):
            done_, cfg = res
            for r in servers:
                if r["id"] in done_:
                    r["params"] = st.encrypt_blob(done_[r["id"]])
            self.settings.save()
            QMessageBox.information(self, "انجام شد",
                                    "سرورها به‌روز شدند و تنظیمات اپ (نسخه‌ی %s) منتشر شد." % fa(cfg["version"]))
        self.run(job, done)

    def extra_ips(self):
        """Extra addresses of a Linux server (from the provider): each one is
        published as one more server for the apps, with its own Reality name."""
        import ipaddress
        from PySide6.QtWidgets import QInputDialog
        servers = [r for r in self.settings.routers if r.get("role") == "linux"]
        if not servers:
            return QMessageBox.warning(self, "خطا", "سرور لینوکسی تعریف نشده است.")
        r = servers[0]
        if len(servers) > 1:
            labels = [x.get("name") or x["host"] for x in servers]
            pick, ok = QInputDialog.getItem(self, "IPهای اضافه", "کدام سرور لینوکس؟", labels, 0, False)
            if not ok:
                return
            r = servers[labels.index(pick)]
        p = st.decrypt_blob(r.get("params")) or {}
        text, ok = QInputDialog.getText(
            self, "IPهای اضافه",
            "IPهای اضافه‌ی %s (با فاصله یا ویرگول جدا کنید؛ خالی = هیچ):\n"
            "اول IP را در تنظیمات شبکه‌ی خود سرور اضافه کنید (طبق راهنمای دیتاسنتر)." % (r.get("name") or r["host"]),
            text=" ".join(p.get("extra_ips") or []))
        if not ok:
            return
        ips = []
        for part in text.replace("،", " ").replace(",", " ").split():
            try:
                ip = str(ipaddress.IPv4Address(part))
            except ValueError:
                return QMessageBox.warning(self, "خطا", "«%s» آدرس IPv4 درست نیست." % part)
            if ip != r["host"] and ip not in ips:
                ips.append(ip)
        p["extra_ips"] = ips
        r["params"] = st.encrypt_blob(p)
        self.settings.save()
        QMessageBox.information(self, "ذخیره شد",
                                "%d IP اضافه ذخیره شد. برای اعمال روی سرور و انتشار برای اپ، دکمه‌ی "
                                "«تنظیمات تازه‌ی Xray روی سرورها و انتشار برای اپ» را بزنید." % len(ips))

    def update_xrays(self):
        servers = [r for r in self.settings.routers if r.get("role") == "linux"]
        if not servers:
            return QMessageBox.warning(self, "خطا", "سرور لینوکسی تعریف نشده است.")
        if QMessageBox.question(self, "به‌روزرسانی Xray",
                                "آخرین نسخه‌ی Xray روی %d سرور، یکی‌یکی نصب می‌شود. یوزرهای "
                                "Reality/XHTTP/Hysteria2/Shadowsocks/CDN هر سرور چند ثانیه قطع و خودکار وصل "
                                "می‌شوند (SSTP و AmneziaWG نه). اگر نسخه‌ی جدید تنظیمات را قبول نکند، نسخه‌ی قبلی "
                                "می‌ماند. بهتر است ساعت کم‌ترافیک باشد. ادامه؟" % len(servers)) != QMessageBox.Yes:
            return

        def job(log, progress):
            done = []
            for r in servers:
                log("— %s" % r["host"])
                try:
                    with linux_connector(r)() as h:
                        old, new = linux.update_xray(h, log)
                    done.append("%s: %s" % (r["host"], new if old == new else "%s → %s" % (old, new)))
                except Exception as e:   # noqa: BLE001 - the others still get it
                    log("✗ %s" % e)
                    done.append("%s: ✗ نشد" % r["host"])
            return done
        self.run(job, lambda done: QMessageBox.information(self, "Xray", "\n".join(done)))

    def bot_refresh(self):
        r = self.target()
        if not r:
            return

        def job(log, progress):
            with router_connector(r)() as c:
                return sv.bot_status(c)

        def done(res):
            st_, lines = res
            names = {"running": "در حال اجرا ✓", "stopped": "متوقف", "none": "نصب نشده"}
            self.bot_state.setText("وضعیت بات: " + names.get(st_, st_))
            self.log.setPlainText("\n".join(lines) or "(گزارشی نیست)")
        self.run(job, done)

    def bot_restart(self):
        r = self.target()
        if not r:
            return

        def job(log, progress):
            with router_connector(r)() as c:
                sv.restart(c, sv.UMBOT, log)
        self.run(job, lambda _: self.bot_refresh())

    def bot_settings(self):
        r = self.target()
        if not r:
            return

        def job(log, progress):
            with router_connector(r)() as c:
                return sv.bot_values(c)

        def got(values):
            d = BotSettingsDialog(self, values)
            if not d.exec():
                return

            def save(log, progress):
                with router_connector(r)() as c:
                    port = sv.ensure_rest(c, log)
                    env = sv.parse_env(sv.file_text(c, "umbot/.env") or "")
                    c.put("umbot/.env", sv.render_env(d.values, port, env.get("MT_PASSWORD", "")))
                    sv.restart(c, sv.UMBOT, log)
            self.run(save, lambda _: QMessageBox.information(self, "انجام شد", "تنظیمات بات ذخیره شد."), clear=False)
        self.run(job, got)

    def bot_update(self):
        r = self.target()
        if not r:
            return
        token = self.settings.token
        linux_status = linux.bot_linux_status(self.settings.routers)

        def job(log, progress):
            log("دریافت کد بات از GitHub…")
            code = sv.download_bot_code(token)
            with router_connector(r)() as c:
                sv.install_bot(c, code, {"LINUX_STATUS": linux_status}, log=log)
        self.run(job, lambda _: QMessageBox.information(self, "انجام شد", "کد بات به‌روز شد."))

    def bot_install(self):
        r = self.target()
        if not r:
            return
        env_path, _ = QFileDialog.getOpenFileName(
            self, "فایل .env بات (از سرور ویندوز، C:\\umbot\\.env) — اگر ندارید انصراف بزنید", "", "*")
        values = sv.parse_env(open(env_path, encoding="utf-8-sig").read()) if env_path else {}
        d = BotSettingsDialog(self, values, "تنظیمات بات روی روتر")
        if not d.exec():
            return
        db = None
        db_path, _ = QFileDialog.getOpenFileName(
            self, "دیتابیس بات umbot.sqlite3 (کنار آن umbot.sqlite3-wal و -shm هم باشد) — برای بات تازه انصراف بزنید",
            "", "SQLite (*.sqlite3 *.db);;*")
        if db_path:
            with open(db_path, "rb") as f:
                if not f.read(16).startswith(b"SQLite format 3"):
                    return self.fail("این فایل دیتابیس SQLite نیست.")
            try:
                db, resellers = sv.merged_sqlite(db_path)
            except pb.ReleaseError as e:
                return self.fail(str(e))
            if QMessageBox.question(self, "دیتابیس بات",
                    "در این دیتابیس %s ریسلر هست. همین منتقل شود؟" % fa(resellers)) != QMessageBox.Yes:
                return
        if QMessageBox.question(
                self, "تأیید",
                "قبل از ادامه، بات روی سرور ویندوز را متوقف کنید\n"
                "(Task Scheduler › umbot › End و Disable).\n"
                "دو بات با یک توکن هم‌زمان کار نمی‌کنند.\n\nمتوقف کرده‌اید؟") != QMessageBox.Yes:
            return
        token, values = self.settings.token, dict(d.values, LINUX_STATUS=linux.bot_linux_status(self.settings.routers))

        def job(log, progress):
            log("دریافت کد بات از GitHub…")
            code = sv.download_bot_code(token)
            with router_connector(r)() as c:
                sv.install_bot(c, code, values, db=db, overwrite_db=True, log=log)
                time.sleep(8)
                return sv.bot_status(c)

        def done(res):
            st_, lines = res
            self.log.appendPlainText("\n".join(lines[-15:]))
            QMessageBox.information(self, "انجام شد",
                "بات روی روتر نصب شد (وضعیت: %s).\nیک پیام به بات بدهید تا مطمئن شوید جواب می‌دهد." % st_)
        self.run(job, done)
