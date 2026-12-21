"""The release tool's «سرور جدید» tab."""

import re
import os
import sys

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
    QRadioButton, QVBoxLayout, QWidget,
)

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import backup as bk          # noqa: E402
import linux                # noqa: E402
import provision as pv      # noqa: E402
import publisher as pb       # noqa: E402
import services as sv        # noqa: E402
import settings as st        # noqa: E402
from gui_base import UM_ROLES, card, fa, linux_connector, pc_package, router_connector, router_label  # noqa: E402
from gui_dialogs import RouterDialog  # noqa: E402
from gui_services import RouterPage  # noqa: E402




# ------------------------------------------------------------------ new server

class NewServerPage(RouterPage):
    def __init__(self, main):
        super().__init__(main)
        self.result = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        c1, l1 = card("۱. نوع سرور")
        mrow = QHBoxLayout()
        self.mode_main = QRadioButton("سرور اصلی جدید (از روی بکاپ)")
        self.mode_sec = QRadioButton("سرور فرعی (احراز هویت از سرور اصلی)")
        self.mode_linux = QRadioButton("سرور لینوکس (Xray و AmneziaWG)")
        self.mode_box = QRadioButton("Xray روی میکروتیک (کانتینر)")
        self.mode_linux.setChecked(True)
        mrow.addWidget(self.mode_linux)
        mrow.addWidget(self.mode_main)
        mrow.addWidget(self.mode_sec)
        mrow.addWidget(self.mode_box)
        mrow.addStretch()
        l1.addLayout(mrow)
        hint = QLabel("سرور لینوکس: «＋ سرور تازه» را بزنید، مشخصات SSH را وارد کنید و «شروع» را بزنید؛ نصب، "
                      "ثبت در یوزر منیجر، زیردامنه‌ی Reality، بات و انتشار برای اپ همه خودکار انجام می‌شود.\n"
                      "میکروتیک: روتر را اول در تب «سرورها و بکاپ» اضافه کنید (CHR تازه، با کاربر pvtool).")
        hint.setWordWrap(True)
        hint.setObjectName("Hint")
        l1.addWidget(hint)
        lay.addWidget(c1)

        c2, l2 = card("۲. مشخصات")
        grid = QVBoxLayout()

        def row(label, w):
            h = QHBoxLayout()
            lb = QLabel(label)
            lb.setMinimumWidth(150)
            h.addWidget(lb)
            h.addWidget(w, 1)
            grid.addLayout(h)
            return lb

        self.target = self.router_combo()
        trow = QHBoxLayout()
        trow.addWidget(self.target, 1)
        trow.addWidget(self.button("＋ سرور تازه", self.add_target))
        tw = QWidget()
        tw.setLayout(trow)
        trow.setContentsMargins(0, 0, 0, 0)
        row("سرور جدید:", tw)
        self.source = self.router_combo(("main",))
        row("سرور اصلی فعلی/قدیم:", self.source)
        self.backup = QComboBox()
        self.backup.setLayoutDirection(Qt.LeftToRight)
        self.lbl_backup = row("بکاپ:", self.backup)
        self.ip = QLineEdit()
        self.ip.setLayoutDirection(Qt.LeftToRight)
        self.ip.setPlaceholderText("IP عمومی روتر جدید")
        row("IP عمومی روتر جدید:", self.ip)
        self.domain = QLineEdit()
        self.domain.setLayoutDirection(Qt.LeftToRight)
        self.domain.setPlaceholderText("مثلاً example.com (خالی = بدون CDN و تونل DNS)")
        self.lbl_domain = row("دامنه (Cloudflare):", self.domain)
        self.cf_token = QLineEdit()
        self.cf_token.setLayoutDirection(Qt.LeftToRight)
        self.cf_token.setEchoMode(QLineEdit.Password)
        self.cf_token.setPlaceholderText("API Token با اجازه‌ی DNS Edit و Zone Settings Edit")
        self.lbl_cf = row("توکن Cloudflare:", self.cf_token)
        self.extra = QLineEdit()
        self.extra.setLayoutDirection(Qt.LeftToRight)
        self.extra.setPlaceholderText("اختیاری: IPهای اضافه‌ی همین سرور، با فاصله (اول روی خود سرور تنظیم شوند)")
        self.lbl_extra = row("IPهای اضافه:", self.extra)
        l2.addLayout(grid)
        orow = QHBoxLayout()
        self.chk_bot = QCheckBox("بات روی سرور قدیم متوقف شود (اگر در دسترس است)")
        self.chk_bot.setChecked(True)
        orow.addWidget(self.chk_bot)
        # which protocols the server runs (one per address shows which one gets it blocked)
        self.chk_stealth = QComboBox()
        for key, label, _, _ in linux.PROTOCOL_CHOICES:
            self.chk_stealth.addItem("پروتکل: " + label, key)
        self.chk_stealth.setToolTip("کم‌ردپا دیرتر شناسایی می‌شود: از بیرون فقط یک سایت HTTPS معمولی است.\n"
                                    "«فقط XHTTP» یا «فقط Reality-Vision»: یک پروتکل روی این IP، برای اینکه\n"
                                    "معلوم شود کدام پروتکل باعث بسته شدن IP می‌شود. روی سرور موجود هم\n"
                                    "با «شروع / ادامه» عوض می‌شود.")
        orow.addWidget(self.chk_stealth)
        self.dedicated = QLineEdit()
        self.dedicated.setPlaceholderText("اختصاصی برای ریسلر کد (خالی = اشتراکی)")
        self.dedicated.setToolTip("کد ریسلر را بات موقع ساخت ریسلر اختصاصی نشان می‌دهد.\n"
                                  "فقط یوزرهای همان ریسلر به این سرور وصل می‌شوند و فقط به همین سرور.")
        orow.addWidget(self.dedicated)
        self.chk_replace = QCheckBox("جایگزین سرور قبلی همین ریسلر")
        self.chk_replace.setChecked(True)
        orow.addWidget(self.chk_replace)
        orow.addStretch()
        orow.addWidget(self.button("بکاپ تازه از سرور اصلی", self.fresh_backup))
        l2.addLayout(orow)
        lay.addWidget(c2)

        c3, l3 = card("۳. اجرا")
        self.btn_go = self.button("شروع / ادامه", self.go, primary=True)
        l3.addWidget(self.btn_go)
        self.btn_cfg = self.button("به‌روزرسانی سرورهای اپ و انتشار", self.publish_servers)
        self.btn_cfg.allowed = False
        self.btn_cfg.setEnabled(False)
        l3.addWidget(self.btn_cfg)
        l3.addWidget(self.bar)
        l3.addWidget(self.log)
        lay.addWidget(c3, 1)

        self.mode_main.toggled.connect(self.update_mode)
        self.mode_linux.toggled.connect(self.update_mode)
        self.mode_box.toggled.connect(self.update_mode)
        self.target.currentIndexChanged.connect(self.fill_ip)
        self.source.currentIndexChanged.connect(self.fill_backups)
        self.reload()

    def reload(self):
        self.fill_routers(self.target)
        self.fill_routers(self.source)
        self.fill_backups()
        self.fill_ip()
        self.update_mode()

    def update_mode(self):
        main = self.mode_main.isChecked()
        lin = self.mode_linux.isChecked()
        box = self.mode_box.isChecked()
        self.chk_bot.setVisible(main)
        self.chk_stealth.setVisible(lin)
        self.dedicated.setVisible(lin)
        self.chk_replace.setVisible(lin)
        self.backup.setVisible(not lin and not box)
        self.lbl_backup.setVisible(not lin and not box)
        for w in (self.domain, self.lbl_domain, self.cf_token, self.lbl_cf, self.extra, self.lbl_extra):
            w.setVisible(lin)
        self.source.setVisible(not lin and not box)
        self.btn_cfg.setText("به‌روزرسانی سرورهای اپ و انتشار" if main else "اضافه کردن به سرورهای اپ و انتشار")
        # a Linux server is published by «شروع» itself; the button only for a retry
        self.btn_cfg.setVisible(not lin)
        self.btn_go.setText("شروع (نصب کامل و انتشار برای اپ)" if lin else "شروع / ادامه")

    def add_target(self):
        """A new server defined right here (the same form as in «سرورها و بکاپ»)."""
        lin = self.mode_linux.isChecked()
        role = "linux" if lin else ("main" if not self.settings.routers else "secondary")
        d = RouterDialog(self, {"id": self.settings.new_router_id(), "role": role})
        if d.exec():
            self.settings.routers.append(d.router)
            self.settings.save()
            self.main.servers.reload()
            self.reload()
            i = self.target.findData(d.router["id"])
            if i >= 0:
                self.target.setCurrentIndex(i)

    def fill_ip(self):
        r = self.chosen(self.target)
        if r:
            self.ip.setText(r["host"])
            p = st.decrypt_blob(r.get("params")) if r.get("role") == "linux" and r.get("params") else {}
            # a saved value fills the field; what was typed is kept otherwise
            if (p or {}).get("domain"):
                self.domain.setText(p["domain"])
            if (p or {}).get("cf_token"):
                self.cf_token.setText(p["cf_token"])
            self.extra.setText(" ".join((p or {}).get("extra_ips") or []))
            i = self.chk_stealth.findData(linux.protocol_choice(p) if p else "both")
            self.chk_stealth.setCurrentIndex(max(i, 0))
        # domain and token are the same for every server: the last ones used fill empty fields
        if not self.domain.text().strip() or not self.cf_token.text().strip():
            for o in self.settings.routers:
                q = st.decrypt_blob(o.get("params")) if o.get("role") == "linux" and o.get("params") else {}
                if (q or {}).get("domain") and (q or {}).get("cf_token"):
                    if not self.domain.text().strip():
                        self.domain.setText(q["domain"])
                    if not self.cf_token.text().strip():
                        self.cf_token.setText(q["cf_token"])
                    break

    def fill_backups(self):
        self.backup.clear()
        r = self.chosen(self.source)
        if not r:
            return
        for name in bk.LocalStore(self.settings.backup_dir()).list(r["id"]):
            self.backup.addItem(name, name)

    def fresh_backup(self):
        r = self.chosen(self.source)
        if not r:
            return self.fail("سرور اصلی را انتخاب کنید.")
        if not self.settings.backup_password:
            return self.fail("اول رمز بکاپ را در ⚙ بگذارید.")
        settings = self.settings

        def job(log, progress):
            return bk.backup_all(settings, log, progress, only={r["id"]})

        def done(res):
            self.fill_backups()
            if not res[r["id"]]["ok"]:
                self.fail(res[r["id"]]["error"])
        self.run(job, done)

    def selected_backup(self):
        src = self.chosen(self.source)
        name = self.backup.currentData()
        if not src or not name:
            raise pb.ReleaseError("بکاپی از سرور اصلی انتخاب نشده است (اول بکاپ بگیرید).")
        return os.path.join(bk.LocalStore(self.settings.backup_dir()).dir(src["id"]), name)

    def go_linux(self, tgt, new_ip):
        ums = [r for r in self.settings.routers if r.get("role") in UM_ROLES]
        ums.sort(key=lambda r: r.get("role") != "main")
        if not ums:
            return self.fail("اول روتر یوزر منیجر (اصلی) را در تب «سرورها و بکاپ» تعریف کنید.")
        if tgt.get("role") != "linux":
            return self.fail("نقش این سرور در تب «سرورها و بکاپ» باید «سرور لینوکس» باشد.")
        import ipaddress
        extra = []
        for part in self.extra.text().replace("،", " ").replace(",", " ").split():
            try:
                ip = str(ipaddress.IPv4Address(part))
            except ValueError:
                return self.fail("«%s» آدرس IPv4 درست نیست." % part)
            if ip != new_ip and ip not in extra:
                extra.append(ip)
        params = st.decrypt_blob(tgt.get("params")) or {}
        err = linux.form_params(params, self.domain.text(), self.cf_token.text(), self.chk_stealth.currentData(),
                                self.dedicated.text(), extra)
        if err:
            return self.fail(err)
        if QMessageBox.question(self, "تأیید",
                ("روی «%s» همه‌ی این‌ها خودکار انجام می‌شود:\n" + "".join("• %s\n" % x for x in linux.form_summary(params)) +
                "• زیردامنه‌ی Reality با گواهی واقعی (اگر دامنه و توکن هست)\n"
                "• ثبت دسترسی روی %s و خبر دادن به بات\n"
                "• اضافه شدن به تنظیمات اپ%s و انتشار آن\n\nادامه می‌دهید؟")
                % (router_label(tgt), "، ".join(router_label(r) for r in ums),
                   (" (با %d IP اضافه)" % len(extra)) if extra else "")) != QMessageBox.Yes:
            return
        name = linux.server_name(tgt)
        domain = params.get("domain")
        replace = self.chk_replace.isChecked()
        if domain and not params["cf_token"] and QMessageBox.question(
                self, "توکن Cloudflare", "توکن Cloudflare خالی است؛ رکوردهای دامنه را باید خودتان بسازید.\n"
                "بدون توکن ادامه می‌دهید؟") != QMessageBox.Yes:
            return

        others = [r for r in self.settings.routers if r.get("id") != tgt.get("id")]

        def job(log, progress):
            res = linux.setup_linux(linux_connector(tgt), [(router_connector(r), r["host"]) for r in ums],
                                    name, new_ip, params=params, log=log)
            # the bot's "online users" learns about this server
            linux.tell_bot([(r["host"], router_connector(r)) for r in ums],
                           linux.bot_linux_status(others + [dict(tgt, params=st.encrypt_blob(res[0]))]), log)
            return res

        def done(res):
            p, entry = res
            tgt["params"] = st.encrypt_blob(p)
            self.settings.save()
            self.result = {"linux": True, "entry": entry, "target": tgt["id"], "new_ip": new_ip, "main": False,
                           "replace": replace}
            self.log.appendPlainText("\n✓ سرور لینوکس آماده است: %s" % "، ".join(x["type"] for x in entry["protocols"]))
            self.btn_cfg.allowed = True
            self.btn_cfg.setEnabled(True)
            self.result["extra"] = linux.extra_entries(entry["name"], p,
                                                       any(x["type"] == "amneziawg" for x in entry["protocols"]))
            self.publish_servers(auto=True)
        self.run(job, done)

    def go_box(self, tgt, new_ip):
        """Xray in a container on a MikroTik (the router abroad): one more server for the apps."""
        ums = [r for r in self.settings.routers if r.get("role") in UM_ROLES]
        ums.sort(key=lambda r: r.get("role") != "main")
        if not ums:
            return self.fail("اول روتر یوزر منیجر (اصلی) را در تب «سرورها و بکاپ» تعریف کنید.")
        if tgt.get("role") == "linux":
            return self.fail("برای سرور لینوکس گزینه‌ی «سرور لینوکس» را بزنید؛ این گزینه برای روتر میکروتیک است.")
        if QMessageBox.question(self, "تأیید",
                "روی میکروتیک «%s» یک کانتینر Xray ساخته می‌شود:\nReality، XHTTP، Hysteria2 (Salamander) و "
                "Shadowsocks، با هماهنگی یوزر منیجر.\n\nچند قانون dst-nat (با توضیح pv-xray) اضافه می‌شود و "
                "تنظیمات فعلی روتر (GRE، SSTP و …) دست نمی‌خورد.\nروی %s هم دسترسی این سرور (RADIUS و REST) "
                "ثبت می‌شود.\nادامه می‌دهید؟" % (router_label(tgt), "، ".join(router_label(r) for r in ums))) \
                != QMessageBox.Yes:
            return
        import mtxray
        name = re.sub(r"[^A-Za-z0-9_-]", "-", tgt.get("name") or tgt["id"])
        params = st.decrypt_blob(tgt.get("xray_params")) or {}
        others = [r for r in self.settings.routers if r.get("id") != tgt.get("id")]

        def job(log, progress):
            res = mtxray.setup_box(router_connector(tgt), [(router_connector(r), r["host"]) for r in ums],
                                   name, new_ip, params=params, log=log)
            value = linux.bot_linux_status(others + [dict(tgt, xray_box=True, xray_params=st.encrypt_blob(res[0]))])
            for r in ums:
                try:
                    with router_connector(r)() as c:
                        if sv.set_bot_env(c, {"LINUX_STATUS": value}, log):
                            log("✓ بات تلگرام از این سرور خبر دارد (آنلاین‌ها).")
                except Exception as e:
                    log("⚠ تنظیم بات روی %s نشد: %s" % (r["host"], str(e).splitlines()[0]))
            return res

        def done(res):
            p, entry = res
            tgt["xray_box"] = True
            tgt["xray_params"] = st.encrypt_blob(p)
            self.settings.save()
            self.result = {"linux": True, "entry": entry, "target": tgt["id"], "new_ip": new_ip, "main": False}
            self.log.appendPlainText("\n✓ سرور Xray روی میکروتیک آماده است: %s"
                                     % "، ".join(x["type"] for x in entry["protocols"]))
            self.btn_cfg.allowed = True
            self.btn_cfg.setEnabled(True)
            QMessageBox.information(self, "انجام شد", "سرور Xray روی میکروتیک آماده است.\nحالا «%s» را بزنید تا "
                                    "اپ‌ها آن را بشناسند." % self.btn_cfg.text())
        self.run(job, done)

    def go(self):
        if self.mode_box.isChecked():
            tgt = self.chosen(self.target)
            if not tgt:
                return self.fail("روتر میکروتیک را انتخاب کنید.")
            return self.go_box(tgt, self.ip.text().strip() or tgt["host"])
        if self.mode_linux.isChecked():
            tgt = self.chosen(self.target)
            if not tgt:
                return self.fail("سرور لینوکس را انتخاب کنید.")
            return self.go_linux(tgt, self.ip.text().strip() or tgt["host"])
        tgt, src = self.chosen(self.target), self.chosen(self.source)
        if not tgt or not src:
            return self.fail("روتر جدید و سرور اصلی را انتخاب کنید.")
        if tgt["id"] == src["id"]:
            return self.fail("روتر جدید و سرور اصلی نمی‌توانند یکی باشند.")
        try:
            path = self.selected_backup()
        except pb.ReleaseError as e:
            return self.fail(str(e))
        new_ip = self.ip.text().strip()
        if not new_ip:
            return self.fail("IP عمومی روتر جدید را وارد کنید.")
        password = self.settings.backup_password
        main_mode = self.mode_main.isChecked()
        what = "سرور اصلی جدید" if main_mode else "سرور فرعی"
        if QMessageBox.question(self, "تأیید",
                "«%s» به عنوان %s راه‌اندازی می‌شود.\nتنظیمات فعلی آن روتر تغییر می‌کند. ادامه می‌دهید؟"
                % (router_label(tgt), what)) != QMessageBox.Yes:
            return
        key = None
        try:
            with open(pb.Workspace(self.settings.workspace).path("config_key.public.txt"), "rb") as f:
                key = f.read()
        except OSError:
            pass
        stop_old = self.chk_bot.isChecked()

        def job(log, progress):
            manifest, parts = bk.open_backup(path, password)
            if main_mode:
                res = pv.restore_main(router_connector(tgt), manifest, parts, new_ip, log=log,
                                      progress=progress, public_key=key, package_source=pc_package)
                if res["status"] == pv.DONE and stop_old:
                    try:
                        with router_connector(src)() as c:
                            if sv.stop_bot_autostart(c, log):
                                log("✓ بات روی سرور قدیم متوقف شد")
                    except Exception as e:
                        log("⚠ سرور قدیم در دسترس نیست (بات آن متوقف نشد): %s" % e)
            else:
                main_ip = pv.old_public_ip(manifest, parts)
                res = pv.setup_secondary(router_connector(tgt), router_connector(src), manifest, parts,
                                         new_ip, main_ip, tgt.get("name") or tgt["id"], log=log)
            res["old_ip"] = res.get("old_ip") or pv.old_public_ip(manifest, parts)
            return res

        def done(res):
            self.result = dict(res, new_ip=new_ip, main=main_mode, target=tgt["id"])
            if res["status"] == pv.NEED_POWER_CYCLE:
                self.log.appendPlainText("\n⏸ منتظر خاموش و روشن کردن سرور")
                QMessageBox.information(self, "یک کار دستی",
                    "برای فعال شدن کانتینر، روتر جدید باید یک بار خاموش و روشن شود:\n\n"
                    "ظرف ۵ دقیقه از پنل سرویس‌دهنده‌ی VPS، سرور را Power Off و بعد Power On کنید\n"
                    "(Reboot معمولی کافی نیست).\n\nبعد از بالا آمدن سرور، دوباره «شروع / ادامه» را بزنید.")
                return
            lines = ["", "نتیجه:"] + ["  " + c for c in res.get("checks", [])]
            if res.get("failed"):
                lines.append("دستورهایی که اجرا نشدند (معمولاً تکراری‌اند و مشکلی ندارند):")
                lines += ["  %s\n     → %s" % (l[:150], e[:150]) for l, e in res["failed"]]
            for why, line in res.get("skipped", []):
                lines.append("  رد شد (%s): %s" % (why, line[:120]))
            self.log.appendPlainText("\n".join(lines))
            bad = [c for c in res.get("checks", []) if c.startswith("✗")]
            self.btn_cfg.allowed = not bad
            self.btn_cfg.setEnabled(not bad)
            if bad:
                QMessageBox.warning(self, "ناقص", "بعضی بررسی‌ها ناموفق بودند:\n" + "\n".join(bad))
            else:
                QMessageBox.information(self, "انجام شد",
                    "سرور آماده است.\nحالا «%s» را بزنید تا اپ‌ها سرور جدید را بشناسند." % self.btn_cfg.text())
        self.run(job, done)

    def publish_servers(self, auto=False):
        res = self.result
        if not res:
            return
        ws = pb.Workspace(self.settings.workspace)
        try:
            ws.check()
            cfg = ws.load_config()
        except (pb.ReleaseError, OSError, ValueError) as e:
            return self.fail(str(e))
        tgt = self.settings.router(res["target"])
        if res.get("linux"):
            new_cfg = pv.add_linux_server(cfg, res["entry"], replace_group=res.get("replace", False))
            # its extra addresses: old entries out, the current ones in
            new_cfg["linux_servers"] = [e for e in new_cfg["linux_servers"]
                                        if e.get("extra_of") != res["entry"]["name"]]
            for e in res.get("extra") or []:
                new_cfg = pv.add_linux_server(new_cfg, e)
            text = "سرور لینوکس %s به تنظیمات اپ اضافه می‌شود." % res["new_ip"]
        elif res["main"]:
            new_cfg = pv.move_server_in_config(cfg, res["old_ip"], res["new_ip"])
            text = "آدرس سرور اصلی در تنظیمات اپ از %s به %s عوض می‌شود." % (res["old_ip"], res["new_ip"])
        else:
            new_cfg = pv.add_server_to_config(cfg, tgt.get("name") or tgt["id"], res["new_ip"])
            text = "سرور %s به لیست سرورهای اپ اضافه می‌شود." % res["new_ip"]
        if not auto and QMessageBox.question(self, "تأیید", text + "\nبعد تنظیمات امضا و منتشر می‌شود. ادامه می‌دهید؟") != QMessageBox.Yes:
            return
        import json
        import shutil
        shutil.copy(ws.path("config.json"), ws.path("config.before-%s.json" % bk.stamp()))
        with open(ws.path("config.json"), "w", encoding="utf-8") as f:
            json.dump(new_cfg, f, ensure_ascii=False, indent=2)
        if res["main"]:
            tgt["role"] = "main"
            self.settings.save()
        github = public = None
        if self.settings.token:
            github = pb.GitHubClient(self.settings.token, self.settings.repo)
            if self.settings.public_repo:
                public = pb.GitHubClient(self.settings.token, self.settings.public_repo)

        def job(log, progress):
            return pb.release_config_only(ws, send_router=True, github=github, public_github=public,
                                          log=log, progress=progress)

        def done(cfg):
            self.btn_cfg.allowed = False
            self.btn_cfg.setEnabled(False)
            self.main.refresh_state()
            msg = "تنظیمات جدید (نسخه‌ی %s) منتشر شد.\nگوشی‌ها با باز کردن برنامه آن را می‌گیرند." % fa(cfg["version"])
            if res.get("linux"):
                msg = "✓ سرور لینوکس نصب و برای اپ منتشر شد.\n\n" + msg
                if res.get("extra"):
                    msg += "\nIPهای اضافه: %s" % "، ".join(e["host"] for e in res["extra"])
                if not any(x["type"] == "amneziawg" for x in res["entry"]["protocols"]):
                    msg += ("\n\n⚠ AmneziaWG نصب نشد (بقیه‌ی پروتکل‌ها کار می‌کنند). دلیلش در گزارش بالا با "
                            "علامت ⚠ آمده است؛ همان چند خط را بفرستید.")
            QMessageBox.information(self, "انجام شد", msg)
            self.btn_cfg.setVisible(not self.mode_linux.isChecked())
        # visible for a retry, if publishing fails
        self.btn_cfg.setVisible(True)
        self.run(job, done, clear=False)
