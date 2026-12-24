"""Logic of the Windows app that does not need Windows: config codec and signature."""
import base64
import json
import os
import secrets
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
sys.path.insert(0, os.path.join(HERE, "..", "tools", "release_tool"))

try:
    import pvclient as pc
except ImportError as e:            # PySide6 missing on this machine
    raise unittest.SkipTest(str(e))
import publisher                    # noqa: E402
import sign_config as sc            # noqa: E402


class SignedConfig(unittest.TestCase):
    def setUp(self):
        self.d = secrets.randbelow(sc.N - 1) + 1
        self.pub = base64.b64encode(sc.public_der(self.d)).decode()

    def envelope(self, cfg):
        payload = json.dumps(cfg).encode()
        return json.dumps({"payload": base64.b64encode(payload).decode(),
                           "sig": base64.b64encode(sc.sign(self.d, payload)).decode()})

    def test_plain_and_public_mirror_encoding(self):
        env = self.envelope({"version": 3, "linux_servers": [{"name": "l"}]})
        self.assertEqual(pc.verify(env, self.pub)["version"], 3)
        self.assertEqual(pc.verify(publisher.encode_public(env), self.pub)["linux_servers"][0]["name"], "l")

    def test_tampered_is_refused(self):
        env = json.loads(self.envelope({"version": 3}))
        env["payload"] = base64.b64encode(b'{"version": 99}').decode()
        self.assertIsNone(pc.verify(json.dumps(env), self.pub))

    def test_bypass_names(self):
        self.assertEqual(pc.clean_bypass(
            ["C:\\Program Files\\Mozilla Firefox\\firefox.exe", "Telegram.exe", "FIREFOX.EXE", "notes.txt", ""]),
            ["firefox.exe", "Telegram.exe"])

    def test_test_build_only_for_testers(self):
        cfg = {"windows_update": {"version_code": 5},
               "windows_update_beta": {"version_code": 6, "testers": [pc.tester_hash("Mohammad")]}}
        self.assertEqual(pc.update_for(cfg, "mohammad ")["version_code"], 6)
        self.assertEqual(pc.update_for(cfg, "ali")["version_code"], 5)
        self.assertEqual(pc.update_for(cfg, "")["version_code"], 5)
        cfg["windows_update"]["version_code"] = 6                 # published for everyone meanwhile
        self.assertNotIn("testers", pc.update_for(cfg, "mohammad"))

    def test_secret_roundtrip(self):
        self.assertEqual(pc.unseal(pc.seal("pw-1")), "pw-1")

    def test_unreadable_secret_is_empty(self):
        # sealed by another Windows user or PC: log in again, no crash
        from unittest import mock
        with mock.patch.object(pc, "_dpapi", side_effect=OSError("DPAPI failed")):
            self.assertEqual(pc.unseal("dpapi:AAAA"), "")
        self.assertEqual(pc.unseal("plain:@@not-base64"), "")


if __name__ == "__main__":
    unittest.main()


class RouteLine(unittest.TestCase):
    def test_route_in_the_report(self):
        self.assertTrue(pc.route_ok("PersianVPN-AWG", "PersianVPN-AWG"))
        self.assertFalse(pc.route_ok("Wi-Fi", "PersianVPN-AWG"))
        text = pc.format_diag({"state": "connected", "route_via": "Wi-Fi", "adapter": "PersianVPN-AWG"})
        self.assertIn("مسیر اینترنت ویندوز: Wi-Fi ✗", text)
        text = pc.format_diag({"state": "connected", "route_via": "PersianVPN-AWG", "adapter": "PersianVPN-AWG"})
        self.assertIn("✓ (از VPN)", text)


class ServerNames(unittest.TestCase):
    def test_changes_seen(self):
        a = {"linux_servers": [{"name": "ubu11", "host": "1.1.1.1"}, {"name": "ubu10", "host": "2.2.2.2"}],
             "servers": [{"host": "3.3.3.3"}]}
        b = {"linux_servers": [{"name": "ubu11", "host": "1.1.1.1"}, {"name": "ubu12", "host": "4.4.4.4"}],
             "servers": [{"host": "3.3.3.3"}]}
        self.assertNotEqual(pc.server_names(a), pc.server_names(b))       # ubu10 gone, ubu12 new
        self.assertEqual(pc.server_names(a), pc.server_names(dict(a, version=9)))
        self.assertEqual(pc.server_names({}), [])


class Shield(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows paths")
    def test_clean_shield(self):
        p = r"C:\Program Files\Telegram\Telegram.exe"
        got = pc.clean_shield([p, p.lower(), "Telegram.exe", "", r"D:\a\b.txt", r"C:\z\Alpha.EXE"])
        self.assertEqual(got, [r"C:\z\Alpha.EXE", p])


def test_format_diag():
    d = {"version": 162, "state": "connected", "protocols": ["ubu-2/hysteria2 500ms"],
         "engine": {"running": "pool", "steps": [{"name": "trace", "ok": True, "ms": 300, "info": "ip=1.2.3.4"},
                                                 {"name": "download", "ok": False, "ms": 9000, "error": "timeout"}]},
         "probes": [{"name": "ubu-2", "result": {"hysteria2": 500, "amneziawg": -1,
                                                 "errors": {"amneziawg": "no handshake"}}}],
         "log": ["2026-11-24 16:00:00 connect"]}
    txt = pc.format_diag(d, "mohammad")
    assert "user: mohammad" in txt and "✓ Hysteria2 500ms" in txt and "✗ AmneziaWG no handshake" in txt
    assert "✓ صفحه با IP" in txt and "✗ دانلود" in txt and "connect" in txt
    awg = pc.format_diag({"engine": {"running": "amneziawg", "awg": {"handshake_age_s": 20, "rx_bytes": 2048,
                                                                          "tx_bytes": 10, "port": 5000}}})
    assert "handshake 20s" in awg and "2.0 KB" in awg and "(اول وصل شوید)" in awg


def test_hotspot_text():
    b, d = pc.hotspot_text({}, True)
    assert "خاموش" in b and d == ""
    b, d = pc.hotspot_text({"on": True, "ssid": "LAPTOP-1", "pass": "abc12345", "shared": "Persian VPN WG",
                            "hotspot": True}, True)
    assert "روشن" in b and "LAPTOP-1" in d and "abc12345" in d and "✓" in d
    _, d = pc.hotspot_text({"on": True, "hotspot": True, "shared": ""}, False)
    assert "تا VPN وصل نشود" in d
    _, d = pc.hotspot_text({"on": True, "error": "hotspot: no Wi-Fi that can make a hotspot", "hotspot": False}, True)
    assert "Mobile hotspot" in d
    txt = pc.format_diag({"hotspot": {"on": True, "shared": "Persian VPN", "error": ""}})
    assert "هات‌اسپات: روشن · اشتراک از Persian VPN" in txt


class EngineLookTable(unittest.TestCase):
    """The window shows only what the service reports (as on Android)."""
    AWG = "PersianVPN-AWG"

    def test_connected_and_route(self):
        e = pc.EngineLook()
        ok = {"state": "connected", "route_via": self.AWG, "adapter": self.AWG}
        self.assertEqual(e.step(ok, True, look="busy"), ("on", "متصل"))
        bad = dict(ok, route_via="Wi-Fi")
        self.assertEqual(e.step(bad, True, look="on"), ("on", "متصل"))      # one answer: not yet
        self.assertEqual(e.step(bad, True, look="on")[0], "busy")           # twice: not "متصل"
        self.assertEqual(e.step(ok, True, look="busy"), ("on", "متصل"))

    def test_service_silent(self):
        e = pc.EngineLook()
        self.assertIsNone(e.step(None, True, look="on"))                   # one miss
        self.assertEqual(e.step(None, True, look="on")[0], "off")
        self.assertIsNone(pc.EngineLook().step(None, False, look="off"))

    def test_off_and_busy(self):
        e = pc.EngineLook()
        self.assertEqual(e.step({"state": "off"}, True, look="on"), ("off", "قطع"))
        self.assertIsNone(e.step({"state": "off"}, True, preparing=True, look="busy"))
        self.assertIsNone(e.step({"state": "off"}, False, look="off"))     # keeps an error text
        self.assertEqual(e.step({"state": "probing"}, True, look="busy")[0], "busy")
        self.assertEqual(e.step({"state": "retry"}, True, look="on")[0], "busy")

    def test_every_look_has_colour_and_hint(self):
        for k in ("on", "busy", "off"):
            self.assertIn(k, pc.STATE_COLOURS)
            self.assertIn(k, pc.STATE_HINTS)
            self.assertIn(k, pc.TRAY_COLOURS)


class ShieldWfp(unittest.TestCase):
    def test_launcher_brings_the_browser(self):
        base = os.path.join(os.sep, "x", "Opera")
        files = {os.path.join(base, "115.0.5322.68", "opera.exe"), os.path.join(base, "114.0.1", "opera.exe")}
        got = pc.expand_shield([os.path.join(base, "launcher.exe")],
                               listdir=lambda d: ["115.0.5322.68", "114.0.1", "localization", "x.1"],
                               isfile=lambda f: f in files)
        self.assertEqual(len(got), 3)
        self.assertTrue(all(f in got for f in files))
        self.assertEqual(pc.expand_shield([os.path.join(base, "chrome.exe")], listdir=lambda d: 1 / 0),
                         [os.path.join(base, "chrome.exe")])

    def test_problem_and_line(self):
        ok = {"mode": "wfp", "filters": 24, "programs": 2}
        self.assertEqual(pc.shield_problem(ok, 2), "")
        self.assertEqual(pc.shield_problem(None, 2), "")                 # an older service
        self.assertEqual(pc.shield_problem({"mode": "netsh", "error": "x"}, 0), "")
        self.assertIn("ESET", pc.shield_problem({"mode": "netsh", "error": "WFP open: 0x5"}, 1))
        self.assertIn("a.exe", pc.shield_problem(dict(ok, skipped=["C:\\a.exe"]), 2))
        self.assertIn("24 فیلتر WFP ✓", pc.shield_line(ok, 2))
        self.assertIn("✗ netsh", pc.shield_line({"mode": "netsh", "error": "e"}, 1))
        self.assertEqual(pc.shield_line(None, 0), "سپر VPN: خاموش")
        text = pc.format_diag({"state": "off", "shield": ["C:\\b.exe"], "shield_state": ok})
        self.assertIn("سپر VPN: 2 برنامه", text)


class AccountBar(unittest.TestCase):
    """Full while volume and time are left; the smaller of the two; colour by it."""
    GB = 1024 ** 3
    T = {"start": "2026-12-01 10:00:00", "end": "2026-12-31 10:00:00"}       # 30 days

    def test_smaller_of_volume_and_time(self):
        cur = dict(self.T, limit_bytes=30 * self.GB, remaining_bytes=500 * 1024 ** 2, seconds_left=25 * 86400)
        f = pc.left_fraction(cur)
        self.assertAlmostEqual(f, 500 / (30 * 1024))
        self.assertEqual(pc.bar_level(f), "critical")
        cur = dict(self.T, limit_bytes=30 * self.GB, remaining_bytes=29 * self.GB, seconds_left=3 * 86400)
        self.assertAlmostEqual(pc.left_fraction(cur), 0.1)

    def test_only_one(self):
        self.assertAlmostEqual(pc.left_fraction({"limit_bytes": 10, "used_bytes": 5}), 0.5)
        self.assertAlmostEqual(pc.left_fraction(dict(self.T, seconds_left=15 * 86400)), 0.5)
        self.assertIsNone(pc.left_fraction({"end": "x", "start": "y", "seconds_left": 1}))
        self.assertIsNone(pc.left_fraction({}))

    def test_colours(self):
        for f, want in ((1, "ok"), (0.51, "ok"), (0.5, "half"), (0.21, "half"), (0.2, "low"),
                        (0.11, "low"), (0.1, "critical"), (0, "critical")):
            self.assertEqual(pc.bar_level(f), want, f)
