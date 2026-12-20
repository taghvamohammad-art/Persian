import base64
import json
import ssl
import threading
import unittest
import urllib.request
from datetime import datetime

import umstatus as u

MiB = 1024 ** 2

# real numbers from user 25g8282 (download, upload) as the CLI shows them
SESS = [
    ("2026-11-05 19:19:16", "135.0KiB", "182.8KiB"),
    ("2026-11-05 19:57:23", "5.6MiB", "1761.5KiB"),
    ("2026-11-05 20:02:09", "385.4KiB", "484.2KiB"),
    ("2026-11-05 21:18:27", "6.4MiB", "3837.1KiB"),
    ("2026-11-05 22:38:55", "37.4MiB", "14.6MiB"),
    ("2026-11-05 23:08:30", "2170.5KiB", "894.8KiB"),
    ("2026-11-06 00:44:31", "112.0MiB", "21.2MiB"),
    ("2026-11-06 02:31:04", "11.6MiB", "1452.6KiB"),
    ("2026-11-06 02:40:49", "59.1MiB", "7.0MiB"),
    ("2026-11-06 05:11:31", "23.1MiB", "2017.4KiB"),
    ("2026-11-06 11:30:51", "988.4KiB", "794.3KiB"),
    ("2026-11-06 11:35:46", "428.9KiB", "686.7KiB"),
    ("2026-11-06 11:38:08", "23.2MiB", "3650.9KiB"),
    ("2026-11-06 12:14:02", "7.2MiB", "1097.4KiB"),
    ("2026-11-06 21:54:06", "18.9MiB", "8.2MiB"),
    ("2026-11-07 08:01:34", "212.1MiB", "23.5MiB"),
    ("2026-11-07 12:10:28", "1031.0KiB", "484.4KiB"),
    ("2026-11-07 12:49:31", "146.8KiB", "113.7KiB"),
    ("2026-11-07 13:02:00", "126.0MiB", "8.8MiB"),
    ("2026-11-07 17:05:00", "74.8MiB", "5.9MiB"),
    ("2026-11-07 17:27:53", "492.8KiB", "394.5KiB"),
    ("2026-11-07 17:30:12", "5.5MiB", "4.9MiB"),
    ("2026-11-07 19:43:40", "70.2MiB", "10.5MiB"),
]


class FakeRouter(u.Router):
    def __init__(self, password_via="get", extra_sessions=(), profiles=None):
        self.password_via = password_via
        self.session_timeout = 30
        self.calls = []
        self.data = {
            "/system/clock": [{"date": "2026-11-07", "time": "20:10:00"}],
            "/user-manager/profile": [{"name": "30d-25G", "validity": "4w2d",
                                       "name-for-users": "30d"}],
            "/user-manager/profile-limitation": [{"profile": "30d-25G",
                                                  "limitation": "25g"}],
            "/user-manager/limitation": [{"name": "25g", "download-limit": "0",
                                          "upload-limit": "0",
                                          "transfer-limit": "26843545600"}],
            "/user-manager/user-profile": profiles if profiles is not None else [
                {"user": "25g8282", "profile": "30d-25G", "state": "running-active",
                 "end-time": "2026-12-05 19:19:16"}],
            "/user-manager/session": [
                {"user": "25g8282", "started": s, "download": d, "upload": up}
                for s, d, up in list(extra_sessions) + SESS],
        }

    def get(self, path, **q):
        self.calls.append(path)
        if path == "/user-manager/user":
            if q.get("name") != "25g8282":
                return []
            rec = {"name": "25g8282", "disabled": "false"}
            if getattr(self, "comment", None):
                rec["comment"] = self.comment
            if self.password_via == "get":
                rec["password"] = "ab12cd"
            return [rec]
        rows = self.data[path]
        filt = {k: v for k, v in q.items() if not k.startswith(".")}
        return [r for r in rows if all(r.get(k) == v for k, v in filt.items())]

    def post(self, path, body, timeout=None):
        if path == "/user-manager/user/monitor":
            self.calls.append(path)
            if getattr(self, "post_monitor_override", None):
                return [self.post_monitor_override]
            rows = self.data["/user-manager/session"]
            return [{"total-download": "%dB" % sum(u.parse_size(r["download"]) for r in rows),
                     "total-upload": "%dB" % sum(u.parse_size(r["upload"]) for r in rows)}]
        if path == "/user-manager/session/print":
            self.calls.append(path)
            user = body[".query"][0].split("=", 1)[1]
            return [r for r in self.data["/user-manager/session"] if r["user"] == user]
        assert path == "/user-manager/user/print"
        if self.password_via == "print":
            return [{"name": "25g8282", "password": "ab12cd"}]
        return [{"name": "25g8282"}]


CFG = dict(u.DEFAULTS)


class Parsing(unittest.TestCase):
    def test_size(self):
        self.assertEqual(u.parse_size("26843545600B"), 25 * 1024 ** 3)
        self.assertEqual(u.parse_size("26843545600"), 25 * 1024 ** 3)
        self.assertEqual(u.parse_size("1.5KiB"), 1536)
        self.assertEqual(u.parse_size("0B"), 0)
        self.assertEqual(u.parse_size(""), 0)

    def test_duration(self):
        self.assertEqual(u.parse_duration("4w2d"), 30 * 86400)
        self.assertEqual(u.parse_duration("13h54m17s"), 13 * 3600 + 54 * 60 + 17)
        self.assertEqual(u.parse_duration("1d02:00:00"), 86400 + 7200)
        self.assertIsNone(u.parse_duration("0s"))
        self.assertIsNone(u.parse_duration("unlimited"))

    def test_dt(self):
        self.assertEqual(u.parse_dt("2026-12-05 19:19:16"), datetime(2026, 12, 5, 19, 19, 16))
        self.assertEqual(u.parse_dt("dec/05/2026 19:19:16"), datetime(2026, 12, 5, 19, 19, 16))


class Status(unittest.TestCase):
    def test_real_user(self):
        st = u.build_status(FakeRouter(), "25g8282", "*FE")
        c = st["current"]
        self.assertEqual(st["state"], "active")
        self.assertEqual(c["display"], "30d")
        self.assertEqual(c["start"], "2026-11-05 19:19:16")
        self.assertEqual(c["days_left"], 27)
        # monitor said 798.7MiB down / 122.1MiB up
        self.assertAlmostEqual(c["download_bytes"] / MiB, 798.7, delta=0.1)
        self.assertAlmostEqual(c["upload_bytes"] / MiB, 122.1, delta=0.1)
        self.assertEqual(c["remaining_bytes"], 25 * 1024 ** 3 - c["used_bytes"])

    def test_first_profile_needs_no_session_scan(self):
        r = FakeRouter()
        u.build_status(r, "25g8282", "*FE")
        self.assertNotIn("/user-manager/session/print", r.calls)

    def test_renewed_user_counts_sessions_since_start(self):
        old = [("2026-10-01 10:00:00", "20.0GiB", "1.0GiB")]
        prof = [{"user": "25g8282", "profile": "30d-25G", "state": "used",
                 "end-time": "2026-10-31 10:00:00"},
                {"user": "25g8282", "profile": "30d-25G", "state": "running-active",
                 "end-time": "2026-12-05 19:19:16"}]
        r = FakeRouter(extra_sessions=old, profiles=prof)
        st = u.build_status(r, "25g8282", "*FE")
        self.assertAlmostEqual(st["current"]["used_bytes"] / MiB, 920.8, delta=0.2)
        self.assertIn("/user-manager/session/print", r.calls)

    def test_monitor_ignored_for_renewed_user(self):
        # real case: the session table lost old history, so monitor minus
        # old sessions gave 196 GB; only sessions since start count
        prof = [{"user": "25g8282", "profile": "30d-25G", "state": "used",
                 "end-time": "2026-10-31 10:00:00"},
                {"user": "25g8282", "profile": "30d-25G", "state": "running-active",
                 "end-time": "2026-12-05 19:19:16"}]
        r = FakeRouter(profiles=prof)
        r.post_monitor_override = {"total-download": "247888687197",
                                   "total-upload": "12428945326"}
        st = u.build_status(r, "25g8282", "*FE")
        self.assertAlmostEqual(st["current"]["used_bytes"] / MiB, 920.8, delta=0.2)

    def test_waiting_next_profile(self):
        prof = [{"user": "25g8282", "profile": "30d-25G", "state": "running-active",
                 "end-time": "2026-12-05 19:19:16"},
                {"user": "25g8282", "profile": "30d-25G", "state": "waiting"}]
        st = u.build_status(FakeRouter(profiles=prof), "25g8282", "*FE")
        self.assertEqual(len(st["next"]), 1)
        self.assertEqual(st["next"][0]["validity_days"], 30)

    def test_renewed_user_prefers_running_active(self):
        # old profile: volume used up, end-time still in the future
        prof = [{"user": "25g8282", "profile": "30d-25G", "state": "running",
                 "end-time": "2026-11-08 10:15:00"},
                {"user": "25g8282", "profile": "30d-25G", "state": "running-active",
                 "end-time": "2026-12-05 19:19:16"},
                {"user": "25g8282", "profile": "30d-25G", "state": "waiting"}]
        st = u.build_status(FakeRouter(profiles=prof), "25g8282", "*FE")
        self.assertEqual(st["current"]["end"], "2026-12-05 19:19:16")
        self.assertEqual(st["current"]["days_left"], 27)
        self.assertEqual(len(st["next"]), 1)

    def test_only_waiting(self):
        prof = [{"user": "25g8282", "profile": "30d-25G", "state": "waiting"}]
        st = u.build_status(FakeRouter(profiles=prof), "25g8282", "*FE")
        self.assertEqual(st["state"], "waiting")
        self.assertIsNone(st["current"])

    def test_volume_finished(self):
        big = [("2026-11-06 00:00:00", "25.0GiB", "0B")]
        st = u.build_status(FakeRouter(extra_sessions=big), "25g8282", "*FE")
        self.assertEqual(st["state"], "volume_finished")
        self.assertEqual(st["current"]["remaining_bytes"], 0)


class Auth(unittest.TestCase):
    def test_ok(self):
        code, body = u.Service(FakeRouter(), CFG).handle("1.1.1.1", "25g8282", "ab12cd")
        self.assertEqual(code, 200)
        self.assertFalse(body["disabled"])

    def test_fast_repeat_answers(self):
        import time as _t
        r = FakeRouter()
        cfg = dict(CFG, cache_seconds=0, stale_seconds=3600)
        svc = u.Service(r, cfg)
        code, first = svc.handle("1.1.1.1", "25g8282", "ab12cd")
        self.assertEqual(code, 200)
        r.calls.clear()
        code, again = svc.handle("1.1.1.1", "25g8282", "ab12cd")
        self.assertEqual(code, 200)
        self.assertEqual(again["current"], first["current"])          # answered from the last figures
        # only the password check ran in this request; the rest renews in the background
        deadline = _t.time() + 5
        while svc.refreshing and _t.time() < deadline:
            _t.sleep(0.01)
        self.assertNotIn("/user-manager/profile", r.calls)           # profiles kept between calls
        self.assertNotIn("/system/clock", r.calls)                   # clock offset kept
        # a wrong password never gets the cached figures
        self.assertEqual(svc.handle("1.1.1.1", "25g8282", "nope")[0], 401)

    def test_password_via_print(self):
        code, _ = u.Service(FakeRouter("print"), CFG).handle("1.1.1.1", "25g8282", "ab12cd")
        self.assertEqual(code, 200)

    def test_password_unreadable(self):
        code, body = u.Service(FakeRouter("none"), CFG).handle("1.1.1.1", "25g8282", "ab12cd")
        self.assertEqual((code, body["error"]), (503, "server_config"))

    def test_wrong_and_unknown_look_same(self):
        s = u.Service(FakeRouter(), CFG)
        self.assertEqual(s.handle("1.1.1.1", "25g8282", "xx")[1],
                         s.handle("1.1.1.1", "nobody", "xx")[1])

    def test_bruteforce_block(self):
        s = u.Service(FakeRouter(), CFG)
        for _ in range(CFG["max_fail_per_ip"]):
            self.assertEqual(s.handle("2.2.2.2", "25g8282", "bad")[0], 401)
        self.assertEqual(s.handle("2.2.2.2", "25g8282", "ab12cd")[0], 429)
        self.assertEqual(s.handle("3.3.3.3", "25g8282", "ab12cd")[0], 200)

    def test_bad_input(self):
        s = u.Service(FakeRouter(), CFG)
        self.assertEqual(s.handle("1.1.1.1", "a b", "x")[0], 400)
        self.assertEqual(s.handle("1.1.1.1", None, "x")[0], 400)


class HttpsEndToEnd(unittest.TestCase):
    def test_https(self):
        import os, subprocess, tempfile
        d = tempfile.mkdtemp()
        crt, key = os.path.join(d, "c.crt"), os.path.join(d, "k.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=t"],
                       check=True, capture_output=True)
        cfg = dict(CFG, app_config_file=os.path.join(d, "app.json"),
                   app_apk_file=os.path.join(d, "app.apk"),
                   cert_file=crt, key_file=key, key_passphrase="",
                   listen_host="127.0.0.1", listen_port=0)
        svc = u.Service(FakeRouter(), cfg)
        httpd = u.make_server(svc, cfg)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        cctx = ssl.create_default_context(cafile=crt)
        cctx.check_hostname = False
        req = urllib.request.Request(
            "https://127.0.0.1:%d/v1/status" % port,
            data=json.dumps({"username": "25g8282", "password": "ab12cd"}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, context=cctx) as r:
            body = json.loads(r.read())
        self.assertEqual(body["current"]["days_left"], 27)
        cfgurl = "https://127.0.0.1:%d/v1/config" % port
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(cfgurl, context=cctx)
        self.assertEqual(ctx.exception.code, 404)
        envelope = b'{"payload": "e30=", "sig": "MAA="}'
        with open(svc.cfg["app_config_file"], "wb") as f:
            f.write(envelope)
        with urllib.request.urlopen(cfgurl, context=cctx) as r:
            self.assertEqual(r.read(), envelope)
        apkurl = "https://127.0.0.1:%d/v1/app.apk" % port
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(apkurl, context=cctx)
        self.assertEqual(ctx.exception.code, 404)
        blob = os.urandom(300 * 1024 + 17)
        with open(svc.cfg["app_apk_file"], "wb") as f:
            f.write(blob)
        with urllib.request.urlopen(apkurl, context=cctx) as r:
            self.assertEqual(r.headers["Content-Length"], str(len(blob)))
            self.assertEqual(r.read(), blob)
        # the main User Manager database for the second router, only with the token
        sync = "https://127.0.0.1:%d/v1/umsync/" % port
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(sync + "x" * 20, context=cctx)
        self.assertEqual(ctx.exception.code, 404)
        with open(os.path.join(d, "umsync.token"), "w") as f:
            f.write("tok-" + "a" * 20 + "\n")
        with open(os.path.join(d, "umsync-db.umb"), "wb") as f:
            f.write(b"UMDB" * 500)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(sync + "tok-" + "b" * 20, context=cctx)
        self.assertEqual(ctx.exception.code, 404)
        with urllib.request.urlopen(sync + "tok-" + "a" * 20, context=cctx) as r:
            self.assertEqual(r.read(), b"UMDB" * 500)
        httpd.shutdown()


class SilentClients(unittest.TestCase):
    """Regression: silent TLS clients froze the whole service (2026-11-08)."""

    def test_service_answers_despite_silent_and_garbage_clients(self):
        import os, socket, subprocess, tempfile, time
        d = tempfile.mkdtemp()
        crt, key = os.path.join(d, "c.crt"), os.path.join(d, "k.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=t"],
                       check=True, capture_output=True)
        cfg = dict(CFG, cert_file=crt, key_file=key, key_passphrase="",
                   listen_host="127.0.0.1", listen_port=0)
        httpd = u.make_server(u.Service(FakeRouter(), cfg), cfg)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        # more silent clients than the old accept backlog (5)
        idle = [socket.create_connection(("127.0.0.1", port)) for _ in range(40)]
        junk = socket.create_connection(("127.0.0.1", port))
        junk.sendall(b"GET / HTTP/1.0\r\n\r\n")          # plain HTTP to a TLS port
        cctx = ssl.create_default_context(cafile=crt)
        cctx.check_hostname = False
        t0 = time.time()
        with urllib.request.urlopen("https://127.0.0.1:%d/health" % port,
                                    context=cctx, timeout=5) as r:
            self.assertEqual(json.loads(r.read()), {"ok": True})
        self.assertLess(time.time() - t0, 3)
        for c in idle + [junk]:
            c.close()
        httpd.shutdown()


class Publish(unittest.TestCase):
    """POST /v1/publish: only owner-signed, newer configs with a matching APK."""

    def setUp(self):
        import importlib.util, os, tempfile
        tools = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools")
        spec = importlib.util.spec_from_file_location("sign_config", os.path.join(tools, "sign_config.py"))
        self.sc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.sc)
        self.d = tempfile.mkdtemp()
        self.key = 0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
        self.pubfile = os.path.join(self.d, "pub.txt")
        with open(self.pubfile, "w") as f:
            f.write(base64.b64encode(self.sc.public_der(self.key)).decode())
        self.cfg = dict(CFG, app_config_file=os.path.join(self.d, "app.json"),
                        app_apk_file=os.path.join(self.d, "app.apk"),
                        config_pubkey_file=self.pubfile)
        self.pub = u.Publisher(self.cfg)
        self.apk = b"PK" + os.urandom(200000)

    def envelope(self, version, apk=None, key=None, tamper=False, patches=None, win=None,
                 beta=None, beta_patches=None, beta_win=None):
        import hashlib
        cfg = {"version": version, "servers": [{"host": "h", "port": 443}]}
        if beta is not None:
            cfg["app_update_beta"] = {"version_code": version + 100, "urls": [], "testers": ["ab" * 8],
                                      "sha256": hashlib.sha256(beta).hexdigest(), "size": len(beta)}
            if beta_patches:
                cfg["app_update_beta"]["patches"] = [{"from_sha256": f, "sha256": hashlib.sha256(b).hexdigest(),
                                                      "size": len(b), "urls": []} for f, b in beta_patches.items()]
        if beta_win is not None:
            cfg["windows_update_beta"] = {"version_code": version + 100, "urls": [],
                                          "sha256": hashlib.sha256(beta_win).hexdigest(), "size": len(beta_win)}
        if win is not None:
            cfg["windows_update"] = {"version_code": version, "sha256": hashlib.sha256(win).hexdigest(),
                                     "size": len(win), "urls": []}
        if apk is not None:
            cfg["app_update"] = {"version_code": version, "urls": ["https://h/v1/app.apk"],
                                 "sha256": hashlib.sha256(apk).hexdigest(), "size": len(apk)}
            if patches:
                cfg["app_update"]["patches"] = [{"from_sha256": f, "sha256": hashlib.sha256(b).hexdigest(),
                                                 "size": len(b), "urls": []} for f, b in patches.items()]
        payload = json.dumps(cfg).encode()
        sig = self.sc.sign(key or self.key, payload)
        if tamper:
            payload = payload.replace(b'"h"', b'"x"')
        env = json.dumps({"payload": base64.b64encode(payload).decode(),
                          "sig": base64.b64encode(sig).decode()})
        return base64.b64encode(env.encode()).decode(), env

    def send(self, env_b64, body):
        import io
        return self.pub.publish(env_b64, len(body), io.BytesIO(body).read)

    def test_not_configured(self):
        import os
        os.remove(self.pubfile)
        self.assertEqual(self.send(self.envelope(1)[0], b"")[0], 503)

    def test_publish_then_replay_rejected(self):
        b64, env = self.envelope(2, self.apk)
        self.assertEqual(self.send(b64, self.apk), (200, {"ok": True, "version": 2}))
        with open(self.cfg["app_apk_file"], "rb") as f:
            self.assertEqual(f.read(), self.apk)
        with open(self.cfg["app_config_file"]) as f:
            self.assertEqual(f.read(), env)
        code, body = self.send(b64, self.apk)
        self.assertEqual((code, body["error"]), (409, "not_newer"))

    def test_tampered_or_foreign_key_rejected(self):
        self.assertEqual(self.send(self.envelope(2, self.apk, tamper=True)[0], self.apk)[0], 403)
        other = 0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef12345678
        self.assertEqual(self.send(self.envelope(2, self.apk, key=other)[0], self.apk)[0], 403)

    def test_wrong_apk_keeps_old_files(self):
        import os
        b64, _ = self.envelope(2, self.apk)
        self.assertEqual(self.send(b64, self.apk)[0], 200)
        newer = b"PK" + os.urandom(200000)
        b64, _ = self.envelope(3, newer)
        bad = bytearray(newer); bad[100] ^= 1
        code, body = self.send(b64, bytes(bad))
        self.assertEqual((code, body["error"]), (400, "apk_mismatch"))
        with open(self.cfg["app_apk_file"], "rb") as f:
            self.assertEqual(f.read(), self.apk)           # untouched
        self.assertEqual(self.pub._current()["version"], 2)
        self.assertFalse(os.path.exists(self.cfg["app_apk_file"] + ".part"))

    def test_patches_stored_served_and_pruned(self):
        import os
        p1, p2 = {"a" * 64: b"patch-one"}, {"b" * 64: b"patch-two!"}
        b64, _ = self.envelope(2, self.apk, patches=p1)
        self.assertEqual(self.send(b64, self.apk)[1]["error"], "apk_size_mismatch")   # patch missing
        self.assertEqual(self.send(b64, self.apk + b"patch-one")[0], 200)
        pdir = self.pub.patch_dir()
        with open(os.path.join(pdir, "a" * 16 + ".pvdl"), "rb") as f:
            self.assertEqual(f.read(), b"patch-one")
        # config-only with the same patches: nothing to upload
        self.assertEqual(self.send(self.envelope(3, self.apk, patches=p1)[0], b"")[0], 200)
        # a patch the router does not have: refused without upload
        self.assertEqual(self.send(self.envelope(4, self.apk, patches=p2)[0], b"")[1]["error"], "apk_required")
        newer = b"PK" + os.urandom(1000)
        self.assertEqual(self.send(self.envelope(4, newer, patches=p2)[0], newer + b"patch-two!")[0], 200)
        self.assertEqual(sorted(n for n in os.listdir(pdir) if not n.endswith(".sha256")), ["b" * 16 + ".pvdl"])

    def test_windows_build_with_and_without_apk(self):
        import os
        win = b"MZ" + os.urandom(500)
        self.assertEqual(self.send(self.envelope(2, self.apk, win=win)[0], self.apk + win)[0], 200)
        with open(self.pub.win_file(), "rb") as f:
            self.assertEqual(f.read(), win)
        # config-only keeps both
        self.assertEqual(self.send(self.envelope(3, self.apk, win=win)[0], b"")[0], 200)
        # a new Windows build alone (no app_update in this config)
        win2 = b"MZ" + os.urandom(600)
        self.assertEqual(self.send(self.envelope(4, win=win2)[0], win2)[0], 200)
        self.assertEqual(self.send(self.envelope(5, win=win)[0], b"")[1]["error"], "apk_required")

    def test_only_missing_files_are_sent(self):
        import hashlib
        import os
        win, beta = b"MZ" + os.urandom(300), b"PK" + os.urandom(900)
        self.assertEqual(self.send(self.envelope(2, self.apk, win=win)[0], self.apk + win)[0], 200)
        b64, _ = self.envelope(3, self.apk, win=win, beta=beta)
        probe = self.pub.publish(b64, 0, None, dry_run=True)[1]
        self.assertEqual(set(probe["have"]), {hashlib.sha256(self.apk).hexdigest(), hashlib.sha256(win).hexdigest()})
        self.assertEqual(self.send(b64, beta)[0], 200)                       # just the new test build
        with open(self.pub.beta_apk(), "rb") as f:
            self.assertEqual(f.read(), beta)
        # the whole set (older release tools) is still accepted
        b64, _ = self.envelope(4, self.apk, win=win, beta=beta)
        self.assertEqual(self.send(b64, self.apk + win + beta)[0], 200)
        # test build gone from the config: its file goes
        self.assertEqual(self.send(self.envelope(5, self.apk, win=win)[0], b"")[0], 200)
        self.assertFalse(os.path.exists(self.pub.beta_apk()))

    def test_test_builds_next_to_public_ones(self):
        import os
        win, beta, bwin = b"MZ" + os.urandom(300), b"PK" + os.urandom(900), b"MZ" + os.urandom(400)
        bp = {"c" * 64: b"beta-patch"}
        self.assertEqual(self.pub.publish(self.envelope(2, self.apk)[0], 0, None, dry_run=True)[1]["features"],
                         ["beta", "partial"])
        body = self.apk + win + beta + b"beta-patch" + bwin
        b64, _ = self.envelope(2, self.apk, win=win, beta=beta, beta_patches=bp, beta_win=bwin)
        self.assertEqual(self.send(b64, body)[0], 200)
        for path, want in ((self.cfg["app_apk_file"], self.apk), (self.pub.win_file(), win),
                           (self.pub.beta_apk(), beta), (self.pub.beta_win(), bwin),
                           (os.path.join(self.pub.patch_dir(True), "c" * 16 + ".pvdl"), b"beta-patch")):
            with open(path, "rb") as f:
                self.assertEqual(f.read(), want)
        # a public release later keeps the test build (config-only for it)
        self.assertEqual(self.send(self.envelope(3, self.apk, win=win, beta=beta, beta_patches=bp,
                                                 beta_win=bwin)[0], b"")[0], 200)
        # test build withdrawn: its patches go too
        newer = b"PK" + os.urandom(800)
        self.assertEqual(self.send(self.envelope(4, newer, beta=beta)[0], newer + beta)[0], 200)
        self.assertEqual(os.listdir(self.pub.patch_dir(True)), [])

    def test_size_mismatch_and_config_only(self):
        b64, _ = self.envelope(2, self.apk)
        self.assertEqual(self.send(b64, self.apk[:-1])[1]["error"], "apk_size_mismatch")
        self.assertEqual(self.send(b64, self.apk)[0], 200)
        # same APK, newer config (e.g. server address changed): no upload needed
        b64, _ = self.envelope(3, self.apk)
        self.assertEqual(self.send(b64, b"")[0], 200)
        # config-only with an APK the router does not have
        b64, _ = self.envelope(4, b"PK-other")
        self.assertEqual(self.send(b64, b"")[1]["error"], "apk_required")

    def test_https_end_to_end(self):
        import os, subprocess
        crt, key = os.path.join(self.d, "c.crt"), os.path.join(self.d, "k.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=t"],
                       check=True, capture_output=True)
        cfg = dict(self.cfg, cert_file=crt, key_file=key, key_passphrase="",
                   listen_host="127.0.0.1", listen_port=0)
        httpd = u.make_server(u.Service(FakeRouter(), cfg), cfg)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        cctx = ssl.create_default_context(cafile=crt)
        cctx.check_hostname = False
        b64, env = self.envelope(5, self.apk)
        req = urllib.request.Request("https://127.0.0.1:%d/v1/publish" % port, data=self.apk,
                                     headers={"X-Config": b64,
                                              "Content-Type": "application/octet-stream"})
        with urllib.request.urlopen(req, context=cctx, timeout=10) as r:
            self.assertEqual(json.loads(r.read())["version"], 5)
        with urllib.request.urlopen("https://127.0.0.1:%d/v1/config" % port, context=cctx) as r:
            self.assertEqual(r.read().decode(), env)
        httpd.shutdown()


if __name__ == "__main__":
    unittest.main()


class UsageBase(unittest.TestCase):
    """Renewed users: lifetime totals minus a base made once from the sessions."""
    PROF = [{"user": "25g8282", "profile": "30d-25G", "state": "used",
             "end-time": "2026-10-31 10:00:00"},
            {"user": "25g8282", "profile": "30d-25G", "state": "running-active",
             "end-time": "2026-12-05 19:19:16"}]

    def setUp(self):
        import tempfile, os
        self.path = os.path.join(tempfile.mkdtemp(), "bases.json")

    def router(self):
        old = [("2026-10-01 10:00:00", "20.0GiB", "1.0GiB")]
        return FakeRouter(extra_sessions=old, profiles=[dict(p) for p in self.PROF])

    def test_same_as_sessions_then_no_session_scan(self):
        r = self.router()
        plain = u.build_status(r, "25g8282", "*FE")["current"]["used_bytes"]
        bases = u.UsageBases(self.path)
        first = u.build_status(r, "25g8282", "*FE", bases=bases)["current"]
        self.assertEqual(first["used_bytes"], plain)
        # more traffic in the current profile; the sessions are not read again
        r.data["/user-manager/session"].append(
            {"user": "25g8282", "started": "2026-11-07 20:00:00", "download": "100.0MiB", "upload": "10.0MiB"})
        r.calls.clear()
        again = u.build_status(r, "25g8282", "*FE", bases=u.UsageBases(self.path))["current"]   # after a restart
        self.assertNotIn("/user-manager/session/print", r.calls)
        self.assertEqual(again["used_bytes"], plain + 110 * MiB)
        self.assertEqual(again["used_bytes"], u.build_status(r, "25g8282", "*FE")["current"]["used_bytes"])

    def test_old_sessions_removed_later_change_nothing(self):
        r = self.router()
        bases = u.UsageBases(self.path)
        before = u.build_status(r, "25g8282", "*FE", bases=bases)["current"]["used_bytes"]
        # the cleanup removes the old profile's session; the router's lifetime totals keep it
        totals = r.post("/user-manager/user/monitor", {})[0]
        r.post_monitor_override = totals
        r.data["/user-manager/session"] = [x for x in r.data["/user-manager/session"]
                                           if x["started"] >= "2026-11"]
        self.assertEqual(u.build_status(r, "25g8282", "*FE", bases=bases)["current"]["used_bytes"], before)

    def test_new_profile_new_base(self):
        r = self.router()
        bases = u.UsageBases(self.path)
        u.build_status(r, "25g8282", "*FE", bases=bases)
        r.data["/user-manager/user-profile"][1]["end-time"] = "2027-01-05 19:19:16"   # renewed again
        r.calls.clear()
        u.build_status(r, "25g8282", "*FE", bases=bases)
        self.assertIn("/user-manager/session/print", r.calls)

    def test_counters_reset_never_negative(self):
        r = self.router()
        bases = u.UsageBases(self.path)
        u.build_status(r, "25g8282", "*FE", bases=bases)
        r.post_monitor_override = {"total-download": "0B", "total-upload": "0B"}
        c = u.build_status(r, "25g8282", "*FE", bases=bases)["current"]
        self.assertEqual(c["used_bytes"], 0)

    def test_service_uses_bases_unless_off(self):
        cfg = dict(CFG, usage_bases_file=self.path)
        self.assertIsNotNone(u.Service(FakeRouter(), cfg).bases)
        self.assertIsNone(u.Service(FakeRouter(), dict(cfg, usage_base=False)).bases)


class DedicatedGroup(unittest.TestCase):
    def test_group_only_for_tagged_users(self):
        r = FakeRouter()
        code, body = u.Service(r, CFG).handle("1.1.1.1", "25g8282", "ab12cd")
        self.assertNotIn("group", body)
        r.comment = "o:4 #d12"
        code, body = u.Service(r, CFG).handle("1.1.1.1", "25g8282", "ab12cd")
        self.assertEqual(code, 200)
        self.assertEqual(body["group"], "g6a306d285ca949c3")     # = provision.dedicated_group(12)
        self.assertIsNone(u.user_group("#d12x"))


class AppVersionsTest(unittest.TestCase):
    def test_noted_on_a_good_login_only(self):
        import tempfile
        cfg = dict(CFG, app_versions_file=tempfile.mktemp(), usage_bases_file=tempfile.mktemp())
        svc = u.Service(FakeRouter(), cfg)
        svc.handle("1.1.1.1", "25g8282", "wrong", "android", 120)
        self.assertEqual(svc.versions.all(), {})
        code, _ = svc.handle("1.1.1.1", "25g8282", "ab12cd", "android", 120)
        self.assertEqual(code, 200)
        v = svc.versions.all()["25g8282"]
        self.assertEqual((v["app"], v["build"]), ("android", 120))
        # nonsense is not kept; an old app (no fields) changes nothing
        svc.handle("1.1.1.1", "25g8282", "ab12cd", "ios<script>", 5)
        svc.handle("1.1.1.1", "25g8282", "ab12cd", "windows", "99")
        svc.handle("1.1.1.1", "25g8282", "ab12cd")
        self.assertEqual(svc.versions.all()["25g8282"]["build"], 120)
        # kept in the file
        self.assertEqual(u.AppVersions(cfg["app_versions_file"]).all()["25g8282"]["app"], "android")
        body = svc.internal()
        self.assertEqual(body["versions"]["25g8282"]["build"], 120)
        self.assertIn("android", body["latest"])
        self.assertIsInstance(body["bases"], dict)


class KeepAlive(unittest.TestCase):
    def test_router_reuses_connections(self):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        seen = {"conns": 0}

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                super().setup()
                seen["conns"] += 1

            def _reply(self):
                n = int(self.headers.get("Content-Length") or 0)
                if n:
                    self.rfile.read(n)
                body = b'[{"name":"u"}]'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            do_GET = do_POST = _reply

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            r = u.Router("http://127.0.0.1:%d/rest" % srv.server_address[1], "a", "b")
            for _ in range(5):
                self.assertEqual(r.get("/user-manager/user", name="u"), [{"name": "u"}])
                r.post("/user-manager/user/monitor", {})
            self.assertEqual(seen["conns"], 1)
        finally:
            srv.shutdown()
