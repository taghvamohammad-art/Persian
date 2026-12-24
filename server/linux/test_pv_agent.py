"""Unit tests of pv-agent (no Xray/AWG/router needed)."""

import hashlib
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pv_agent as pa  # noqa: E402
import pvcreds  # noqa: E402


class FakeRadius:
    """RADIUS server: decodes PAP, checks authenticators, records accounting."""

    def __init__(self, secret=b"s3cret", users=None):
        self.secret, self.users = secret, users or {}
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.accounting, self.auth_seen, self.ports = [], [], []
        threading.Thread(target=self.serve, daemon=True).start()

    @staticmethod
    def attrs(body):
        out, i = {}, 0
        while i < len(body):
            t, ln = body[i], body[i + 1]
            out.setdefault(t, []).append(body[i + 2:i + ln])
            i += ln
        return out

    def serve(self):
        while True:
            data, addr = self.sock.recvfrom(4096)
            code, ident, length = struct.unpack("!BBH", data[:4])
            auth, a = data[4:20], self.attrs(data[20:length])
            user = a[1][0].decode()
            if code == 1:
                import hmac
                ma = a[80][0]
                zeroed = data[:length].replace(ma, b"\0" * 16)
                assert hmac.new(self.secret, zeroed, hashlib.md5).digest() == ma, "bad Message-Authenticator"
                enc, plain, last = a[2][0], b"", auth
                for k in range(0, len(enc), 16):
                    key = hashlib.md5(self.secret + last).digest()
                    plain += bytes(x ^ y for x, y in zip(enc[k:k + 16], key))
                    last = enc[k:k + 16]
                password = plain.rstrip(b"\0").decode()
                self.auth_seen.append((user, password))
                rcode = 2 if self.users.get(user) == password else 3
            else:
                expect = hashlib.md5(data[:4] + b"\0" * 16 + data[20:length] + self.secret).digest()
                assert expect == auth, "bad accounting authenticator"
                kind = struct.unpack("!I", a[40][0])[0]
                octets_in = struct.unpack("!I", a[42][0])[0] + (struct.unpack("!I", a[52][0])[0] << 32)
                octets_out = struct.unpack("!I", a[43][0])[0] + (struct.unpack("!I", a[53][0])[0] << 32)
                self.accounting.append((user, kind, a[44][0].decode(), octets_in, octets_out))
                self.ports.append(a[87][0].decode() if 87 in a else None)
                rcode = 5
            resp = struct.pack("!BBH", rcode, ident, 20)
            resp += hashlib.md5(resp + auth + self.secret).digest()
            self.sock.sendto(resp, addr)


class RadiusTests(unittest.TestCase):
    def test_auth_and_accounting(self):
        srv = FakeRadius(users={"25g00001": "abc123"})
        dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dead.bind(("127.0.0.1", 0))        # a "first" server that never answers
        r = pa.Radius([{"host": "127.0.0.1", "secret": "x", "auth_port": dead.getsockname()[1],
                        "acct_port": dead.getsockname()[1]},
                       {"host": "127.0.0.1", "secret": "s3cret", "auth_port": srv.port, "acct_port": srv.port}],
                      "10.0.0.5", "linux1", timeout=0.3)
        self.assertTrue(r.authorize("25g00001", "abc123"))
        self.assertFalse(r.authorize("25g00001", "wrong-and-a-long-password-over-16"))
        self.assertEqual(srv.auth_seen[1][1], "wrong-and-a-long-password-over-16")
        r.account(pa.INTERIM, "25g00001", "sid1", 60, 5 * 2 ** 32 + 7, 9)
        self.assertEqual(srv.accounting[-1], ("25g00001", pa.INTERIM, "sid1", 5 * 2 ** 32 + 7, 9))

    def test_nobody_answers(self):
        dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dead.bind(("127.0.0.1", 0))
        r = pa.Radius([{"host": "127.0.0.1", "secret": "x", "auth_port": dead.getsockname()[1]}],
                      "10.0.0.5", "linux1", timeout=0.2)
        with self.assertRaises(OSError):
            r.authorize("a", "b")


class Creds(unittest.TestCase):
    def test_stable_and_distinct(self):
        self.assertEqual(pvcreds.vless_uuid("25G1", "p"), pvcreds.vless_uuid("25g1 ", "p"))
        self.assertNotEqual(pvcreds.vless_uuid("25g1", "p"), pvcreds.vless_uuid("25g1", "q"))
        self.assertEqual(len(pvcreds.hy2_auth("a", "b")), 32)
        import base64
        self.assertEqual(len(base64.b64decode(pvcreds.ss_key("a", "b"))), 16)
        k = base64.b64decode(pvcreds.awg_private("a", "b"))
        self.assertEqual((k[0] & 7, k[31] & 128, k[31] & 64), (0, 0, 64))
        ip = pvcreds.awg_address("25g00001")
        self.assertTrue(ip.startswith(("10.6", "10.7", "10.8", "10.9", "10.1")))
        self.assertEqual(ip, pvcreds.awg_address("25G00001"))
        # golden values: the apps must produce exactly these
        self.assertEqual(pvcreds.vless_uuid("25g00001", "abc123"), GOLDEN["vless"])
        self.assertEqual(pvcreds.hy2_auth("25g00001", "abc123"), GOLDEN["hy2"])
        self.assertEqual(pvcreds.ss_key("25g00001", "abc123"), GOLDEN["ss"])
        self.assertEqual(pvcreds.awg_private("25g00001", "abc123"), GOLDEN["awg"])
        self.assertEqual(pvcreds.awg_address("25g00001"), GOLDEN["awg_ip"])


GOLDEN = {"vless": "f4faf53d-9ec0-58d6-9711-c9cabcc6e4b5", "hy2": "100720b0c2b0f243637b6979f25c35e7",
          "ss": "kIPsqZJOWdJYPjSbZ7zSrQ==", "awg": "iEOjwrLAGYLR3gCJd8hsCtL+1cqeTz1lO1EWQXlQYlw=",
          "awg_ip": "10.122.173.75"}


class FakeRouter(BaseHTTPRequestHandler):
    users = [{"name": "25g00001", "password": "abc123", "disabled": "false"},
             {"name": "25g00002", "password": "x", "disabled": "true"},
             {"name": "25g00003", "password": "y", "disabled": "false"},
             {"name": "25g00004", "disabled": "false"}]
    profiles = [{"user": "25g00001", "state": "running-active"}, {"user": "25g00002", "state": "running-active"},
                {"user": "25g00003", "state": "waiting"}, {"user": "25g00004", "state": "running-active"}]

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        rows = self.users if self.path.endswith("/user/print") else self.profiles
        body = json.dumps(rows).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class RouterTests(unittest.TestCase):
    def test_allowed_users_and_failover(self):
        httpd = HTTPServer(("127.0.0.1", 0), FakeRouter)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        good = {"name": "um2", "url": "http://127.0.0.1:%d" % httpd.server_address[1], "user": "u", "password": "p"}
        bad = {"name": "um1", "url": "http://127.0.0.1:9", "user": "u", "password": "p"}
        users, source = pa.fetch_users([bad, good])
        self.assertEqual(users, {"25g00001": "abc123", "25g00003": "y"})
        self.assertEqual(source, "um2")
        httpd.shutdown()


class FakeXray:
    def __init__(self):
        self.users, self.pending = {}, {}

    def restart(self, users, if_changed=False):
        self.users = dict(users)

    def apply(self, old, new):
        self.users = dict(new)
        return True

    def alive(self):
        return True

    def traffic(self):
        out, self.pending = self.pending, {}
        return out


class XrayRestartTests(unittest.TestCase):
    def test_agent_restart_does_not_restart_unchanged_xray(self):
        from unittest import mock
        tmp = tempfile.mkdtemp()
        tpl = {"inbounds": [{"tag": "vless-vision", "protocol": "vless", "settings": {"clients": []}}]}
        with open(os.path.join(tmp, "t.json"), "w") as f:
            json.dump(tpl, f)
        x = pa.Xray({"template": os.path.join(tmp, "t.json"), "config": os.path.join(tmp, "c.json"),
                    "inbounds": {"vless-vision": "vless-vision"}})
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            return mock.Mock(returncode=0)
        with mock.patch.object(pa.subprocess, "run", run):
            x.restart({"25g00001": "a"}, if_changed=True)          # no config yet: restart
            self.assertEqual(sum("restart" in c for c in calls), 1)
            x.restart({"25g00001": "a"}, if_changed=True)          # same: left running
            self.assertEqual(sum("restart" in c for c in calls), 1)
            x.restart({"25g00002": "b"}, if_changed=True)          # users changed: restart
            self.assertEqual(sum("restart" in c for c in calls), 2)


    def test_supervised_xray(self):
        """No systemd (container on a MikroTik): the agent runs Xray itself."""
        tmp = tempfile.mkdtemp()
        tpl = {"inbounds": [{"tag": "vless-vision", "protocol": "vless", "settings": {"clients": []}}]}
        with open(os.path.join(tmp, "t.json"), "w") as f:
            json.dump(tpl, f)
        fake = os.path.join(tmp, "xray")
        with open(fake, "w") as f:
            f.write("#!/bin/sh\nexec sleep 60\n")
        os.chmod(fake, 0o755)
        x = pa.Xray({"template": os.path.join(tmp, "t.json"), "config": os.path.join(tmp, "c.json"),
                    "inbounds": {"vless-vision": "vless-vision"}, "bin": fake, "supervise": True})
        try:
            self.assertFalse(x.alive())
            x.restart({"25g00001": "a"}, if_changed=True)
            first = x.proc
            self.assertTrue(x.alive())
            x.restart({"25g00001": "a"}, if_changed=True)          # same users, running: kept
            self.assertIs(x.proc, first)
            first.kill()
            first.wait()
            self.assertFalse(x.alive())
            x.restart({"25g00001": "a"}, if_changed=True)          # died: started again
            self.assertTrue(x.alive())
            self.assertIsNot(x.proc, first)
        finally:
            if x.proc:
                x.proc.kill()
                x.proc.wait()


class AgentTests(unittest.TestCase):
    def setUp(self):
        self._fetch = pa.fetch_users

    def tearDown(self):
        pa.fetch_users = self._fetch

    def make(self, radius_users):
        srv = FakeRadius(users=radius_users)
        tmp = tempfile.mkdtemp()
        cfg = {"routers": [], "state": os.path.join(tmp, "state.json"), "min_start": 0,
               "radius": {"servers": [{"host": "127.0.0.1", "secret": "s3cret", "auth_port": srv.port,
                                       "acct_port": srv.port}], "nas_ip": "10.0.0.5"}}
        agent = pa.Agent(cfg)
        agent.xray = FakeXray()
        return agent, srv

    def test_maintenance_only_users(self):
        agent, srv = self.make({})
        tmp = tempfile.mkdtemp()
        agent.cfg["only_users_file"] = os.path.join(tmp, "only-users")
        users = {"Mohammad": "a", "25g00001": "b"}
        self.assertEqual(agent.allowed_now(users), users)            # no file: everyone
        with open(agent.cfg["only_users_file"], "w") as f:
            f.write("mohammad\n")
        self.assertEqual(agent.allowed_now(users), {"Mohammad": "a"})
        os.remove(agent.cfg["only_users_file"])
        self.assertEqual(agent.allowed_now(users), users)

    def test_session_lifecycle(self):
        agent, srv = self.make({"25g00001": "abc123"})
        router_users = {"25g00001": "abc123"}
        pa.fetch_users = lambda routers, dedicated=None: (router_users, "um1")
        agent.sync_users()
        self.assertEqual(agent.xray.users, router_users)
        agent.xray.pending = {"25g00001": [100, 2000]}
        agent.account(agent.collect(), now=1000)
        kinds = [(k, i, o) for u, k, s, i, o in srv.accounting]
        self.assertEqual(kinds, [(pa.START, 100, 2000), (pa.INTERIM, 100, 2000)])
        agent.xray.pending = {"25g00001": [1, 1]}
        agent.account(agent.collect(), now=1060)
        self.assertEqual(srv.accounting[-1][1:], (pa.INTERIM, srv.accounting[0][2], 101, 2001))
        agent.account({}, now=1060 + pa.IDLE_STOP + 1)
        self.assertEqual(srv.accounting[-1][1], pa.STOP)
        self.assertEqual(agent.state["sessions"], {})

    def test_session_ended_by_user_manager_is_cut(self):
        """User Manager ended our session (Um Limits Reached): it cannot tell
        us, so we ask; the session stops, the user is out and cut. Never by
        asking RADIUS again during a session (shared-users would refuse him
        because of his own session)."""
        agent, srv = self.make({"25g00001": "abc123"})
        pa.fetch_users = lambda routers, dedicated=None: ({"25g00001": "abc123"}, "um1")
        agent.sync_users()
        cut, asked = [], []
        agent.cut = lambda names, now=None: cut.append(set(names))
        ended = {}
        real = pa.session_states
        pa.session_states = lambda routers, sids: (asked.append(sorted(sids)), (dict(ended), set(sids), "127.0.0.1"))[1]
        try:
            agent.xray.pending = {"25g00001": [100, 2000]}
            agent.account(agent.collect(), now=1000)
            sid = agent.state["sessions"]["25g00001"]["sid"]
            agent.xray.pending = {"25g00001": [1, 1]}
            agent.account(agent.collect(), now=1000 + pa.CLOSED_CHECK_EVERY)
            self.assertEqual(asked[-1], [sid])
            self.assertEqual(cut, [])
            ended[sid] = "um-limits-reached"
            agent.xray.pending = {"25g00001": [1, 1]}
            agent.account(agent.collect(), now=1000 + 2 * pa.CLOSED_CHECK_EVERY)
        finally:
            pa.session_states = real
        self.assertEqual(agent.state["sessions"], {})
        self.assertIn("25g00001", agent.state["blocked"])
        self.assertEqual(cut, [{"25g00001"}])
        self.assertEqual(len(srv.auth_seen), 1)                     # RADIUS asked only at the start

    def test_session_missing_in_user_manager_is_over(self):
        """An exhausted user: User Manager takes our Start but keeps no
        session (and ignores the interim updates): after 5 minutes it is over."""
        agent, srv = self.make({"25g00001": "abc123"})
        pa.fetch_users = lambda routers, dedicated=None: ({"25g00001": "abc123"}, "um1")
        agent.sync_users()
        cut = []
        agent.cut = lambda names, now=None: cut.append(set(names))
        real = pa.session_states
        pa.session_states = lambda routers, sids: ({}, set(), "127.0.0.1")
        try:
            for t in (1000, 1000 + pa.CLOSED_CHECK_EVERY, 1000 + 2 * pa.CLOSED_CHECK_EVERY):
                agent.xray.pending = {"25g00001": [1000, 1000]}
                agent.account(agent.collect(), now=t)
                if t - 1000 < pa.SESSION_MISSING_AFTER:
                    self.assertEqual(cut, [])
            agent.xray.pending = {"25g00001": [1, 1]}
            agent.account(agent.collect(), now=1000 + 3 * pa.CLOSED_CHECK_EVERY)
            self.assertEqual(cut, [{"25g00001"}])
            # another router answered the query (the accounting went elsewhere): never
            agent2, srv2 = self.make({"25g00002": "x"})
            pa.fetch_users = lambda routers, dedicated=None: ({"25g00002": "x"}, "um1")
            agent2.sync_users()
            cut2 = []
            agent2.cut = lambda names, now=None: cut2.append(set(names))
            pa.session_states = lambda routers, sids: ({}, set(), "10.9.9.9")
            for t in range(1000, 2000, 120):
                agent2.xray.pending = {"25g00002": [1000, 1000]}
                agent2.account(agent2.collect(), now=t)
            self.assertEqual(cut2, [])
        finally:
            pa.session_states = real

    def test_awg_counter_failure_does_not_bill_twice(self):
        """One failed read of AmneziaWG's counters: the next round counts what
        moved since the last good read, not the peer's whole total again."""
        agent, srv = self.make({})

        class Awg:
            now = {}

            def transfer(self):
                if self.now is None:
                    raise RuntimeError("awg: busy")
                return dict(self.now)

        agent.xray = None
        agent.awg = Awg()
        agent.awg_peers = {"K": ("25G00001", "10.64.1.2/32")}
        key = "25g00001|amneziawg"
        agent.awg.now = {"K": (1000, 5000)}
        self.assertEqual(agent.collect(), {key: [1000, 5000]})
        agent.awg.now = None
        self.assertEqual(agent.collect(), {})
        agent.awg.now = {"K": (1100, 5700)}
        self.assertEqual(agent.collect(), {key: [100, 700]})       # what moved meanwhile, once
        agent.awg.now = {"K": (10, 20)}                            # interface made again: from zero
        self.assertEqual(agent.collect(), {key: [10, 20]})

    def test_ended_user_stays_out_until_his_profiles_change(self):
        agent, srv = self.make({})
        users = {"25g00001": "a"}
        pa.fetch_users = lambda routers, dedicated=None: (dict(users), "um1")
        pa.PROFILES.clear()
        pa.PROFILES["25g00001"] = "*1:running"
        t0 = time.time()
        agent.state["blocked"] = {"25g00001": t0 - pa.BLOCK_RETRY - 10}
        agent.state["ended"] = {"25g00001": [t0 - pa.BLOCK_RETRY - 10, "*1:running"]}
        self.assertEqual(agent.allowed_now(users), {})                  # nothing changed: still out
        pa.PROFILES["25g00001"] = "*1:used|*2:waiting"                  # charged
        self.assertEqual(agent.allowed_now(users), users)
        self.assertNotIn("25g00001", agent.state["ended"])
        # a plain RADIUS rejection: the short retry as before
        agent.state["blocked"] = {"25g00001": t0 - pa.BLOCK_RETRY - 10}
        self.assertEqual(agent.allowed_now(users), users)

    def test_closed_sessions_query(self):
        calls = []
        real = pa.rest_post
        pa.rest_post = lambda r, path, body, timeout=30: (calls.append((path, body)), [
            {"acct-session-id": "a", "active": "false", "terminate-cause": "um-limits-reached"},
            {"acct-session-id": "b", "active": "true"}])[1]
        try:
            self.assertEqual(pa.closed_sessions([{"url": "x"}], ["b", "a"]), {"a": "um-limits-reached"})
            self.assertEqual(pa.closed_sessions([{"url": "x"}], []), {})
        finally:
            pa.rest_post = real
        self.assertEqual(calls[0][1][".query"], ["acct-session-id=a", "acct-session-id=b", "#|"])

    def test_radius_unreachable_is_in_the_status(self):
        agent, srv = self.make({"25g00001": "abc123"})
        agent.radius.servers[0]["acct_port"] = agent.radius.servers[0]["auth_port"] = 9   # nobody there
        agent.radius.timeout = 0.2 if hasattr(agent.radius, "timeout") else None
        pa.fetch_users = lambda routers, dedicated=None: ({"25g00001": "abc123"}, "um1")
        agent.sync_users()
        agent.xray.pending = {"25g00001": [100, 2000]}
        agent.account(agent.collect(), now=1000)
        r = agent.state["radius"]
        self.assertEqual(r["err_at"], 1000)
        self.assertNotIn("ok_at", r)
        self.assertIn("25g00001", agent.state["sessions"])          # kept for the next round

    def test_removed_user_is_cut(self):
        agent, srv = self.make({})
        users = {"25g00001": "a", "25g00002": "b"}
        pa.fetch_users = lambda routers, dedicated=None: (dict(users), "um1")
        agent.sync_users()
        cut = []
        agent.cut = lambda names, now=None: cut.append(set(names))
        del users["25g00002"]                                        # profile used up
        agent.sync_users()
        self.assertEqual(cut, [{"25g00002"}])

    def test_cut_closes_the_users_addresses(self):
        agent, srv = self.make({})
        agent.state["ips"] = {"25g00001": {"5.6.7.8": 1000, "9.9.9.9": 1}}
        calls = []
        real = pa.subprocess.run
        pa.subprocess.run = lambda cmd, **kw: calls.append(cmd)
        try:
            self.assertEqual(agent.cut({"25G00001"}, now=1100), ["5.6.7.8"])
        finally:
            pa.subprocess.run = real
        self.assertEqual(calls, [["ss", "-K", "dst", "5.6.7.8", "sport", "=", ":443"]])
        log = "2026/12/21 10:00:00.1 from tcp:5.6.7.8:1234 accepted tcp:x:443 [vless-xhttp >> direct] email: 25G00001@vless-xhttp\n"
        self.assertEqual(pa.FROM_RE.search(log).groups(), ("5.6.7.8", "25G00001@vless-xhttp"))

    def test_one_session_per_user(self):
        """The app spreads a connection over several protocols (the pool); User
        Manager ends sessions over the shared-users limit and their traffic is
        lost, so all of a user's protocols go into one session."""
        agent, srv = self.make({"25g00001": "abc123"})
        pa.fetch_users = lambda routers, dedicated=None: ({"25g00001": "abc123"}, "um1")
        agent.sync_users()
        agent.xray.pending = {"25g00001@vless-vision": [10, 100], "25g00001@hy2": [5, 50000]}
        agent.account(agent.collect(), now=1000)
        self.assertEqual(len(srv.auth_seen), 1)                    # asked once for the user
        self.assertEqual(set(agent.state["sessions"]), {"25g00001"})
        self.assertEqual({p for p in srv.ports}, {"hy2"})          # the protocol with most traffic
        sids = {s for u, k, s, i, o in srv.accounting}
        self.assertEqual(len(sids), 1)
        self.assertEqual(srv.accounting[-1][3:], (15, 50100))       # both protocols counted
        agent.xray.pending = {"25g00001@vless-xhttp": [1, 2], "25g00001@ss": [3, 4]}
        agent.account(agent.collect(), now=1060)
        self.assertEqual(srv.accounting[-1][3:], (19, 50106))
        self.assertEqual(len({s for u, k, s, i, o in srv.accounting}), 1)
        self.assertEqual(pa.split_email("25G00001@vless-cdn"), ("25g00001", "vless-cdn"))
        self.assertEqual(pa.split_email("plain"), ("plain", "xray"))
        clients = pa.xray_clients("vless", {"25G00001": "abc123"}, "vless-xhttp")
        self.assertEqual(clients[0]["email"], "25g00001@vless-xhttp")

    def test_status_file_counts_online_users_per_protocol(self):
        agent, srv = self.make({})
        log_path = os.path.join(os.path.dirname(agent.state_path), "access.log")
        agent.cfg["access_log"] = log_path
        agent.cfg["status_file"] = os.path.join(os.path.dirname(agent.state_path), "status.json")
        with open(log_path, "w") as f:
            for _ in range(pa.ONLINE_MIN_HITS):          # real use: several connections each
                f.write("2026/11/09 20:11:23.6 from tcp:1.2.3.4:5 accepted tcp:a:443 [vless-vision >> direct] email: 25G00001\n"
                        "2026/11/09 20:11:24.6 from tcp:1.2.3.4:6 accepted tcp:b:443 [hy2 -> direct] email: 25g00002@hy2\n"
                        "2026/11/09 20:11:25.6 from tcp:1.2.3.4:7 accepted tcp:c:443 [vless-vision >> direct] email: 25g00003\n")
            # a probe only (another server's user trying this one): not online here
            f.write("2026/11/09 20:11:26.6 from tcp:1.2.3.4:8 accepted tcp:d:443 [vless-vision >> direct] email: 25g00004\n"
                    "2026/11/09 20:11:26.7 from tcp:1.2.3.4:9 accepted tcp:d:443 [vless-xhttp >> direct] email: 25g00004@vless-xhttp\n")
        st = agent.write_status(1000)
        self.assertEqual(st["by_protocol"], {"vless-vision": 2, "hy2": 1})
        self.assertEqual(st["users_online"], 3)
        self.assertEqual(st["protocols"], [])                             # FakeXray: none known
        self.assertEqual(os.path.getsize(log_path), 0)                    # emptied after reading
        with open(agent.cfg["status_file"]) as f:
            self.assertEqual(json.load(f)["by_protocol"]["hy2"], 1)
        st = agent.write_status(1000 + pa.ONLINE_WINDOW + 1)              # nobody seen since
        self.assertEqual(st["users_online"], 0)

    def test_user_trying_every_protocol_counts_once(self):
        """The app probes all protocols when connecting: only the one it stays on counts."""
        agent, srv = self.make({})
        log_path = os.path.join(os.path.dirname(agent.state_path), "access.log")
        agent.cfg["access_log"] = log_path
        agent.cfg["status_file"] = os.path.join(os.path.dirname(agent.state_path), "status.json")

        def lines(*protos):
            with open(log_path, "a") as f:
                for p in protos:
                    f.write("2026/11/09 20:11:23.6 from tcp:1.2.3.4:5 accepted tcp:a:443 "
                            "[%s >> direct] email: 25g00001@%s\n" % (p, p))

        lines("vless-vision", "vless-xhttp", "ss", "hy2", "vless-xhttp", "vless-xhttp")
        st = agent.write_status(1000)                 # same round: the most used wins
        self.assertEqual(st["users_online"], 1)
        self.assertEqual([o["protocol"] for o in st["online"]], ["vless-xhttp"])
        lines("vless-vision")
        st = agent.write_status(1030)                 # later round: the one still in use wins
        self.assertEqual(st["by_protocol"], {"vless-vision": 1})

    def test_old_seen_state_is_read(self):
        agent, srv = self.make({})
        agent.cfg["access_log"] = os.path.join(os.path.dirname(agent.state_path), "none.log")
        agent.cfg["status_file"] = os.path.join(os.path.dirname(agent.state_path), "status.json")
        agent.state["seen"] = {"25g00001|hy2": [990, pa.ONLINE_MIN_HITS]}
        st = agent.write_status(1000)
        self.assertEqual(st["by_protocol"], {"hy2": 1})

    def test_probe_traffic_opens_no_user_manager_session(self):
        """The app tries every protocol of every server when connecting: a few KB
        each. Those must not take the user's shared-users slot in User Manager."""
        agent, srv = self.make({"25g00001": "abc123"})
        agent.cfg["min_start"] = pa.MIN_START
        pa.fetch_users = lambda routers, dedicated=None: ({"25g00001": "abc123"}, "um1")
        agent.sync_users()
        agent.account({"25g00001|hy2": [3000, 5000]}, now=1000)          # a probe
        self.assertEqual(srv.accounting, [])
        self.assertEqual(agent.state["sessions"], {})
        agent.account({}, now=1000 + pa.IDLE_STOP + 1)                   # and nothing after it
        self.assertEqual(agent.state["pending"], {})
        agent.account({"25g00001|ss": [40000, 30000]}, now=2000)         # real use builds up
        agent.account({"25g00001|ss": [20000, 30000]}, now=2060)
        kinds = [(k, i, o) for u, k, s, i, o in srv.accounting]
        self.assertEqual(kinds, [(pa.START, 60000, 60000), (pa.INTERIM, 60000, 60000)])   # nothing lost

    def test_rejected_user_is_removed(self):
        agent, srv = self.make({})                         # User Manager says no (e.g. volume used up)
        router_users = {"25g00001": "abc123"}
        pa.fetch_users = lambda routers, dedicated=None: (router_users, "um1")
        agent.sync_users()
        agent.xray.pending = {"25g00001": [1, 1]}
        agent.account(agent.collect())
        self.assertIn("25g00001", agent.state["blocked"])
        agent.sync_users()
        self.assertEqual(agent.xray.users, {})
        self.assertEqual(srv.accounting, [])



class StaticPeerTests(unittest.TestCase):
    """The router's backup-tunnel peer stays when the users change."""

    def test_static_peer_kept_and_address_reserved(self):
        calls = []
        state = {"peers": {"OLDUSER=": "10.70.0.9", "ROUTER=": "10.64.0.2"}}
        awg = pa.Awg({"static": {"ROUTER=": "10.64.0.2"}}, {})

        def run(*args, input=None):
            calls.append(args)
            if args[:3] == ("show", "awg0", "peers"):
                return "\n".join(state["peers"])
            if args[0] == "pubkey":
                return "PUB-" + input.strip()[:6]
            return ""
        awg._run = run
        orig = pvcreds.awg_address
        pvcreds.awg_address = lambda n: "10.64.0.2" if n == "clash" else orig(n)
        try:
            want = awg.apply({"alice": "pw", "clash": "pw"})
        finally:
            pvcreds.awg_address = orig
        self.assertEqual([v[0] for v in want.values()], ["alice"])          # router address is not given away
        removed = [a[3] for a in calls if a[-1:] == ("remove",)]
        self.assertEqual(removed, ["OLDUSER="])
        self.assertFalse(any(a[3] == "ROUTER=" for a in calls if a[0] == "set"))

if __name__ == "__main__":
    unittest.main()


SS_SAMPLE = """0      0      203.0.113.5:443     5.200.1.10:51234
	 cubic wscale:8,7 rto:320 rtt:110.5/20.1 mss:1388 cwnd:10 bytes_sent:900000 bytes_acked:850000 segs_out:700 data_segs_out:650 send 1.0Mbps delivery_rate 4.2Mbps retrans:0/13 rcv_space:14600
0      0      [::ffff:203.0.113.5]:443     [::ffff:5.200.1.11]:40000
	 cubic rtt:95/10 bytes_acked:300000 data_segs_out:250 delivery_rate 812Kbps app_limited retrans:0/2
0      0      203.0.113.5:443     5.200.1.12:50000
	 cubic rtt:100/10 bytes_acked:700000 data_segs_out:600 delivery_rate 4.2Mbps retrans:0/1
0      0      203.0.113.5:443     5.200.1.13:50001
	 cubic rtt:100/10 bytes_acked:700000 data_segs_out:600 delivery_rate 4.2Mbps retrans:0/1
0      0      203.0.113.5:443     5.200.1.14:50002
	 cubic rtt:100/10 busy:1000ms rwnd_limited:800ms(80.0%) bytes_acked:700000 data_segs_out:600 delivery_rate 150Kbps
0      0      203.0.113.5:443     8.8.8.8:1234
	 cubic rtt:5/1 bytes_acked:9000000 data_segs_out:7000 delivery_rate 90Mbps
"""


class SpeedTests(unittest.TestCase):
    def isps(self):
        m = pa.IspMap(path=tempfile.mktemp(), fetch=lambda asn: ["5.200.0.0/16"] if asn == 197207 else [])
        m.refresh(1000)
        return m

    def test_parse_ss(self):
        c = pa.parse_ss(SS_SAMPLE)
        self.assertEqual([x["ip"] for x in c], ["5.200.1.10", "5.200.1.11", "5.200.1.12", "5.200.1.13",
                                                "5.200.1.14", "8.8.8.8"])
        self.assertAlmostEqual(c[4]["rwnd_pct"], 80.0)
        self.assertAlmostEqual(c[0]["rate"], 4200)
        self.assertEqual(c[0]["retrans"], 13)
        self.assertEqual(c[0]["acked"], 850000)
        self.assertAlmostEqual(c[0]["rtt"], 110.5)
        self.assertTrue(c[1].get("app_limited"))
        self.assertAlmostEqual(c[1]["rate"], 812)

    def test_isp_map(self):
        m = self.isps()
        self.assertEqual(m.isp("5.200.9.9"), "همراه اول")
        self.assertIsNone(m.isp("8.8.8.8"))

    def test_slow_operator_and_back(self):
        rate = {"v": "4.2Mbps"}
        text = lambda: SS_SAMPLE.replace("4.2Mbps", rate["v"])   # noqa: E731
        state = {}
        w = pa.SpeedWatch(isps=self.isps(), run=text, state=state)
        t = 1_000_000.0
        # a day of normal speed (a few samples each hour)
        for h in range(5):
            for k in range(4):
                out = w.round(t + h * 3600 + k * 60, background=False)
        mci = out["همراه اول"]
        self.assertEqual(mci["conns"], 5)
        self.assertIsNone(mci["slow_since"])
        self.assertEqual(mci["base_kbps"], 4200)
        # throttled: everyone of the operator at 300 kbps for ten minutes
        rate["v"] = "300Kbps"
        t2 = t + 6 * 3600
        for k in range(12):
            out = w.round(t2 + k * 60, background=False)
        self.assertIsNotNone(out["همراه اول"]["slow_since"])
        self.assertLess(out["همراه اول"]["kbps"], 1050)
        # normal again
        rate["v"] = "4Mbps"
        for k in range(12, 30):
            out = w.round(t2 + k * 60, background=False)
        self.assertIsNone(out["همراه اول"]["slow_since"])
        self.assertNotIn("8.8.8.8", json.dumps(out))        # not an Iranian operator: not counted

    def test_one_slow_phone_is_not_the_operator(self):
        """One user of the operator, slow (weak signal), at night: no alert.
        A phone that cannot take more (receive window) is not counted at all."""
        one = """0      0      203.0.113.5:443     5.200.1.10:51234
	 cubic rtt:110/20 bytes_acked:850000 data_segs_out:650 delivery_rate %s retrans:0/13
0      0      203.0.113.5:443     5.200.1.14:50002
	 cubic rtt:100/10 busy:1000ms rwnd_limited:800ms(80.0%%) bytes_acked:700000 data_segs_out:600 delivery_rate 100Kbps
"""
        rate = {"v": "4.2Mbps"}
        state = {}
        w = pa.SpeedWatch(isps=self.isps(), run=lambda: one % rate["v"], state=state)
        t = 1_000_000.0
        for h in range(5):
            for k in range(4):
                out = w.round(t + h * 3600 + k * 60, background=False)
        self.assertEqual(out["همراه اول"]["base_kbps"], 4200)       # the rwnd-limited phone left out
        rate["v"] = "200Kbps"
        for k in range(12):
            out = w.round(t + 6 * 3600 + k * 60, background=False)
        self.assertLess(out["همراه اول"]["kbps"], 1050)              # shown as it is
        self.assertIsNone(out["همراه اول"]["slow_since"])            # but one user: no alert


class AbuseWatchTests(unittest.TestCase):
    """Who did what the server drops (the bot tells the admin)."""

    def test_kinds(self):
        self.assertEqual(pa.abuse_kind("1.2.3.4", 25), "mail")
        self.assertEqual(pa.abuse_kind("1.2.3.4", "445"), "worm")
        self.assertEqual(pa.abuse_kind("94.158.245.9", 443, "94.158.245.0/24"), "provider")
        self.assertIsNone(pa.abuse_kind("192.168.1.1", 443))          # the phone's home network
        self.assertEqual(pa.abuse_kind("tracker.example.org", 6881), "torrent")

    def test_xray_and_awg_counted_over_the_window(self):
        state = {"abuse_cursor": None}
        journal = ("kernel: pv-egress:mail IN=awg0 OUT=eth0 SRC=10.64.1.2 DST=1.2.3.4 PROTO=TCP DPT=25\n" * 15
                   + "kernel: pv-egress:rate IN=awg0 OUT=eth0 SRC=10.64.9.9 DST=5.6.7.8 PROTO=UDP DPT=53\n"
                   + "-- cursor: s=abc\n")
        w = pa.AbuseWatch(state, "94.158.245.0/24", journal=lambda cursor: journal)
        log = ("2026/12/21 10:00:00 from tcp:5.6.7.8:1234 accepted tcp:1.2.3.4:25 "
               "[vless-vision -> block] email: 25g00001\n") * 10 + \
              ("2026/12/21 10:00:00 from tcp:5.6.7.8:1234 accepted tcp:192.168.1.1:80 "
               "[vless-xhttp -> block] email: 25g00002\n") * 50
        now = 1_800_000_000
        w.from_access_log(log, now)
        w.from_kernel({"10.64.1.2": "25G00001", "10.64.9.9": "other"}, now)
        self.assertEqual(state["abuse_cursor"], "s=abc")
        rep = w.report(now + 60)
        self.assertEqual(rep, {"25g00001": {"mail": 25}})              # 10 Xray + 15 AmneziaWG
        self.assertNotIn("25g00002", rep)                              # home network: not counted
        self.assertNotIn("other", rep)                                 # 1: under the minimum
        self.assertEqual(w.report(now + pa.ABUSE_WINDOW + 1), {})     # the window passed
        self.assertNotIn("abuse", state.get("abuse", {}))
