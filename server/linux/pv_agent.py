#!/usr/bin/env python3
"""pv-agent: keeps a Linux VPN server in step with MikroTik User Manager.

Every minute it
  1. reads the users from User Manager (REST; first router, else the second),
  2. lets in exactly the users that are enabled and have a running profile:
     Xray inbounds (VLESS Reality / XHTTP, Hysteria2, Shadowsocks-2022) and
     AmneziaWG peers, with credentials derived from username + password,
  3. reports each user's traffic to User Manager over RADIUS accounting
     (after an Access-Request, so User Manager's own limits decide), the
     way a MikroTik NAS does: volume and days stay in one place. Each
     protocol gets its own accounting session (NAS-Port-Id = protocol), so
     User Manager's sessions show who used how much, on which server
     (NAS-Identifier) and over which protocol.

Standard library only (Ubuntu's python3). Config: /etc/pv-agent/config.json.
"""

import base64
import copy
import hashlib
import hmac
import http.client
import json
import logging
import os
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pvcreds  # noqa: E402

log = logging.getLogger("pv-agent")

CONFIG = "/etc/pv-agent/config.json"
# 2026/11/09 20:11:23.649858 from tcp:1.2.3.4:59426 accepted tcp:x:443 [vless-vision >> direct] email: 25g00001
import re as _re  # noqa: E402
ACCESS_RE = _re.compile(r"\[([\w.-]+) (?:>>|->) [^\]]*\] email: (\S+)")
# where a user comes from (to close his connections when he may no longer be here)
FROM_RE = _re.compile(r"from (?:tcp:|udp:)?\[?([0-9a-fA-F.:]+?)\]?:\d+ accepted .*? email: (\S+)")
CUT_WINDOW = 900              # seconds: the addresses a user came from lately
CLOSED_CHECK_EVERY = 120      # seconds: User Manager asked which of our sessions it ended
SESSION_MISSING_AFTER = 300   # seconds after Start: a session User Manager does not have is over


def xray_email(name, tag):
    """One Xray user per inbound ("name@tag"), so traffic is counted per protocol."""
    return "%s@%s" % (name.lower(), tag)


def split_email(email):
    """(user, protocol) from an Xray email; older plain emails count as "xray"."""
    name, sep, tag = email.lower().rpartition("@")
    return (name, tag) if sep and name else (email.lower(), "xray")
ACCESS_LOG = "/var/log/xray/access.log"

# ---------------------------------------------------------------- abuse watch
# Users whose device does what gets a server suspended (a virus sending
# mail, scanning, a worm; torrents): the server already drops it (Xray's
# block rules, AmneziaWG's pv-egress), this tells the bot who it was.
# Xray: access-log lines routed to "block"; AmneziaWG: kernel log lines of
# pv-egress (logged at most 2 a second per user).
# 2026/12/21 10:00:00 from tcp:5.6.7.8:1234 accepted tcp:1.2.3.4:25 [vless-vision -> block] email: 25g00001
BLOCK_RE = _re.compile(r"accepted (?:tcp|udp):(\S+):(\d+) \[[\w.-]+ (?:>>|->) block\] email: (\S+)")
# ... pv-egress:mail IN=awg0 OUT=eth0 SRC=10.64.12.34 DST=1.2.3.4 ... DPT=25 ...
EGRESS_RE = _re.compile(r"pv-egress:(\w+) .*?SRC=([\d.]+)")
ABUSE_WINDOW = 600            # seconds counted
ABUSE_REPORT_MIN = 20         # this many in the window: the user is in the status (the bot tells the admin)
MAIL_PORTS = {25, 465, 587}
WORM_PORTS = {23, 135, 136, 137, 138, 139, 445, 2323}


def abuse_kind(host, port, wan_net=None):
    """What a blocked connection was: mail, worm, provider (the server's
    own network), torrent, or None (a private address: phones look for
    their home network; not counted)."""
    import ipaddress
    port = int(port)
    if port in MAIL_PORTS:
        return "mail"
    if port in WORM_PORTS:
        return "worm"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "torrent"                     # a name: only the bittorrent rule blocks those
    if wan_net:
        try:
            if ip in ipaddress.ip_network(wan_net, strict=False):
                return "provider"
        except ValueError:
            pass
    if ip.is_private or ip.is_multicast or ip.is_link_local:
        return None
    return "torrent"


class AbuseWatch:
    """Counts per user and kind over the last ABUSE_WINDOW seconds."""

    def __init__(self, state, wan_net=None, journal=None):
        self.state = state
        self.wan_net = wan_net
        self.journal = journal or self._journal

    def _journal(self, cursor):
        cmd = ["journalctl", "-k", "-o", "cat", "--no-pager", "--show-cursor", "--grep", "pv-egress:"]
        cmd += ["--after-cursor", cursor] if cursor else ["--since", "-2min"]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
        return out

    def add(self, user, kind, now, n=1):
        if not user or not kind:
            return
        rows = self.state.setdefault("abuse", {}).setdefault(user.lower(), {}).setdefault(kind, [])
        if rows and now - rows[-1][0] < 60:
            rows[-1][1] += n
        else:
            rows.append([int(now), n])

    def from_access_log(self, text, now):
        for m in BLOCK_RE.finditer(text):
            self.add(split_email(m.group(3))[0], abuse_kind(m.group(1), m.group(2), self.wan_net), now)

    def from_kernel(self, users_by_ip, now):
        try:
            out = self.journal(self.state.get("abuse_cursor"))
        except (OSError, subprocess.TimeoutExpired):
            return
        for line in out.splitlines():
            if line.startswith("-- cursor:"):
                self.state["abuse_cursor"] = line.split(":", 1)[1].strip()
                continue
            m = EGRESS_RE.search(line)
            if m:
                self.add(users_by_ip.get(m.group(2)), m.group(1), now)

    def report(self, now):
        """{user: {kind: count}} of the users at or over ABUSE_REPORT_MIN."""
        out = {}
        abuse = self.state.setdefault("abuse", {})
        for user in list(abuse):
            kinds = {}
            for kind in list(abuse[user]):
                rows = [r for r in abuse[user][kind] if now - r[0] < ABUSE_WINDOW]
                if rows:
                    abuse[user][kind] = rows
                    kinds[kind] = sum(r[1] for r in rows)
                else:
                    del abuse[user][kind]
            if not abuse[user]:
                del abuse[user]
            elif max(kinds.values()) >= ABUSE_REPORT_MIN:
                out[user] = kinds
        return out
STATUS_FILE = "/var/lib/pv-agent/status.json"
ONLINE_WINDOW = 180      # a user seen in the last 3 minutes counts as connected
# ...with real use, not only the app's probes (a probe of another server, or
# the diagnostics' probe of every server, showed the user on two servers): a
# user's hits on this server, all protocols together, in the window. A hit is
# an Xray connection or 16 KB through AmneziaWG; a probe of every protocol
# makes about one each.
ONLINE_MIN_HITS = 5
IDLE_STOP = 300          # seconds without traffic before the accounting session is closed
MIN_START = 100 * 1024   # bytes before a User Manager session is opened: the app's probes of
                         # every protocol and server are a few KB and must not take a
                         # shared-users slot (a 1-user account would be refused elsewhere)
BLOCK_RETRY = 120        # a user User Manager rejected is asked again after this long
                         # (often only a session elsewhere still closing: retry soon)
ONLY_USERS = "/etc/pv-agent/only-users"   # maintenance: release tool «فقط تسترها»
XRAY_RESTART_GAP = 120   # at most one fallback restart of Xray per this many seconds


# ====================================================================== RADIUS

ACCESS_REQUEST, ACCESS_ACCEPT, ACCESS_REJECT = 1, 2, 3
ACCOUNTING_REQUEST, ACCOUNTING_RESPONSE = 4, 5
START, STOP, INTERIM = 1, 2, 3


def _attr(t, value):
    if isinstance(value, int):
        value = struct.pack("!I", value & 0xFFFFFFFF)
    elif isinstance(value, str):
        value = value.encode("utf-8")
    return struct.pack("!BB", t, len(value) + 2) + value


def _ip(addr):
    return socket.inet_aton(addr)


def pap(password, secret, authenticator):
    p = password.encode("utf-8")
    p += b"\0" * (-len(p) % 16 or (16 if not p else 0))
    out, last = b"", authenticator
    for i in range(0, len(p), 16):
        block = bytes(a ^ b for a, b in zip(p[i:i + 16], hashlib.md5(secret + last).digest()))
        out += block
        last = block
    return out


class Radius:
    """A small RADIUS client: several servers, first one that answers wins."""

    def __init__(self, servers, nas_ip, nas_id, timeout=3.0):
        self.servers = servers            # [{"host", "secret", "auth_port", "acct_port"}]
        self.nas_ip, self.nas_id, self.timeout = nas_ip, nas_id, timeout
        self.down = {}

    def _order(self):
        """Servers that answered lately first; one that timed out waits 60 s."""
        now = time.time()
        fresh = [s for s in self.servers if self.down.get(s["host"] + str(s.get("acct_port")), 0) < now]
        return fresh or list(self.servers)

    def _exchange(self, code, attrs, acct):
        last = None
        for srv in self._order():
            secret = srv["secret"].encode()
            ident = secrets.randbelow(256)
            if code == ACCOUNTING_REQUEST:
                body = b"".join(attrs)
                length = 20 + len(body)
                auth = hashlib.md5(struct.pack("!BBH", code, ident, length) + b"\0" * 16 + body + secret).digest()
            else:
                auth = os.urandom(16)
                # Message-Authenticator (RFC 3579): RouterOS 7.16+ drops
                # Access-Requests without it (BlastRADIUS protection)
                body = b"".join(attrs(secret, auth)) + struct.pack("!BB", 80, 18) + b"\0" * 16
                length = 20 + len(body)
                draft = struct.pack("!BBH", code, ident, length) + auth + body
                mac = hmac.new(secret, draft, hashlib.md5).digest()
                body = body[:-16] + mac
            packet = struct.pack("!BBH", code, ident, length) + auth + body
            port = srv.get("acct_port", 1813) if acct else srv.get("auth_port", 1812)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(self.timeout)
            try:
                for _ in range(2):
                    s.sendto(packet, (srv["host"], port))
                    try:
                        data, _ = s.recvfrom(4096)
                    except socket.timeout:
                        continue
                    if len(data) < 20 or data[1] != ident:
                        continue
                    check = hashlib.md5(data[:4] + auth + data[20:] + secret).digest()
                    if check != data[4:20]:
                        log.warning("radius %s: bad response authenticator", srv["host"])
                        continue
                    return data[0], srv["host"]
                self.down[srv["host"] + str(srv.get("acct_port"))] = time.time() + 60
            except OSError as e:
                last = e
            finally:
                s.close()
        raise OSError("no RADIUS server answered (%s)" % last if last else "no RADIUS server answered")

    def _common(self, user, sid=None, port=None):
        a = [_attr(1, user), _attr(4, _ip(self.nas_ip)), _attr(32, self.nas_id),
             _attr(61, 5), _attr(6, 2)]
        if sid:
            a.append(_attr(44, sid))
        if port:
            a.append(_attr(87, port))           # NAS-Port-Id: the protocol
        return a

    def authorize(self, user, password):
        """True (accept) / False (reject); OSError when nobody answers."""
        def attrs(secret, auth):
            return self._common(user) + [_attr(2, pap(password, secret, auth)), _attr(31, "pv-agent")]
        code, _ = self._exchange(ACCESS_REQUEST, attrs, acct=False)
        return code == ACCESS_ACCEPT

    def account(self, kind, user, sid, seconds=0, octets_in=0, octets_out=0, address=None, port=None):
        a = self._common(user, sid, port) + [_attr(40, kind), _attr(46, int(seconds)),
                                        _attr(42, octets_in), _attr(52, octets_in >> 32),
                                        _attr(43, octets_out), _attr(53, octets_out >> 32)]
        if address:
            a.append(_attr(8, _ip(address)))
        code, host = self._exchange(ACCOUNTING_REQUEST, a, acct=True)
        if code != ACCOUNTING_RESPONSE:
            raise OSError("unexpected RADIUS answer %d" % code)
        return host


# ====================================================================== User Manager over REST

class RouterError(Exception):
    pass


class PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to the router, trusted only if its certificate has the pinned
    SHA-256 (routers use self-signed certificates); checked before any
    credentials are sent."""

    def __init__(self, host, pin, timeout):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        super().__init__(host, timeout=timeout, context=ctx)
        self.pin = pin.lower().replace(":", "")

    def connect(self):
        super().connect()
        cert = self.sock.getpeercert(binary_form=True)
        if not self.pin or hashlib.sha256(cert).hexdigest() != self.pin:
            self.close()
            raise RouterError("router certificate does not match the pin")


PROFILES = {}            # user (lower) -> his profiles and their states, from the last user list
LIMIT_BLOCK = 24 * 3600  # an ended session keeps the user out at most this long (or until his profiles change)


def users_from(router, timeout=60, dedicated=None):
    """{username: password} of the users allowed right now on one router."""
    url = urllib.parse.urlsplit(router["url"])
    token = base64.b64encode(("%s:%s" % (router["user"], router["password"])).encode()).decode()

    def post(path, body):
        if url.scheme == "https":
            conn = PinnedHTTPS(url.netloc, router.get("pin", ""), timeout)
        else:
            conn = http.client.HTTPConnection(url.netloc, timeout=timeout)
        try:
            conn.request("POST", url.path.rstrip("/") + "/rest" + path, body=json.dumps(body),
                         headers={"Content-Type": "application/json", "Authorization": "Basic " + token})
            r = conn.getresponse()
            data = r.read()
            if r.status != 200:
                raise RouterError("%s: HTTP %d %s" % (router.get("name", url.netloc), r.status, data[:200]))
            return json.loads(data or b"[]")
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise RouterError("%s: %s" % (router.get("name", url.netloc), e))
        finally:
            conn.close()

    users = post("/user-manager/user/print", {".proplist": "name,password,disabled,comment"})
    profiles = post("/user-manager/user-profile/print", {".proplist": ".id,user,state"})
    # each user's profiles now: a user out for an ended session comes back
    # as soon as these change (charged, renewed)
    sig = {}
    for p in profiles:
        sig.setdefault(str(p.get("user", "")).lower(), []).append("%s:%s" % (p.get(".id"), p.get("state")))
    PROFILES.clear()
    PROFILES.update({u: "|".join(sorted(v)) for u, v in sig.items()})
    # a waiting profile starts on the user's first login (our RADIUS
    # Access-Request), so a newly sold user must be let in to start it
    running = {str(p.get("user", "")).lower() for p in profiles
               if str(p.get("state", "")).startswith(("running", "waiting"))}
    allowed = {}
    for u in users:
        name = str(u.get("name", ""))
        if not name or str(u.get("disabled", "false")) == "true" or name.lower() not in running:
            continue
        if not u.get("password"):
            continue          # the agent's router account cannot read passwords
        if not for_this_server(u.get("comment"), dedicated):
            continue
        allowed[name] = u["password"]
    return allowed


# A reseller with a server of his own: the bot tags each of his users
# "#d<reseller id>" in the User Manager comment. His server lets in only
# them; every shared server leaves them out.
DEDICATED_TAG = _re.compile(r"(?:^|\s)#d(\d+)(?=\s|$)")


def dedicated_of(comment):
    """The reseller id of a user's dedicated server, or None (shared)."""
    m = DEDICATED_TAG.search(str(comment or ""))
    return int(m.group(1)) if m else None


def for_this_server(comment, dedicated):
    """dedicated: this server's reseller id, or None for a shared server."""
    return dedicated_of(comment) == (int(dedicated) if dedicated is not None else None)


def rest_post(router, path, body, timeout=30):
    """One REST call to a User Manager router (as users_from does)."""
    url = urllib.parse.urlsplit(router["url"])
    token = base64.b64encode(("%s:%s" % (router["user"], router["password"])).encode()).decode()
    if url.scheme == "https":
        conn = PinnedHTTPS(url.netloc, router.get("pin", ""), timeout)
    else:
        conn = http.client.HTTPConnection(url.netloc, timeout=timeout)
    try:
        conn.request("POST", url.path.rstrip("/") + "/rest" + path, body=json.dumps(body),
                     headers={"Content-Type": "application/json", "Authorization": "Basic " + token})
        r = conn.getresponse()
        data = r.read()
        if r.status != 200:
            raise RouterError("%s: HTTP %d %s" % (router.get("name", url.netloc), r.status, data[:200]))
        return json.loads(data or b"[]")
    except (OSError, ValueError, http.client.HTTPException) as e:
        raise RouterError("%s: %s" % (router.get("name", url.netloc), e))
    finally:
        conn.close()


def session_states(routers, sids):
    """What User Manager knows of our sessions: ({session id: terminate
    cause} of those it ended itself (its limit reached, closed by hand: it
    cannot tell us, no Disconnect-Message to this server), the ids it has at
    all, the router's address). One query for all."""
    sids = sorted(sids)
    if not sids:
        return {}, set(), None
    q = ["acct-session-id=%s" % x for x in sids] + ["#|"] * (len(sids) - 1)
    errors = []
    for r in routers:
        try:
            rows = rest_post(r, "/user-manager/session/print",
                             {".proplist": "acct-session-id,active,terminate-cause", ".query": q})
            ended = {str(x.get("acct-session-id")): str(x.get("terminate-cause") or "")
                     for x in rows if str(x.get("active", "true")).lower() == "false"}
            return ended, {str(x.get("acct-session-id")) for x in rows}, urllib.parse.urlsplit(r["url"]).hostname
        except RouterError as e:
            errors.append(str(e))
    raise RouterError("; ".join(errors))


def closed_sessions(routers, sids):
    """{session id: terminate cause} of our sessions User Manager ended."""
    return session_states(routers, sids)[0]


def fetch_users(routers, dedicated=None):
    errors = []
    for r in routers:
        try:
            return users_from(r, dedicated=dedicated), r.get("name", r["url"])
        except RouterError as e:
            errors.append(str(e))
    raise RouterError("; ".join(errors))


# ====================================================================== Xray

def xray_clients(protocol, users, tag=None):
    """Inbound client list for {username: password}."""
    out = []
    for name, pw in sorted(users.items()):
        email = xray_email(name, tag) if tag else name.lower()
        if protocol == "vless":
            out.append({"id": pvcreds.vless_uuid(name, pw), "email": email, "flow": ""})
        elif protocol == "vless-vision":
            out.append({"id": pvcreds.vless_uuid(name, pw), "email": email, "flow": "xtls-rprx-vision"})
        elif protocol == "hysteria":
            out.append({"auth": pvcreds.hy2_auth(name, pw), "email": email})
        elif protocol == "shadowsocks":
            out.append({"password": pvcreds.ss_key(name, pw), "email": email})
    return out


class Xray:
    def __init__(self, cfg):
        self.bin = cfg.get("bin", "/usr/local/bin/xray")
        self.api = cfg.get("api", "127.0.0.1:10085")
        self.template = cfg["template"]           # full config with empty client lists
        self.config = cfg.get("config", "/usr/local/etc/xray/config.json")
        self.inbounds = cfg["inbounds"]           # {tag: "vless-vision" | "vless" | "hysteria" | "shadowsocks"}
        self.service = cfg.get("service", "xray")
        self.last_restart = 0.0
        # no systemd (a container on a MikroTik): the agent runs Xray itself
        self.supervise = bool(cfg.get("supervise"))
        self.assets = cfg.get("assets", "")
        self.proc = None

    def alive(self):
        if not self.supervise:
            return True
        return self.proc is not None and self.proc.poll() is None

    def _run_own(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
        env = dict(os.environ, **({"XRAY_LOCATION_ASSET": self.assets} if self.assets else {}))
        self.proc = subprocess.Popen([self.bin, "run", "-config", self.config], env=env)

    def _cli(self, command, *args, timeout=30):
        p = subprocess.run([self.bin, "api", command, "-s", self.api] + list(args),
                           capture_output=True, text=True, timeout=timeout)
        if p.returncode != 0:
            raise RuntimeError((p.stderr or p.stdout).strip()[:300])
        return p.stdout

    def _template(self):
        with open(self.template) as f:
            return json.load(f)

    def _fill(self, ib, users):
        kind = self.inbounds[ib["tag"]]
        key = "users" if kind == "hysteria" else "clients"
        ib.setdefault("settings", {})[key] = xray_clients(kind, users, ib["tag"])
        return ib

    def inbound(self, tag, users):
        """The template's inbound `tag` with these users (for "xray api adu")."""
        ib = next(i for i in self._template()["inbounds"] if i.get("tag") == tag)
        return self._fill(copy.deepcopy(ib), users)

    def render(self, users):
        cfg = self._template()
        for ib in cfg.get("inbounds", []):
            if ib.get("tag") in self.inbounds:
                self._fill(ib, users)
        return cfg

    def write(self, users):
        cfg = self.render(users)
        tmp = self.config + ".tmp"
        with open(tmp, "w") as f:
            json.dump(cfg, f, indent=1)
        os.replace(tmp, self.config)

    def running_same(self, users):
        """Xray already runs with exactly this config (an agent restart or
        update must not cut everyone's connection for nothing)."""
        try:
            with open(self.config) as f:
                on_disk = json.load(f)
        except (OSError, ValueError):
            return False
        if on_disk != json.loads(json.dumps(self.render(users))):
            return False
        if self.supervise:
            return self.alive()
        try:
            return subprocess.run(["systemctl", "is-active", "--quiet", self.service],
                                  check=False, timeout=30).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def restart(self, users, if_changed=False):
        if if_changed and self.running_same(users):
            log.info("xray already runs with these %d users; not restarted", len(users))
            return
        self.write(users)
        if self.supervise:
            self._run_own()
        else:
            subprocess.run(["systemctl", "restart", self.service], check=False, timeout=60)
        self.last_restart = time.time()

    def apply(self, old, new):
        """Change the running Xray from user set old to new without dropping
        everyone; falls back to a (rate-limited) restart. True if in step."""
        added = {k: v for k, v in new.items() if old.get(k) != v}
        removed = [k for k in old if k not in new or old[k] != new[k]]
        if not added and not removed:
            return True
        try:
            for tag, kind in self.inbounds.items():
                if removed:
                    try:
                        self._cli("rmu", "-tag=" + tag, *[xray_email(n, tag) for n in removed])
                    except RuntimeError as e:
                        if "not found" not in str(e).lower():
                            raise
                if added:
                    doc = {"inbounds": [self.inbound(tag, added)]}
                    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
                        json.dump(doc, f)
                    try:
                        self._cli("adu", f.name)
                    finally:
                        os.unlink(f.name)
            self.write(new)               # the next restart starts from the right set
            return True
        except (RuntimeError, subprocess.TimeoutExpired, OSError) as e:
            log.warning("xray api: %s", e)
            if time.time() - self.last_restart >= XRAY_RESTART_GAP:
                log.info("restarting xray with %d users", len(new))
                self.restart(new)
                return True
            return False

    def traffic(self):
        """{email: [uplink, downlink]} since the previous call."""
        try:
            out = self._cli("statsquery", "-pattern", "user>>>", "-reset")
        except (RuntimeError, subprocess.TimeoutExpired, OSError) as e:
            log.warning("xray stats: %s", e)
            return {}
        data = json.loads(out or "{}")
        result = {}
        for st in data.get("stat", []) or []:
            parts = st.get("name", "").split(">>>")
            if len(parts) == 4 and parts[0] == "user":
                pair = result.setdefault(parts[1], [0, 0])
                pair[0 if parts[3] == "uplink" else 1] += int(st.get("value", 0) or 0)
        return result


# ====================================================================== AmneziaWG

class Awg:
    def __init__(self, cfg, keycache):
        self.iface = cfg.get("iface", "awg0")
        self.bin = cfg.get("bin", "awg")
        self.cache = keycache                 # {private: public}
        # peers that are not users, e.g. the main router's backup tunnel: {public key: address}
        self.static = dict(cfg.get("static") or {})

    def _run(self, *args, input=None):
        p = subprocess.run([self.bin] + list(args), capture_output=True, text=True, input=input, timeout=30)
        if p.returncode != 0:
            raise RuntimeError((p.stderr or p.stdout).strip()[:300])
        return p.stdout

    def public(self, private):
        pub = self.cache.get(private)
        if not pub:
            pub = self._run("pubkey", input=private + "\n").strip()
            self.cache[private] = pub
        return pub

    def peers(self, users):
        """{public key: (username, address)} for the allowed users; a username
        whose address is already taken (hash collision) is left out."""
        out, used = {}, {a: "(static)" for a in self.static.values()}
        for name in sorted(users, key=str.lower):
            addr = pvcreds.awg_address(name)
            if addr in used:
                log.warning("awg address %s of %s already used by %s", addr, name, used[addr])
                continue
            used[addr] = name
            out[self.public(pvcreds.awg_private(name, users[name]))] = (name, addr)
        return out

    def apply(self, users):
        want = self.peers(users)
        addrs = {pub: v[1] for pub, v in want.items()}
        addrs.update(self.static)
        have = set(self._run("show", self.iface, "peers").split())
        for pub in have - set(addrs):
            self._run("set", self.iface, "peer", pub, "remove")
        for pub in set(addrs) - have:
            self._run("set", self.iface, "peer", pub, "allowed-ips", addrs[pub] + "/32")
        return want

    def handshakes(self):
        """{public key: unix time of the latest handshake} (0 = never)."""
        out = {}
        for line in self._run("show", self.iface, "latest-handshakes").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                out[parts[0]] = int(parts[1])
        return out

    def transfer(self):
        """{public key: (received, sent)} as counted by the interface (cumulative)."""
        out = {}
        for line in self._run("show", self.iface, "transfer").splitlines():
            parts = line.split()
            if len(parts) == 3:
                out[parts[0]] = (int(parts[1]), int(parts[2]))
        return out


# ====================================================================== the loop

# ---------------------------------------------------------------- speed per ISP
#
# A filter rarely blocks a server's address outright any more: it slows it
# down, for one operator at a time. The kernel already measures every TCP
# connection (ss -ti); grouped by the users' operator this shows when one
# operator's speed to this server falls for everyone at once (a user's own
# bad line is one connection, not all of them). The bot reads the result
# from the status page and tells the admin.

ISP_ASNS = {                       # operator -> its autonomous systems
    "همراه اول": [197207], "ایرانسل": [44244], "مخابرات": [58224], "رایتل": [57218],
    "شاتل": [31549], "آسیاتک": [43754], "پارس‌آنلاین": [16322], "مبین‌نت": [50810],
}
ISP_FILE = "/var/lib/pv-agent/isp-prefixes.json"
ISP_REFRESH = 7 * 86400
PREFIX_URL = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS%d"
SPEED_PORT = 443
SPEED_WINDOW = 10 * 60             # "now": the last 10 minutes
SPEED_HISTORY = 24 * 3600          # the normal speed of an operator: the last day
SPEED_MIN_BYTES = 200_000          # a connection that carried something
SLOW_RATIO, BACK_RATIO = 0.25, 0.5 # below a quarter of normal: slow; back above half: normal
SLOW_FLOOR_KBPS = 300              # without a normal yet: this slow is slow anyway
SLOW_MIN_USERS = 3                 # slow only when this many users of the operator were measured (one
                                   # phone with a weak signal is not the operator)
RWND_LIMITED_PCT = 50              # waiting on the phone (receive window) this much of the time: the
                                   # phone or its app is slow, not the operator


def _rate_kbps(text):
    m = _re.match(r"([\d.]+)([KMG]?)bps", text)
    if not m:
        return None
    return float(m.group(1)) * {"": 0.001, "K": 1, "M": 1000, "G": 1_000_000}[m.group(2)]


def parse_ss(text):
    """Connections of `ss -tinH state established`: peer address and the
    kernel's measurements (delivery rate, RTT, retransmitted segments)."""
    out, cur = [], None
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            parts = line.split()
            if len(parts) < 4:
                cur = None
                continue
            peer = parts[3]
            host = peer.rsplit(":", 1)[0].strip("[]")
            if host.startswith("::ffff:"):
                host = host[7:]
            cur = {"ip": host, "peer": peer}
            out.append(cur)
            continue
        if cur is None:
            continue
        info = line.split()
        for i, tok in enumerate(info):
            if tok.startswith("rtt:"):
                try:
                    cur["rtt"] = float(tok[4:].split("/")[0])
                except ValueError:
                    pass
            elif tok.startswith("bytes_acked:"):
                cur["acked"] = int(tok.split(":")[1])
            elif tok.startswith("data_segs_out:"):
                cur["segs"] = int(tok.split(":")[1])
            elif tok.startswith("retrans:"):
                try:
                    cur["retrans"] = int(tok.split("/")[-1])
                except ValueError:
                    pass
            elif tok == "delivery_rate" and i + 1 < len(info):
                cur["rate"] = _rate_kbps(info[i + 1])
            elif tok == "app_limited":
                cur["app_limited"] = True
            elif tok.startswith("rwnd_limited:") and "(" in tok:
                try:
                    cur["rwnd_pct"] = float(tok.split("(", 1)[1].rstrip(")%"))
                except ValueError:
                    pass
    return out


def _median(xs):
    xs = sorted(xs)
    n = len(xs)
    return 0 if not n else (xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2)


class IspMap:
    """IP address -> operator, from the prefixes the operators announce
    (RIPE, refreshed weekly; the last copy is kept when RIPE does not answer)."""

    def __init__(self, path=ISP_FILE, fetch=None):
        self.path = path
        self.fetch = fetch or self._fetch
        self.nets = {}                 # first octet -> [(network int, mask int, name)]
        self.loaded = 0

    @staticmethod
    def _fetch(asn):
        with urllib.request.urlopen(PREFIX_URL % asn, timeout=20) as r:
            data = json.load(r)
        return [x["prefix"] for x in data.get("data", {}).get("prefixes", []) if ":" not in x.get("prefix", "")]

    def refresh(self, now):
        saved = {}
        try:
            with open(self.path) as f:
                saved = json.load(f)
        except (OSError, ValueError):
            pass
        if not saved.get("isps") or now - saved.get("time", 0) > ISP_REFRESH:
            got = {}
            for name, asns in ISP_ASNS.items():
                try:
                    got[name] = [p for asn in asns for p in self.fetch(asn)]
                except Exception as e:   # noqa: BLE001 - keep the last copy
                    log.warning("isp prefixes %s: %s", name, e)
                    got[name] = saved.get("isps", {}).get(name, [])
            if any(got.values()):
                saved = {"time": now, "isps": got}
                try:
                    os.makedirs(os.path.dirname(self.path), exist_ok=True)
                    with open(self.path + ".tmp", "w") as f:
                        json.dump(saved, f)
                    os.replace(self.path + ".tmp", self.path)
                except OSError as e:
                    log.warning("isp prefixes file: %s", e)
        self.nets = {}
        for name, prefixes in saved.get("isps", {}).items():
            for pfx in prefixes:
                try:
                    addr, bits = pfx.split("/")
                    bits = int(bits)
                    net = struct.unpack("!I", socket.inet_aton(addr))[0]
                except (ValueError, OSError):
                    continue
                mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
                net &= mask
                first = [net >> 24] if bits >= 8 else range((net >> 24), (net >> 24) + (1 << (8 - bits)))
                for o in first:
                    self.nets.setdefault(o, []).append((net, mask, name))
        self.loaded = now

    def isp(self, ip):
        try:
            x = struct.unpack("!I", socket.inet_aton(ip))[0]
        except OSError:
            return None
        best = None
        for net, mask, name in self.nets.get(x >> 24, ()):
            if x & mask == net and (best is None or mask > best[0]):
                best = (mask, name)
        return best[1] if best else None


class SpeedWatch:
    """Each round: the speed of every busy connection to SPEED_PORT, by
    operator. A connection limited by the sender (app_limited: the user is
    not downloading much) says nothing about the network and is skipped."""

    def __init__(self, isps=None, run=None, state=None):
        self.isps = isps or IspMap()
        self.run = run or (lambda: subprocess.run(
            ["ss", "-tinH", "state", "established", "( sport = :%d )" % SPEED_PORT],
            capture_output=True, text=True, timeout=20).stdout)
        self.state = state if state is not None else {}   # kept in the agent's state file
        self.samples = {}              # operator -> [(time, median kbps, connections)]

    def round(self, now, background=True):
        if now - self.isps.loaded > 86400 and not getattr(self, "_refreshing", False):
            # RIPE may be slow: the users' accounting does not wait for it
            self.isps.loaded = now
            if background:
                self._refreshing = True

                def refresh():
                    try:
                        self.isps.refresh(now)
                    finally:
                        self._refreshing = False
                import threading
                threading.Thread(target=refresh, daemon=True).start()
            else:
                self.isps.refresh(now)
        conns = parse_ss(self.run())
        groups = {}
        for c in conns:
            name = self.isps.isp(c["ip"])
            if name:
                groups.setdefault(name, []).append(c)
        hist = self.state.setdefault("speed_hist", {})        # operator -> [[hour, p75 kbps]]
        status = self.state.setdefault("speed_slow", {})      # operator -> since
        out = {}
        for name in set(groups) | set(self.samples):
            cs = groups.get(name, [])
            measured = [c for c in cs if c.get("rate") and c.get("acked", 0) >= SPEED_MIN_BYTES
                        and not c.get("app_limited") and c.get("rwnd_pct", 0) < RWND_LIMITED_PCT]
            busy = [c["rate"] for c in measured]
            segs = sum(c.get("segs", 0) for c in cs)
            retr = sum(c.get("retrans", 0) for c in cs)
            samples = [x for x in self.samples.get(name, []) if now - x[0] < SPEED_WINDOW]
            if busy:
                samples.append((now, _median(busy), len(busy), sorted({c["ip"] for c in measured})))
            self.samples[name] = samples
            if not cs and not samples:
                continue
            cur = _median([x[1] for x in samples]) if samples else None
            # the normal speed: the best hours of the last day (not this window)
            hours = [h for h in hist.get(name, []) if now - h[0] * 3600 < SPEED_HISTORY]
            base = _median([h[1] for h in hours]) if len(hours) >= 3 else None
            hour = int(now // 3600)
            if busy and len(samples) >= 3 and status.get(name) is None:
                rates = sorted(x[1] for x in samples)
                p75 = rates[(len(rates) * 3) // 4]
                if hours and hours[-1][0] == hour:
                    hours[-1][1] = max(hours[-1][1], p75)
                else:
                    hours.append([hour, p75])
            hist[name] = hours[-24:]
            slow = status.get(name)
            if cur is not None and len(samples) >= 5:
                limit = base * SLOW_RATIO if base and base >= 4 * SLOW_FLOOR_KBPS else SLOW_FLOOR_KBPS
                back = base * BACK_RATIO if base and base >= 4 * SLOW_FLOOR_KBPS else 2 * SLOW_FLOOR_KBPS
                users = len({ip for x in samples for ip in (x[3] if len(x) > 3 else ())})
                if slow is None and cur < limit and users >= SLOW_MIN_USERS:
                    slow = status[name] = int(now)
                    log.warning("speed: %s slow (%d kbps, normal %s)", name, cur, base and int(base))
                elif slow is not None and cur >= back:
                    slow = None
                    status.pop(name, None)
                    log.info("speed: %s normal again (%d kbps)", name, cur)
            out[name] = {"kbps": None if cur is None else int(cur), "base_kbps": None if base is None else int(base),
                         "rtt_ms": int(_median([c["rtt"] for c in cs if c.get("rtt")])) if cs else None,
                         "retrans_pct": round(100.0 * retr / segs, 1) if segs else None,
                         "conns": len(cs), "users": len({c["ip"] for c in cs}),
                         "slow_since": slow}
        return out


class Agent:
    def __init__(self, cfg):
        self.cfg = cfg
        self.state_path = cfg.get("state", "/var/lib/pv-agent/state.json")
        self.state = self._load()
        r = cfg["radius"]
        self.radius = Radius(r["servers"], r["nas_ip"], r.get("nas_identifier", "pv-linux"))
        self.xray = Xray(cfg["xray"]) if cfg.get("xray") else None
        self.awg = Awg(cfg["awg"], self.state.setdefault("awg_keys", {})) if cfg.get("awg") else None
        self.users = {}              # what the servers currently let in
        self.first = True
        self.speed = SpeedWatch(state=self.state) if cfg.get("speed", True) else None
        self.abuse = AbuseWatch(self.state, cfg.get("wan_net"))

    def _load(self):
        try:
            with open(self.state_path) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def save(self):
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.state, f)
        os.replace(tmp, self.state_path)

    # ---------------------------------------------------------------- users

    def allowed_now(self, from_router):
        """Router's list minus users User Manager rejected a short while ago,
        and, in maintenance (only-users file), everyone not listed."""
        blocked = self.state.setdefault("blocked", {})
        ended = self.state.setdefault("ended", {})      # user -> [time, his profiles then]
        now = time.time()
        for name in [n for n, t in blocked.items() if now - t > BLOCK_RETRY]:
            if name in ended and now - ended[name][0] < LIMIT_BLOCK \
                    and PROFILES.get(name, ended[name][1]) == ended[name][1]:
                continue           # User Manager ended his session and nothing changed since
            del blocked[name]
            ended.pop(name, None)
        only = self.only_users()
        return {n: p for n, p in from_router.items()
                if n.lower() not in blocked and (only is None or n.lower() in only)}

    def only_users(self):
        """Maintenance: the usernames (one per line) still let in; None when
        the file is absent. Everyone else is taken off Xray and AmneziaWG, so
        their apps move to SSTP until the file is removed."""
        path = self.cfg.get("only_users_file", ONLY_USERS)
        try:
            with open(path) as f:
                return {l.strip().lower() for l in f if l.strip()}
        except OSError:
            return None

    def sync_users(self):
        try:
            users, source = fetch_users(self.cfg["routers"], self.cfg.get("dedicated"))
        except RouterError as e:
            log.warning("user list unavailable, keeping the current one: %s", e)
            if self.xray and not self.xray.alive() and os.path.exists(self.xray.config):
                self.xray._run_own()          # with the users it last had
            return
        new = self.allowed_now(users)
        if self.xray:
            if self.first or not self.xray.alive():
                if not self.first:
                    log.warning("xray had stopped; started again")
                self.xray.restart(new, if_changed=True)
            elif not self.xray.apply(self.users, new):
                return             # try again next round with the old set as "current"
        if self.awg:
            try:
                self.awg_peers = self.awg.apply(new)
            except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:
                log.warning("awg: %s", e)
        self.source = source
        if new.keys() != self.users.keys():
            log.info("%d users allowed (from %s)", len(new), source)
        gone = {n.lower() for n in self.users} - {n.lower() for n in new}
        if gone and not self.first:
            self.cut(gone)
        self.users = new
        self.first = False

    def block(self, name):
        self.state.setdefault("blocked", {})[name.lower()] = time.time()
        log.info("User Manager rejected %s: removed for now", name)

    def radius_result(self, ok, err=None, now=None):
        """Whether RADIUS reached User Manager (in the status: the bot warns
        when it has not for a while - the users' traffic is then not counted)."""
        r = self.state.setdefault("radius", {})
        now = int(now or time.time())
        if ok:
            r["ok_at"] = now
        else:
            r["err_at"], r["err"] = now, str(err)[:200]

    def cut(self, names, now=None):
        """Ends the open connections of users who may no longer be here
        (volume or time over, disabled, rejected): Xray keeps a removed user's
        open connections, so they are closed by the addresses he came from in
        the last minutes (AmneziaWG: removing the peer is enough)."""
        now = now or time.time()
        ips = self.state.get("ips", {})
        addrs = sorted({ip for n in names for ip, t in (ips.get(n.lower()) or {}).items()
                        if now - t < CUT_WINDOW})
        for ip in addrs:
            try:
                subprocess.run(["ss", "-K", "dst", ip, "sport", "=", ":443"], capture_output=True, timeout=10)
            except (OSError, subprocess.TimeoutExpired) as e:
                log.warning("cut %s: %s", ip, e)
        if addrs:
            log.info("cut %s (%d addresses)", ", ".join(sorted(names)), len(addrs))
        return addrs

    # ---------------------------------------------------------------- traffic

    def collect(self):
        """{"username lower|protocol": [in, out]} since the last round."""
        total = {}
        if self.xray:
            for email, (up, down) in self.xray.traffic().items():
                t = total.setdefault("%s|%s" % split_email(email), [0, 0])
                t[0] += up
                t[1] += down
        if self.awg:
            try:
                now = self.awg.transfer()
            except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:
                # the last good counters stay: with them gone, the next round
                # would bill every peer's whole total again
                log.warning("awg transfer: %s (counted in the next round)", e)
                return total
            prev = self.state.setdefault("awg_transfer", {})
            peers = getattr(self, "awg_peers", {})
            for pub, (rx, tx) in now.items():
                if pub not in peers:
                    continue
                p_rx, p_tx = prev.get(pub, (0, 0))
                d_rx, d_tx = (rx - p_rx, tx - p_tx) if rx >= p_rx and tx >= p_tx else (rx, tx)
                if d_rx or d_tx:
                    t = total.setdefault(peers[pub][0].lower() + "|amneziawg", [0, 0])
                    t[0] += d_rx           # received by the server = sent by the user
                    t[1] += d_tx
            self.state["awg_transfer"] = {k: list(v) for k, v in now.items()}
        return total

    def account(self, traffic, now=None):
        now = now or time.time()
        sessions = self.state.setdefault("sessions", {})
        names = {n.lower(): n for n in self.users}
        pending = self.state.setdefault("pending", {})   # key -> [in, out, last]: below MIN_START
        for key in [k for k, p in pending.items() if now - p[2] > IDLE_STOP]:
            del pending[key]                                # a probe and nothing after it
        # One accounting session per user, whatever protocols carry the traffic:
        # the app spreads one connection over several (the pool), and User
        # Manager allows only "shared users" sessions at a time - the others it
        # ends (um-simultaneous-sessions) and their traffic was never counted.
        per_user = {}
        for key, (up, down) in traffic.items():
            user, _, proto = key.partition("|")
            u = per_user.setdefault(user, [0, 0, {}])
            u[0] += up
            u[1] += down
            u[2][proto] = u[2].get(proto, 0) + up + down
        for user, (up, down, by_proto) in per_user.items():
            key = user
            proto = max(by_proto, key=by_proto.get)
            name = names.get(user, user)
            s = sessions.get(key)
            if s is None:
                p = pending.setdefault(key, [0, 0, now])
                p[0] += up
                p[1] += down
                p[2] = now
                if p[0] + p[1] < self.cfg.get("min_start", MIN_START):
                    continue
                up, down = p[0], p[1]
                del pending[key]
                password = self.users.get(name)
                if password is not None:
                    try:
                        ok = self.radius.authorize(name, password)
                        self.radius_result(True, now=now)
                        if not ok:
                            self.block(name)
                            continue
                    except OSError as e:
                        self.radius_result(False, e, now)
                        log.warning("radius authorize %s: %s (letting the user in)", name, e)
                s = sessions[key] = {"sid": "pv%x%s" % (int(now), secrets.token_hex(3)), "name": name,
                                     "proto": proto or "xray", "start": now, "in": 0, "out": 0, "last": now,
                                     "started": False}
            s["in"] += up
            s["out"] += down
            s["last"] = now
        rejected = set()
        # sessions User Manager ended itself (volume or time over): no more
        # accounting for them, the user out and cut
        if sessions and now - self.state.get("closed_checked", 0) >= CLOSED_CHECK_EVERY:
            try:
                ended, known, host = session_states(self.cfg.get("routers") or [],
                                                    [x["sid"] for x in sessions.values()])
                self.state["closed_checked"] = now
            except RouterError as e:
                log.warning("closed sessions: %s", e)
                ended, known, host = {}, None, None
            for key, s in list(sessions.items()):
                # a session that router took our Start for but does not have
                # (an exhausted user: it ends it at once): the same
                if known is not None and host and s.get("acct_host") == host and s["started"] \
                        and s["sid"] not in known and now - s["start"] >= SESSION_MISSING_AFTER:
                    ended[s["sid"]] = "not in User Manager"
                if s["sid"] in ended:
                    log.info("User Manager ended %s's session (%s)", s["name"], ended[s["sid"]] or "?")
                    self.block(s["name"])
                    # out until his profiles change (a charge, a renewal), not
                    # only BLOCK_RETRY: each return was minutes of free use
                    self.state.setdefault("ended", {})[s["name"].lower()] = [
                        now, PROFILES.get(s["name"].lower(), "")]
                    rejected.add(s["name"])
                    del sessions[key]
        for key, s in list(sessions.items()):
            idle = now - s["last"] > IDLE_STOP
            kind = STOP if idle else (INTERIM if s["started"] else START)
            port = s.get("proto")
            try:
                s["acct_host"] = self.radius.account(kind, s["name"], s["sid"], now - s["start"], s["in"],
                                                     s["out"], port=port)
                if kind == START:
                    s["started"] = True
                    # the traffic before Start goes in the first interim update
                    self.radius.account(INTERIM, s["name"], s["sid"], now - s["start"], s["in"], s["out"],
                                        port=port)
                if idle:
                    del sessions[key]
                self.radius_result(True, now=now)
            except OSError as e:
                self.radius_result(False, e, now)
                log.warning("radius accounting %s: %s (kept for the next round)", s["name"], e)
        if rejected:
            self.cut(rejected, now)

    # ---------------------------------------------------------------- who is connected

    def read_access_log(self, now):
        """Who used which inbound, from Xray's access log (emptied after reading
        so it never grows) and AmneziaWG's byte counters.
        Returns {"user|protocol": [last time, hits]}: hits grows with use, so the
        protocol the user really runs on wins over the ones the app only tried
        while choosing (it probes every protocol when connecting)."""
        path = self.cfg.get("access_log", ACCESS_LOG)
        seen = self.state.setdefault("seen", {})
        for k, v in list(seen.items()):              # older state kept only the time
            if not isinstance(v, list):
                seen[k] = [v, 1]
        try:
            with open(path, "r+", encoding="utf-8", errors="replace") as f:
                text = f.read()
                f.seek(0)
                f.truncate()
        except OSError:
            text = ""
        try:
            self.abuse.from_access_log(text, now)
        except Exception as e:   # noqa: BLE001 - the users come first
            log.warning("abuse watch: %s", e)
        ips = self.state.setdefault("ips", {})
        for m in FROM_RE.finditer(text):
            ips.setdefault(split_email(m.group(2))[0].lower(), {})[m.group(1)] = int(now)
        for user in list(ips):
            ips[user] = {ip: t for ip, t in ips[user].items() if now - t < CUT_WINDOW}
            if not ips[user]:
                del ips[user]
        for m in ACCESS_RE.finditer(text):
            key = "%s|%s" % (split_email(m.group(2))[0], m.group(1))
            hit = seen.setdefault(key, [now, 0])
            hit[0] = now
            hit[1] += 1
        if self.awg:
            peers = getattr(self, "awg_peers", {})
            try:
                moved = self.state.setdefault("awg_seen_bytes", {})
                for pub, (rx, tx) in self.awg.transfer().items():
                    if pub not in peers:
                        continue
                    before = moved.get(pub)
                    moved[pub] = rx + tx
                    if before is not None and rx + tx > before:
                        hit = seen.setdefault("%s|amneziawg" % peers[pub][0].lower(), [now, 0])
                        hit[0] = now
                        hit[1] += 1 + (rx + tx - before) // 16384
            except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError):
                pass
        for key in [k for k, v in seen.items() if now - v[0] > ONLINE_WINDOW]:
            del seen[key]
        return seen

    @staticmethod
    def main_protocols(seen):
        """One entry per user: the protocol used last (most used on a tie);
        the others are the ones the app tried while connecting."""
        best, total = {}, {}
        for key, (t, hits) in seen.items():
            user = key.split("|", 1)[0]
            total[user] = total.get(user, 0) + hits
        for key, (t, hits) in seen.items():
            user, protocol = key.split("|", 1)
            if total[user] < ONLINE_MIN_HITS:
                continue                       # only the app's probes here
            if user not in best or (t, hits) > (best[user]["last"], best[user]["hits"]):
                best[user] = {"user": user, "protocol": protocol, "last": int(t), "hits": hits}
        return best

    def write_status(self, now):
        seen = self.read_access_log(now)
        online = sorted(self.main_protocols(seen).values(), key=lambda x: (x["protocol"], x["user"]))
        by_proto, tried = {}, {}
        for o in online:
            by_proto[o["protocol"]] = by_proto.get(o["protocol"], 0) + 1
        for key in seen:                              # every protocol used, probes included
            p = key.split("|", 1)[1]
            tried[p] = tried.get(p, 0) + 1
        status = {"seen_by_protocol": tried, "time": int(now), "allowed": len(self.users), "online": online, "by_protocol": by_proto,
                  "users_online": len(online), "um_source": getattr(self, "source", ""),
                  "blocked": len(self.state.get("blocked", {}))}
        if self.cfg.get("dedicated") is not None:
            status["dedicated"] = int(self.cfg["dedicated"])
        status["radius"] = dict(self.state.get("radius") or {})
        # what this server offers (the bot shows it)
        status["protocols"] = sorted(getattr(self.xray, "inbounds", None) or {}) + (["amneziawg"] if self.awg else [])
        try:
            if self.awg:
                by_ip = {addr.split("/")[0]: name for name, addr in getattr(self, "awg_peers", {}).values()}
                self.abuse.from_kernel(by_ip, now)
            status["abuse"] = self.abuse.report(now)
        except Exception as e:   # noqa: BLE001 - the users come first
            log.warning("abuse watch: %s", e)
        if self.speed:
            try:
                status["isp"] = self.speed.round(now)
            except Exception as e:   # noqa: BLE001 - the users come first
                log.warning("speed watch: %s", e)
        path = self.cfg.get("status_file", STATUS_FILE)
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path + ".tmp", "w") as f:
                json.dump(status, f)
            os.replace(path + ".tmp", path)
        except OSError as e:
            log.warning("status file: %s", e)
        return status

    # ---------------------------------------------------------------- main

    def round(self):
        self.sync_users()
        traffic = self.collect()
        self.account(traffic)
        self.write_status(time.time())
        removed = [n for n in list(self.users) if n.lower() in self.state.get("blocked", {})]
        if removed:
            self.sync_users()
        self.save()


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    path = sys.argv[1] if len(sys.argv) > 1 else CONFIG
    with open(path) as f:
        cfg = json.load(f)
    agent = Agent(cfg)
    every = int(cfg.get("interval", 60))
    while True:
        started = time.time()
        try:
            agent.round()
        except Exception:
            log.exception("round failed")
        time.sleep(max(5, every - (time.time() - started)))


if __name__ == "__main__":
    main()
