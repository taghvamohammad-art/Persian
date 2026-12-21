"""Integration test of the Linux VPN server (GitHub Actions runner = the server).

Two RouterOS CHRs act as User Manager 1 and 2. The runner itself is set up
with linux.setup_linux over SSH (root@127.0.0.1), then real clients connect
with each protocol using credentials derived from username + password, the
traffic must show up in User Manager, and when UM1 dies the agent must
carry on with UM2.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "server", "linux"))
import chr as base          # noqa: E402
import pvcreds              # noqa: E402
import linux                # noqa: E402
linux.PUBLISH_WEAK = True   # the servers still run them: they are tested too (also box_it)

base.VM.update({"A": {"ssh": 2222}, "B": {"ssh": 2223}})
ROOT_PW = os.environ.get("ROOT_PW", "R00t-test-pw")
USER, PASS = "25g00001", "abc123"
USER2, PASS2 = "25g00002", "xyz789"          # only on UM2 (created after UM1 dies)
REACH = {"A": {"host": "127.0.0.1", "rest_port": 19443, "auth_port": 1812, "acct_port": 1813},
         "B": {"host": "127.0.0.1", "rest_port": 29443, "auth_port": 2812, "acct_port": 2813}}


def step(t):
    print("\n========== " + t, flush=True)


def prepare_um(name):
    import provision as pv
    connect = base.connector(name)
    r = connect()
    r = pv.install_packages(r, connect, ["user-manager"], log=print)
    for c in ["/user-manager set enabled=yes",
              "/user-manager limitation add name=25G transfer-limit=26843545600",
              "/user-manager profile add name=30d-25G validity=4w2d",
              "/user-manager profile-limitation add profile=30d-25G limitation=25G",
              "/user-manager user add name=%s password=%s" % (USER, PASS),
              "/user-manager user-profile add user=%s profile=30d-25G" % USER,
              "/ip service set www-ssl port=9443"]:
        print(">", c)
        r.run(c)
    r.close()


def sh(cmd, check=True, timeout=120):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise SystemExit("FAILED: %s\n%s%s" % (cmd, p.stdout[-2000:], p.stderr[-2000:]))
    return p.stdout


def client_config(entry, user, password):
    proto = {p["type"]: p for p in entry["protocols"]}
    v, x, h, s = proto["vless-reality-vision"], proto["vless-xhttp-reality"], proto["hysteria2"], proto["shadowsocks-2022"]
    uid = pvcreds.vless_uuid(user, password)
    reality = lambda p: {"serverName": p["sni"], "publicKey": p["public_key"], "shortId": p["short_id"],
                         "fingerprint": "chrome"}
    outs = [
        {"tag": "vision", "protocol": "vless", "settings": {"vnext": [{"address": "127.0.0.1", "port": v["port"],
            "users": [{"id": uid, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
         "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": reality(v)}},
        {"tag": "xhttp", "protocol": "vless", "settings": {"vnext": [{"address": "127.0.0.1", "port": x["port"],
            "users": [{"id": uid, "encryption": "none"}]}]},
         "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": x["path"]}, "security": "reality",
                            "realitySettings": reality(x)}},
        {"tag": "hy2", "protocol": "hysteria", "settings": {"version": 2, "address": "127.0.0.1", "port": h["port"]},
         "streamSettings": {"network": "hysteria", "hysteriaSettings": {"version": 2,
                                                                         "auth": pvcreds.hy2_auth(user, password)},
                            "security": "tls", "tlsSettings": {"serverName": "pv", "alpn": ["h3"],
                                                               "pinnedPeerCertSha256": h["pin_sha256"]},
                            **({"finalmask": {"udp": [{"type": "salamander", "settings": {"password": h["obfs"]}}]}}
                               if h.get("obfs") else {})}},
        {"tag": "ss", "protocol": "shadowsocks", "settings": {"servers": [{"address": "127.0.0.1", "port": s["port"],
            "method": s["method"], "password": s["server_key"] + ":" + pvcreds.ss_key(user, password)}]}},
    ]
    ins = [{"tag": "in-" + o["tag"], "port": 1081 + i, "listen": "127.0.0.1", "protocol": "socks",
            "settings": {"udp": True}} for i, o in enumerate(outs)]
    rules = [{"inboundTag": ["in-" + o["tag"]], "outboundTag": o["tag"]} for o in outs]
    return {"log": {"loglevel": "warning"}, "inbounds": ins, "outbounds": outs, "routing": {"rules": rules}}


# what a real user moves: enough for pv-agent to open a User Manager session
# (it skips probe-sized traffic, MIN_START)
BULK = "https://speed.cloudflare.com/__down?bytes=400000"


def run_clients(entry, user, password, expect_ok=True, only=None, bulk=False):
    cfg = client_config(entry, user, password)
    path = tempfile.mktemp(suffix=".json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen(["/usr/local/bin/xray", "run", "-config", path], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT)
    time.sleep(2)
    results = {}
    try:
        for i, o in enumerate(cfg["outbounds"]):
            if only and o["tag"] not in only:
                continue
            code = sh("curl -s -o /dev/null -w '%%{http_code}' --max-time 15 -x socks5h://127.0.0.1:%d "
                      "https://www.google.com/generate_204" % (1081 + i), check=False).strip()
            results[o["tag"]] = code
            if bulk and code == "204":
                sh("curl -s -o /dev/null --max-time 30 -x socks5h://127.0.0.1:%d '%s'" % (1081 + i, BULK),
                   check=False)
    finally:
        p.terminate()
        out = p.communicate(timeout=10)[0].decode(errors="replace")
    print("client results (%s):" % user, results)
    if any(c != "204" for c in results.values()):
        print(out[-3000:])
    return results


def um_usage(name, user):
    with base.connector(name)() as r:
        sessions = r.run('/user-manager session print detail without-paging where user="%s"' % user)
        print(sessions[-1500:])
        return sessions


def agent_log(n=40):
    return sh("sudo journalctl -u pv-agent -n %d --no-pager" % n, check=False)


def main():
    import linux
    from linux import LinuxHost

    step("User Manager 1 and 2")
    prepare_um("A")
    prepare_um("B")

    step("setup the Linux server (this runner)")

    def connect_linux():
        return LinuxHost("127.0.0.1", 22, "root", ROOT_PW, timeout=30).connect()

    ip = sh("ip route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i==\"src\") print $(i+1)}'").strip()
    params, entry = linux.setup_linux(
        connect_linux, [(base.connector("A"), "A"), (base.connector("B"), "B")], "it1", ip,
        params={"interval": 10, "domain": "pv-it.example"}, log=print, linux_ip_seen_by_router=base.SLIRP_HOST, router_addresses=REACH)
    print(json.dumps(entry, indent=1))
    problems = []
    for _ in range(12):
        time.sleep(5)
        if "users allowed" in agent_log():
            break
    print(agent_log())

    step("clients with the right password")
    res = run_clients(entry, USER, PASS, bulk=True)
    problems += ["%s with right password: %s" % kv for kv in res.items() if kv[1] != "204"]

    step("Xray update on a running server (already the latest: nothing changes)")
    try:
        with connect_linux() as h:
            print(linux.update_xray(h, log=print), linux.update_agent(h, log=print))
    except Exception as e:   # noqa: BLE001
        problems.append("update xray/agent: %s" % e)

    step("Xray settings refreshed on a running server; Hysteria2 with Salamander")
    hy = next(x for x in entry["protocols"] if x["type"] == "hysteria2")
    if not hy.get("obfs"):
        problems.append("hysteria2 entry without salamander (obfs)")
    try:
        with connect_linux() as h:
            p2 = linux.refresh_xray_config(h, dict(params), log=print)
        e2 = linux.refreshed_entry(entry, p2)
        if e2 != entry:
            problems.append("refresh changed the app entry of an up-to-date server")
        time.sleep(10)
    except Exception as e:   # noqa: BLE001
        problems.append("refresh xray config: %s" % e)

    step("monitoring sees who is connected with which protocol")
    import monitor
    time.sleep(15)
    with connect_linux() as h:
        st = monitor.linux_status(h)
    print(json.dumps(st, ensure_ascii=False, indent=1)[:2000])
    if st["users_online"] < 1:
        problems.append("monitor: nobody online")
    stat = sh("curl -s --max-time 10 http://127.0.0.1/pvs/%s" % params["status_token"], check=False)
    try:
        tried = json.loads(stat).get("seen_by_protocol", {})
    except ValueError:
        tried = {}
    for tag in ("vless-vision", "vless-xhttp", "hy2", "ss"):     # one user on all: counted once online
        if tried.get(tag, 0) < 1:
            problems.append("status: %s use not seen" % tag)
    try:
        json.loads(stat)["online"]
        if not isinstance(json.loads(stat).get("isp"), dict):
            problems.append("status page: no speed per operator (isp)")
    except (ValueError, KeyError):
        problems.append("status page for the bot: %r" % stat[:200])
    if sh("curl -s -o /dev/null -w '%%{http_code}' --max-time 10 http://127.0.0.1/pvs/wrong", check=False).strip() == "200" \
            and "online" in sh("curl -s --max-time 10 http://127.0.0.1/pvs/wrong", check=False):
        problems.append("status page answers a wrong token")
    page = sh("curl -s --max-time 10 http://127.0.0.1/", check=False)
    if "دانلود رایگان نرم‌افزار" not in page or "{{" in page:
        problems.append("decoy site not served on port 80: %r" % page[:200])
    if st["services"].get("xray") != "active" or st["services"].get("pv-agent") != "active":
        problems.append("monitor: services %s" % st["services"])

    def probe_json(text):
        # Xray prints warnings around the result line
        for line in text.splitlines():
            if line.startswith("{"):
                try:
                    return json.loads(line)
                except ValueError:
                    pass
        return {}

    step("the app's engine (pvcore) probes every protocol")
    path = tempfile.mktemp(suffix=".json")
    probe_entry = dict(entry, host="127.0.0.1")
    # no Cloudflare here: the CDN path straight to the server's port 80, the
    # DNS tunnel with the server itself as the resolver
    probe_entry["protocols"] = [dict(p_, plain=True, **({"port": 80} if p_["type"] == "vless-xhttp-cdn" else {}))
                                if p_["type"] in ("vless-xhttp-cdn", "vless-dns") else p_
                                for p_ in entry["protocols"]]
    for want in ("vless-xhttp-cdn", "vless-dns"):
        if not any(p_["type"] == want for p_ in entry["protocols"]):
            problems.append("no %s in the server entry" % want)
    with open(path, "w") as f:
        json.dump(probe_entry, f)
    out = sh("/tmp/pvprobe -pool -entry %s -user %s -pass %s -timeout 10000" % (path, USER, PASS), check=False)
    print(out)
    res = probe_json(out)
    pool_line = next((l for l in out.splitlines() if l.startswith("pool:")), "")
    import re as _re
    nums = [int(x) for x in _re.findall(r"(-?\d+) ", pool_line + " ")[:2]]
    if len(nums) < 2 or min(nums) < 0:
        problems.append("pvcore pool (all protocols, fastest picked) failed: %s" % pool_line)
    # the DNS tunnel is skipped when a faster protocol works: probe it alone
    tunnel_path = tempfile.mktemp(suffix=".json")
    with open(tunnel_path, "w") as f:
        json.dump(dict(probe_entry, protocols=[p_ for p_ in probe_entry["protocols"] if p_["type"] == "vless-dns"]), f)
    tout = sh("/tmp/pvprobe -entry %s -user %s -pass %s -timeout 10000" % (tunnel_path, USER, PASS), check=False)
    print(tout)
    res.update({k: v for k, v in probe_json(tout).items() if k == "vless-dns"})
    res.setdefault("errors", {}).update(probe_json(tout).get("errors", {}))
    for p_ in entry["protocols"]:
        if not isinstance(res.get(p_["type"]), int) or res[p_["type"]] < 0:
            problems.append("pvcore probe failed for %s: %s" % (p_["type"], res.get("errors", {}).get(p_["type"])))
    bad = sh("/tmp/pvprobe -entry %s -user %s -pass wrong -timeout 5000" % (path, USER), check=False)
    print(bad)
    if any(isinstance(v, int) and v >= 0 for v in probe_json(bad).values()):
        problems.append("pvcore probe: a wrong password worked")

    step("the app's engine on a real TUN: data, DNS and switching protocols")
    problems += tun_e2e(probe_entry)

    step("clients with a wrong password must fail")
    res = run_clients(entry, USER, "nope", only=["vision", "ss"])
    problems += ["%s let a wrong password in" % k for k, v in res.items() if v == "204"]

    step("accounting reached User Manager 1")
    time.sleep(25)
    print(agent_log(60))
    if "pv-it1" not in um_usage("A", USER) and "nas-identifier" not in um_usage("A", USER):
        problems.append("no session from the Linux server in UM1")
    elif not any(t in um_usage("A", USER) for t in ("vless-vision", "ss", "hy2", "vless-xhttp")):
        problems.append("UM1 sessions carry no protocol (nas-port-id)")

    step("lab protocols (xray-lab, for the test app)")
    problems += lab_test(params, connect_linux)

    step("AmneziaWG peer")
    if any(p["type"] == "amneziawg" for p in entry["protocols"]):
        pub = sh("echo %s | awg pubkey" % pvcreds.awg_private(USER, PASS)).strip()
        peers = sh("sudo awg show awg0 allowed-ips", check=False)
        print(peers)
        if pub not in peers or pvcreds.awg_address(USER) not in peers:
            problems.append("awg peer missing")
        else:
            problems += awg_client_test(entry)
            step("user check from the server (the tool's «عیب‌یابی یک کاربر»)")
            with connect_linux() as h:
                lines = linux.user_check(h, params, USER, "", seconds=3, log=print)
            print("\n".join(lines))
            if not any(l.startswith("✓ peer") for l in lines):
                problems.append("user_check: the user's AmneziaWG peer not found")
            step("backup tunnel: RouterOS WireGuard -> relay -> AmneziaWG")
            problems += backup_tunnel_test(params, connect_linux, ip)
    else:
        # Launchpad (the AmneziaWG PPA) is sometimes unreachable from GitHub's
        # runners; that is their outage, not ours
        ppa_down = sh("timeout 20 curl -sf -o /dev/null https://ppa.launchpadcontent.net/ && echo up",
                      check=False).strip() != "up"
        if ppa_down:
            print("WARNING: AmneziaWG not installed, Launchpad unreachable from this runner")
        else:
            problems.append("AmneziaWG not installed")

    step("low-footprint server: the same server set up again with only Reality and XHTTP on 443")
    problems += stealth_test(params, connect_linux, ip, probe_json)

    step("UM1 dies: the agent keeps going with UM2")
    with base.connector("B")() as r:
        r.run("/user-manager user add name=%s password=%s" % (USER2, PASS2))
        r.run("/user-manager user-profile add user=%s profile=30d-25G" % USER2)
    m = __import__("socket").socket(__import__("socket").AF_UNIX)
    m.connect("/tmp/mon-A.sock")
    m.sendall(b"quit\n")
    time.sleep(40)
    print(agent_log(30))
    res = run_clients(entry, USER2, PASS2, only=["vision"], bulk=True)
    if res.get("vision") != "204":
        problems.append("user from UM2 not let in after UM1 died")
    time.sleep(45)
    print(agent_log(30))
    if USER2 not in um_usage("B", USER2):
        problems.append("no accounting on UM2 after failover")

    step("a reseller's own server: only his users (#d12, group without SSTP), and the agent's PAP check passes")
    problems += dedicated_test(params, connect_linux, ip)

    if problems:
        raise SystemExit("PROBLEMS:\n  " + "\n  ".join(problems))
    print("\nLINUX ALL OK")


DUSER, DPASS = "25g00009", "ded12345"


def dedicated_test(params, connect_linux, ip):
    """UM1 is down by now: UM2 (B) is the source."""
    import linux
    problems = []
    with base.connector("B")() as r:
        for c in ["/user-manager user group add name=pv-dedicated outer-auths=pap",
                  '/user-manager user add name=%s password=%s group=pv-dedicated comment="o:1 #d12"' % (DUSER, DPASS),
                  "/user-manager user-profile add user=%s profile=30d-25G" % DUSER]:
            print(">", c)
            r.run(c)
    try:
        p, e = linux.setup_linux(
            connect_linux, [(base.connector("B"), "B")], "it1", ip,
            params=dict(params, dedicated=12), log=print,
            linux_ip_seen_by_router=base.SLIRP_HOST, router_addresses={"B": REACH["B"]})
    except Exception as ex:   # noqa: BLE001
        return ["dedicated setup: %s" % ex]
    import provision
    if e.get("group") != provision.dedicated_group(12):
        problems.append("dedicated entry: no group: %s" % e.get("group"))
    time.sleep(75)
    print(agent_log(30))
    stat = sh("curl -s --max-time 10 http://127.0.0.1/pvs/%s" % p["status_token"], check=False)
    try:
        if json.loads(stat).get("dedicated") != 12:
            problems.append("status page does not say dedicated 12")
    except ValueError:
        problems.append("status page unreadable: %s" % stat[:200])
    res = run_clients(e, DUSER, DPASS, only=["vision"], bulk=True)
    if res.get("vision") != "204":
        problems.append("the reseller's user not let in on his own server: %s" % res)
    res = run_clients(e, USER2, PASS2, only=["vision"])
    if res.get("vision") == "204":
        problems.append("a shared user got in on a reseller's own server")
    time.sleep(45)
    print(agent_log(30))
    # accounting starts only after the agent's RADIUS check (PAP) was accepted:
    # the group without MS-CHAPv2 (no SSTP) still lets the agent in
    if DUSER not in um_usage("B", DUSER):
        problems.append("no accounting for the reseller's user (PAP refused for group pv-dedicated?)")
    with base.connector("B")() as r:
        blocked = r.run("/log print without-paging where message~\"%s\"" % DUSER)
    print(blocked[-1500:])
    return problems


def stealth_test(params, connect_linux, ip, probe_json):
    import linux
    problems = []
    try:
        p, e = linux.setup_linux(
            connect_linux, [(base.connector("A"), "A"), (base.connector("B"), "B")], "it1", ip,
            params=dict(params, stealth=True), log=print, linux_ip_seen_by_router=base.SLIRP_HOST,
            router_addresses=REACH)
    except Exception as ex:   # noqa: BLE001
        return ["stealth setup: %s" % ex]
    print(json.dumps(e, indent=1))
    if [x["type"] for x in e["protocols"]] != ["vless-reality-vision", "vless-xhttp-reality"] \
            or {x["port"] for x in e["protocols"]} != {443}:
        problems.append("stealth entry: %s" % [(x["type"], x.get("port")) for x in e["protocols"]])
    time.sleep(15)
    udp = sh("ss -lunp | grep -E 'xray|awg' || true", check=False)
    tcp = sh("ss -ltnp | grep xray || true", check=False)
    print(udp, tcp)
    if udp.strip():
        problems.append("stealth: Xray/AmneziaWG still listen on UDP:\n%s" % udp)
    ports = set(re.findall(r":(\d+)\s", tcp))
    if ports - {"443", "10085"}:
        problems.append("stealth: Xray listens on TCP ports %s" % sorted(ports))
    if sh("ip link show awg0 >/dev/null 2>&1 && echo up || true", check=False).strip() == "up":
        problems.append("stealth: AmneziaWG still up")
    path = tempfile.mktemp(suffix=".json")
    with open(path, "w") as f:
        json.dump(dict(e, host="127.0.0.1"), f)
    out = sh("/tmp/pvprobe -entry %s -user %s -pass %s -timeout 10000" % (path, USER, PASS), check=False)
    print(out)
    res = probe_json(out)
    for kind in ("vless-reality-vision", "vless-xhttp-reality"):
        if not isinstance(res.get(kind), int) or res[kind] < 0:
            problems.append("stealth: %s does not connect: %s" % (kind, res.get("errors", {}).get(kind)))
    # the app's connect probe does not wait for a blocked protocol: one that
    # never answers (Hysteria2 on a closed port) next to Reality costs about
    # nothing next to the same probe without it (the 10 s timeout is not waited)
    def quick(protocols):
        with open(path, "w") as f:
            json.dump(dict(e, host="127.0.0.1", protocols=protocols), f)
        t = time.time()
        out = sh("/tmp/pvprobe -quick -entry %s -user %s -pass %s -timeout 10000 2>&1" % (path, USER, PASS),
                 check=False)
        wall = time.time() - t
        m = re.search(r"probe: (\d+) ms", out)
        print("probe %s, process %.1fs" % (m and m.group(0), wall))
        return out, int(m.group(1)) / 1000.0 if m else wall
    _, plain = quick(e["protocols"])
    out, took = quick(e["protocols"] + [{"type": "hysteria2", "port": 9, "pin_sha256": "00" * 32}])
    print(out, "took %.1fs (without the blocked one %.1fs)" % (took, plain))
    res = probe_json(out)
    if not isinstance(res.get("vless-reality-vision"), int) or res["vless-reality-vision"] < 0:
        problems.append("quick probe: Reality not found: %s" % out[-300:])
    if took - plain > 3:
        problems.append("quick probe waited for the blocked protocol: %.1fs vs %.1fs" % (took, plain))
    # XHTTP is the protocol the pool uses (Vision is its fallback): the quick
    # probe must not leave it out when Vision answers first
    if not isinstance(res.get("vless-xhttp-reality"), int) or res["vless-xhttp-reality"] < 0:
        problems.append("quick probe left XHTTP out: %s" % out[-300:])
    problems += footprint_test(e, path)
    problems += only_test(p, e, connect_linux, path, probe_json)
    problems += awg_only_test(params, connect_linux, ip)
    return problems


def awg_only_test(params, connect_linux, ip):
    """«فقط AmneziaWG»: the server set up again with only AmneziaWG (as
    changing it in the form does): Xray offers users nothing, the user's
    AmneziaWG peer is there and connects; then Reality and XHTTP again."""
    import linux
    problems = []

    def setup(**kw):
        return linux.setup_linux(
            connect_linux, [(base.connector("A"), "A"), (base.connector("B"), "B")], "it1", ip,
            params=dict(params, stealth=True, **kw), log=print, linux_ip_seen_by_router=base.SLIRP_HOST,
            router_addresses=REACH)
    try:
        p, e = setup(only="awg")
    except Exception as ex:   # noqa: BLE001
        return ["awg only: setup: %s" % ex]
    print(json.dumps(e, indent=1))
    if [x["type"] for x in e["protocols"]] != ["amneziawg"]:
        problems.append("awg only: entry %s" % [x["type"] for x in e["protocols"]])
    time.sleep(20)
    tcp = sh("ss -ltnp | grep xray || true", check=False)
    if set(re.findall(r":(\d+)\s", tcp)) - {"10085"}:
        problems.append("awg only: Xray still listens for users: %s" % tcp)
    status = sh("cat /var/lib/pv-agent/status.json 2>/dev/null || true", check=False)
    print("status protocols:", re.findall(r'"protocols": \[[^]]*\]', status))
    if '"amneziawg"' not in status:
        problems.append("awg only: status does not list amneziawg")
    pub = sh("echo %s | awg pubkey" % pvcreds.awg_private(USER, PASS)).strip()
    if pub not in sh("sudo awg show awg0 allowed-ips", check=False):
        problems.append("awg only: the user's peer is missing")
    elif any(x["type"] == "amneziawg" for x in e["protocols"]):
        problems += ["awg only: " + x for x in awg_client_test(e)]
        problems += awg_quick_probe_test(e)
        problems += awg_egress_test()
    with connect_linux() as h:
        lines = linux.user_check(h, p, USER, "", seconds=3, log=print)
    print("\n".join(lines))
    if not any(l.startswith("✓ peer") for l in lines):
        problems.append("awg only: user_check does not check AmneziaWG")
    try:
        setup()                                   # Reality and XHTTP again for what follows
    except Exception as ex:   # noqa: BLE001
        problems.append("awg only: back to both: %s" % ex)
    return problems


def agent_bytes(user):
    """What pv-agent has counted for the user's open session (sent to User Manager)."""
    try:
        st = json.loads(sh("sudo cat /var/lib/pv-agent/state.json", check=False) or "{}")
    except ValueError:
        return 0
    s = (st.get("sessions") or {}).get(user.lower()) or {}
    p = (st.get("pending") or {}).get(user.lower()) or [0, 0]
    return int(s.get("in", 0)) + int(s.get("out", 0)) + int(p[0]) + int(p[1])


def counted_test(only, kind, path, size=30_000_000):
    """Billing: a 30 MB download through the app's own client config for
    this protocol is counted by pv-agent (a user once downloaded 1.6 GB over
    XHTTP and 47 MB were counted)."""
    before = agent_bytes(USER)
    srv = subprocess.Popen(["/tmp/pvprobe", "-entry", path, "-user", USER, "-pass", PASS, "-kinds", kind,
                            "-socks", "10899", "-serve", "90"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        time.sleep(3)
        got = sh("curl -s -o /dev/null -w '%%{size_download}' --max-time 70 -x socks5h://127.0.0.1:10899 "
                 "'https://speed.cloudflare.com/__down?bytes=%d'" % size, check=False).strip()
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=10)
        except subprocess.TimeoutExpired:
            srv.kill()
    try:
        got = int(float(got or 0))
    except ValueError:
        got = 0
    counted = 0
    for _ in range(20):                    # pv-agent counts once a round
        time.sleep(5)
        counted = agent_bytes(USER) - before
        if counted >= got * 0.9:
            break
    print("only %s: downloaded %d bytes through %s, pv-agent counted %d" % (only, got, kind, counted))
    if got < size * 0.9:
        return ["only %s: the 30 MB download through %s did not finish (%d bytes)" % (only, kind, got)]
    if counted < got * 0.9:
        return ["only %s: BILLING: downloaded %d bytes, pv-agent counted %d" % (only, got, counted)]
    return []


def only_test(p, e, connect_linux, path, probe_json):
    """One protocol per address: «فقط XHTTP» and «فقط Reality-Vision» on the
    running low-footprint server (as changing it from the tool does): only
    that one is offered, connects, and the other does not; then both again."""
    import linux
    problems = []
    for only, kind, other in (("xhttp", "vless-xhttp-reality", "vless-reality-vision"),
                              ("vision", "vless-reality-vision", "vless-xhttp-reality")):
        q = dict(p, only=only)
        h = connect_linux()
        try:
            q = linux.refresh_xray_config(h, q, log=print)
        except Exception as ex:   # noqa: BLE001
            problems.append("only %s: refresh: %s" % (only, ex))
            continue
        finally:
            h.close() if hasattr(h, "close") else None
        entry = linux.server_entry(e["name"], e["host"], q)
        if [x["type"] for x in entry["protocols"]] != [kind]:
            problems.append("only %s: entry %s" % (only, [x["type"] for x in entry["protocols"]]))
        time.sleep(8)
        tcp = sh("ss -ltnp | grep xray || true", check=False)
        if set(re.findall(r":(\d+)\s", tcp)) - {"443", "10085"}:
            problems.append("only %s: Xray listens on %s" % (only, tcp))
        status = sh("cat /var/lib/pv-agent/status.json 2>/dev/null || true", check=False)
        print("status protocols:", re.findall(r'"protocols": \[[^]]*\]', status))
        # the app's entry: what is offered connects
        with open(path, "w") as f:
            json.dump(dict(entry, host="127.0.0.1"), f)
        res = probe_json(sh("/tmp/pvprobe -entry %s -user %s -pass %s -timeout 10000" % (path, USER, PASS),
                            check=False))
        if not isinstance(res.get(kind), int) or res[kind] < 0:
            problems.append("only %s: %s does not connect: %s" % (only, kind, res.get("errors", {}).get(kind)))
        else:
            problems += counted_test(only, kind, path)
        # an old entry with both: the other one must fail now
        with open(path, "w") as f:
            json.dump(dict(e, host="127.0.0.1"), f)
        res = probe_json(sh("/tmp/pvprobe -entry %s -user %s -pass %s -timeout 8000" % (path, USER, PASS),
                            check=False))
        if isinstance(res.get(other), int) and res[other] >= 0:
            problems.append("only %s: %s still connects" % (only, other))
        print("only %s: %s" % (only, res))
    h = connect_linux()
    try:
        linux.refresh_xray_config(h, dict(p), log=print)      # both again for what follows
    except Exception as ex:   # noqa: BLE001
        problems.append("back to both: %s" % ex)
    return problems


def footprint_test(e, path, n=40):
    """What the server sees for n app connections (browsing): new TCP
    connections to 443 and bytes sent to it (the phone's upload). XHTTP alone,
    the pool as the app runs it (XHTTP, Vision as fallback), and Vision alone
    for comparison. The pool must not open a connection per app connection."""
    with open(path, "w") as f:
        json.dump(dict(e, host="127.0.0.1"), f)
    sh("sudo iptables -N PVCOUNT 2>/dev/null; sudo iptables -F PVCOUNT; "
       "sudo iptables -A PVCOUNT -p tcp --syn; sudo iptables -A PVCOUNT -p tcp; "
       "sudo iptables -C INPUT -p tcp --dport 443 -j PVCOUNT 2>/dev/null || "
       "sudo iptables -I INPUT 1 -p tcp --dport 443 -j PVCOUNT", check=False)
    rows, problems = [], []
    for label, kinds in (("XHTTP", "vless-xhttp-reality"), ("pool (app)", ""), ("Vision", "vless-reality-vision")):
        sh("sudo iptables -Z PVCOUNT", check=False)
        out = sh("/tmp/pvprobe -conns %d %s -entry %s -user %s -pass %s -timeout 10000 2>&1"
                 % (n, ("-kinds " + kinds) if kinds else "", path, USER, PASS), check=False, timeout=600)
        counts = re.findall(r"^\s*(\d+)\s+(\d+)\s", sh("sudo iptables -nvxL PVCOUNT", check=False), re.M)
        syn = int(counts[0][0]) if counts else -1
        up = int(counts[1][1]) if len(counts) > 1 else -1
        ok = re.search(r"conns: (\d+)/", out)
        rows.append((label, int(ok.group(1)) if ok else 0, syn, up))
        print("footprint %s: %s; new connections %d, sent to the server %d bytes" % (label, out.strip(), syn, up))
    sh("sudo iptables -D INPUT -p tcp --dport 443 -j PVCOUNT; sudo iptables -F PVCOUNT; sudo iptables -X PVCOUNT",
       check=False)
    print("\n| per %d app connections | worked | new TCP connections | upload (KB) | upload per request (B) |" % n)
    print("|---|---|---|---|---|")
    for label, ok, syn, up in rows:
        print("| %s | %d | %d | %.1f | %d |" % (label, ok, syn, up / 1024.0, up // max(ok, 1)))
    by = {r[0]: r for r in rows}
    pool = by["pool (app)"]
    if pool[1] < n * 0.9:
        problems.append("footprint: the pool answered %d/%d" % (pool[1], n))
    if pool[2] < 0 or pool[2] > max(8, n // 5):
        problems.append("footprint: the pool opened %d connections for %d requests (Vision used?)" % (pool[2], n))
    return problems


def lab_test(params, connect_linux):
    """Every lab protocol the server's Xray accepted: a real client (Xray on
    this runner) through it. Ones that pass xray -test but cannot connect
    are listed, not failed (some transports may be broken in a given Xray);
    at least the main ones must work."""
    import lab
    try:
        with connect_linux() as h:
            p, outs = lab.setup_lab(h, dict(params), "127.0.0.1", log=print)
    except Exception as e:   # noqa: BLE001
        return ["lab setup: %s" % e]
    ok, bad = [], []
    for o in outs:
        cfg = {"log": {"loglevel": "warning"},
               "inbounds": [{"listen": "127.0.0.1", "port": 1180, "protocol": "socks", "settings": {"udp": True}}],
               "outbounds": [dict(o["outbound"], tag="proxy")]}
        path = tempfile.mktemp(suffix=".json")
        with open(path, "w") as f:
            json.dump(cfg, f)
        proc = subprocess.Popen(["/usr/local/bin/xray", "run", "-config", path], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT)
        time.sleep(1.5)
        try:
            code = sh("curl -s -o /dev/null -w '%{http_code}' --max-time 12 -x socks5h://127.0.0.1:1180 "
                      "https://www.google.com/generate_204", check=False).strip()
        finally:
            proc.terminate()
            log = proc.communicate(timeout=10)[0].decode(errors="replace")
        (ok if code == "204" else bad).append(o["id"])
        print("lab %-32s %s" % (o["id"], code))
        if code != "204":
            print(log[-800:])
    print("lab ok: %s\nlab not working: %s" % (ok, bad))
    must = {"lab-vless-vision-reality", "lab-ss2022", "lab-vless-tls"}
    missing = must - set(ok)
    with connect_linux() as h:
        lab.remove_lab(h, log=print)
        if h.run("systemctl is-active xray || true").strip() != "active":
            return ["production xray stopped after the lab"]
    return ["lab: %s do not work" % sorted(missing)] if missing else []


def backup_tunnel_test(params, connect_linux, server_ip):
    """GRE route on UM1 that goes nowhere; the backup takes over through the
    relay (run here on the runner: the CHR reaches it at 10.0.2.2)."""
    import backuptunnel as bt
    relay_dir = os.path.join(HERE, "..", "..", "..", "server", "mikrotik")
    problems = []
    with base.connector("A")() as r:
        for c in ["/routing table add name=to-gre fib",
                  "/interface gre add name=gre-test remote-address=192.0.2.1",
                  "/interface gre set [find where name=gre-test] !keepalive",
                  "/ip address add address=10.99.0.1/30 interface=gre-test",
                  "/ip route add dst-address=0.0.0.0/0 gateway=10.99.0.2 routing-table=to-gre"]:
            print(">", c)
            r.run(c)
        plan = bt.inspect(r)
        print(bt.describe(plan, server_ip), plan.problems)
        if not plan.ok or not plan.changes:
            return ["backup plan: %s %s" % (plan.problems, plan.changes)]
        # the relay's view: the router's public key is known once its interface exists
        pub = bt.ensure_wireguard(r)
        cfg = bt.relay_config("127.0.0.1", params["awg"], pub)
        cfg.update(listen=51899)
        with open("/tmp/relay.json", "w") as f:
            json.dump(cfg, f)
        relay = subprocess.Popen([sys.executable, os.path.join(relay_dir, "awgrelay.py"), "/tmp/relay.json"],
                                 stdout=open("/tmp/relay.log", "w"), stderr=subprocess.STDOUT)
        try:
            bt.setup(r, connect_linux, params, server_ip, log=print, relay_endpoint=(base.SLIRP_HOST, 51899))
            ok = False
            for _ in range(20):
                time.sleep(3)
                out = r.run("/ping 10.64.0.1 count=3 src-address=%s" % bt.TUN_ADDR, check=False)
                print(out.strip().splitlines()[-2:])
                if re.search(r"received=[123]", out):
                    ok = True
                    break
            for _ in range(30):                 # check-gateway needs a few failed pings to drop the GRE route
                st = bt.status(r)
                if st.get("using", {}).get("to-gre") == "AmneziaWG":
                    break
                time.sleep(5)
            print(st)
            print(r.run("/ip route print where routing-table=to-gre", check=False))
            if not ok:
                problems.append("backup tunnel: no ping through AmneziaWG")
            if st.get("using", {}).get("to-gre") != "AmneziaWG":
                problems.append("backup tunnel: to-gre does not use the backup (%s)" % st.get("using"))
            if not r.run(":put [:tostr ([/ip route get [find where gateway=10.99.0.2]]->\"check-gateway\")]").strip():
                problems.append("backup tunnel: no health check on the GRE route")
            # UDP cut, ping still passing: the same tunnel over ICMP (pv-icmp on the server)
            relay.terminate()
            relay.wait()
            if not params["awg"].get("icmp_key") or "active" not in sh("systemctl is-active pv-icmp", check=False):
                problems.append("backup tunnel: pv-icmp not installed on the server")
            cfg.update(icmp_key=params["awg"].get("icmp_key", ""), transport="icmp", mode_file="/tmp/relay-mode.txt")
            with open("/tmp/relay.json", "w") as f:
                json.dump(cfg, f)
            relay = subprocess.Popen(["sudo", sys.executable, os.path.join(relay_dir, "awgrelay.py"), "/tmp/relay.json"],
                                     stdout=open("/tmp/relay.log", "a"), stderr=subprocess.STDOUT)
            ok = False
            for _ in range(20):
                time.sleep(3)
                out = r.run("/ping 10.64.0.1 count=3 src-address=%s" % bt.TUN_ADDR, check=False)
                print("icmp:", out.strip().splitlines()[-2:])
                if re.search(r"received=[123]", out):
                    ok = True
                    break
            if not ok:
                problems.append("backup tunnel: no ping through AmneziaWG over ICMP")
                print(sh("sudo journalctl -u pv-icmp -n 30 --no-pager", check=False))
            if (open("/tmp/relay-mode.txt").read().strip() if os.path.exists("/tmp/relay-mode.txt") else "") != "icmp":
                problems.append("backup tunnel: relay did not report ICMP mode")
            if "64 bytes" not in sh("ping -c 2 -W 2 127.0.0.1", check=False):
                problems.append("backup tunnel: ordinary ping not answered while pv-icmp runs")
            time.sleep(25)                      # a pv-agent round: the router's peer must stay
            if pub not in sh("sudo awg show awg0 peers", check=False):
                problems.append("backup tunnel: pv-agent removed the router's peer")
            bt.remove(r, log=print)
            left = sum(int(r.run(":put [:len [%s find where comment=%s]]" % (m, bt.TAG)).strip() or 0)
                       for m in ("/ip route", "/ip firewall nat", "/ip firewall mangle", "/ip address"))
            if left or r.run(":put [:tostr ([/ip route get [find where gateway=10.99.0.2]]->\"check-gateway\")]").strip():
                problems.append("backup tunnel: remove() left %d items or the health check" % left)
        finally:
            relay.terminate()
            sh("sudo pkill -f awgrelay.py", check=False)
            print(open("/tmp/relay.log").read()[-3000:])
        for c in ["/ip route remove [find where gateway=10.99.0.2]", "/ip address remove [find where interface=gre-test]",
                  "/interface gre remove [find where name=gre-test]", "/routing table remove [find where name=to-gre]"]:
            r.run(c, check=False)
    return problems


DOWNLOADS = ["https://speed.cloudflare.com/__down?bytes=8000000", "https://proof.ovh.net/files/10Mb.dat"]


def tun_e2e(entry):
    """Like the phone: the engine reads a TUN; the "apps" live in a network
    namespace whose only route is that TUN. Checked after the first start,
    after every switch (new TUN first, then the engine moves over, as
    Android's establish() does) and after stop/start."""
    out = []
    path = tempfile.mktemp(suffix=".json")
    with open(path, "w") as f:
        json.dump(entry, f)
    sh("sudo ip netns add pvcli && sudo ip netns exec pvcli ip link set lo up && sudo mkdir -p /etc/netns/pvcli "
       "&& printf 'nameserver 1.1.1.1\\nnameserver 8.8.8.8\\n' | sudo tee /etc/netns/pvcli/resolv.conf")
    url = next((u for u in DOWNLOADS if sh("curl -s -o /dev/null -w '%%{http_code}' --max-time 20 '%s'" % u,
                                          check=False).strip() == "200"), None)
    print("download test:", url)
    eng = subprocess.Popen(["sudo", "/tmp/pvtuntest", "-entry", path, "-user", USER, "-pass", PASS],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def cmd(c):
        eng.stdin.write(c + "\n")
        eng.stdin.flush()
        while True:
            line = eng.stdout.readline()
            if not line:
                return "err engine exited"
            if line.startswith("@@ "):
                line = line[3:].strip()
                print("  engine:", c, "->", line)
                return line
            print("    |", line.rstrip()[:200])

    def use(dev, kind):
        if not cmd("open " + dev).startswith("ok"):
            return False
        addr = pvcreds.awg_address(USER) + "/32" if kind == "amneziawg" else "172.19.0.1/30"
        sh("sudo ip link set %s netns pvcli && sudo ip netns exec pvcli ip addr add %s dev %s && "
           "sudo ip netns exec pvcli ip link set %s mtu %d up && "
           "sudo ip netns exec pvcli ip route replace default dev %s"
           % (dev, addr, dev, dev, 1280 if kind == "amneziawg" else 1500, dev))
        return cmd("start " + kind).startswith("ok")

    def traffic(label, kind="pool"):
        ns = "sudo ip netns exec pvcli "
        dns = sum(1 for _ in range(5) if sh(ns + "dig +short +time=4 +tries=1 @1.1.1.1 example.com",
                                            check=False).strip())
        got = ""
        if url:
            got = sh(ns + "curl -s -o /dev/null -w '%%{size_download}' --max-time 40 '%s'" % url,
                     check=False, timeout=60).strip()
        health = cmd("check").replace("ok ", "")
        counted = cmd("bytes").replace("ok ", "").split()
        if kind != "amneziawg" and url and got.isdigit() and int(got) >= 5000000 and \
                not (len(counted) == 2 and int(counted[1]) >= int(got)):
            out.append("TUN %s: watchdog byte counters wrong: %s" % (label, counted))
        ok = dns >= 4 and (not url or got.isdigit() and int(got) >= 5000000)
        print("  %s: dns %d/5, download %s bytes, check %s" % (label, dns, got or "-", health))
        if not ok:
            out.append("TUN %s: dns %d/5, download %s bytes (engine check %s)" % (label, dns, got or "-", health))

    kinds = [p_["type"] for p_ in entry["protocols"] if p_["type"] != "vless-dns"]
    n = 0
    try:
        if use("pv%d" % n, "pool"):
            traffic("pool")
        else:
            out.append("TUN: pool did not start")
        for kind in kinds + ["pool"]:
            n += 1
            bg = subprocess.Popen("sudo ip netns exec pvcli curl -s -o /dev/null --max-time 20 '%s'" % (url or
                                  DOWNLOADS[0]), shell=True)        # a download running while switching
            time.sleep(1)
            if use("pv%d" % n, kind):
                traffic("switched to " + kind, kind)
            else:
                out.append("TUN: %s did not start" % kind)
            bg.kill()
        cmd("stop")
        n += 1
        if use("pv%d" % n, "pool"):
            traffic("pool after stop/start")
    finally:
        eng.stdin.close()
        eng.wait(timeout=30)
        sh("sudo ip netns del pvcli", check=False)
    return out


def awg_egress_test():
    """Abuse protection on AmneziaWG (pv-egress): through the tunnel a site
    on 443 works; mail ports and private addresses are dropped by the
    server (its pv-egress counters show it)."""
    problems = []
    if "pv-egress" not in sh("sudo iptables -S FORWARD", check=False):
        return ["awg egress: no pv-egress jump in FORWARD"]
    peer = sh("sudo ip netns exec c1 awg show awgc peers", check=False).strip().splitlines()
    if not peer:
        return ["awg egress: no test client"]
    sh("sudo ip netns exec c1 awg set awgc peer %s allowed-ips 10.64.0.1/32,1.1.1.1/32,192.168.77.1/32" % peer[0])
    for dst in ("1.1.1.1/32", "192.168.77.1/32"):
        sh("sudo ip netns exec c1 ip route replace %s dev awgc" % dst)
    sh("sudo iptables -Z pv-egress; sudo iptables -Z FORWARD", check=False)
    code = sh("sudo ip netns exec c1 curl -sk -m 10 -o /dev/null -w '%{http_code}' https://1.1.1.1/",
              check=False).strip()
    fwd = sh("sudo iptables -nvxL FORWARD", check=False)
    print(fwd)
    print(sh("sudo iptables -t nat -nvxL POSTROUTING; sysctl net.ipv4.ip_forward", check=False))
    # a "virus" sending mail: 40 tries, each dropped and logged (2 a second at most)
    sh("for i in $(seq 40); do sudo ip netns exec c1 timeout 0.4 bash -c '</dev/tcp/1.1.1.1/25' "
       "2>/dev/null; done; true", check=False, timeout=120)
    sh("sudo ip netns exec c1 ping -c 2 -W 2 192.168.77.1 || true", check=False)
    table = sh("sudo iptables -nvxL pv-egress", check=False)
    print(table)
    print("through the tunnel: https://1.1.1.1 ->", code)
    # what this test is about: pv-egress lets ordinary traffic on to the
    # ACCEPT rule (the way out to the internet differs on a CI runner)
    passed = 0
    for line in fwd.splitlines():
        if re.search(r"ACCEPT .*\bawg0\s+\*", line):
            passed = max(passed, int(line.split()[0]))
    if passed <= 0 and not code.startswith(("2", "3", "4")):
        problems.append("awg egress: traffic to 443 did not get past pv-egress (%s)" % code)

    def hits(pattern):
        for line in table.splitlines():
            if re.search(pattern, line):
                return int(line.split()[0])
        return -1
    if hits(r"pv-x-mail\s") <= 0:
        problems.append("awg egress: port 25 was not dropped")
    if hits(r"DROP .*192\.168\.0\.0/16") <= 0:
        problems.append("awg egress: a private address was not dropped")
    # pv-agent tells who it was (status "abuse", the bot's alert)
    abuse = {}
    for _ in range(18):
        time.sleep(5)
        try:
            abuse = json.loads(sh("sudo cat /var/lib/pv-agent/status.json", check=False) or "{}").get("abuse") or {}
        except ValueError:
            abuse = {}
        if abuse.get(USER.lower(), {}).get("mail", 0) >= 20:
            break
    print("status abuse:", abuse)
    if abuse.get(USER.lower(), {}).get("mail", 0) < 20:
        problems.append("awg egress: pv-agent did not report the user's mail tries: %s" % abuse)
    return problems


def awg_quick_probe_test(entry):
    """The connect probe takes the first AmneziaWG port that answers: with
    every hop port dropped by the network (as some operators do), it does
    not wait the whole timeout for them (it did: 7 s on every connect)."""
    a = next(p for p in entry["protocols"] if p["type"] == "amneziawg")
    if not a.get("hop"):
        return ["awg probe: no hop ports"]
    lo, hi = a["hop"][0], a["hop"][-1]
    path = tempfile.mktemp(suffix=".json")
    with open(path, "w") as f:
        json.dump(dict(entry, host="10.200.0.1", protocols=[a]), f)
    rule = "-t raw %s PREROUTING -i vh -p udp --dport %d:%d -j DROP" % ("%s", lo, hi)
    sh("sudo iptables " + rule % "-I", check=False)
    try:
        t = time.time()
        out = sh("sudo ip netns exec c1 /tmp/pvprobe -quick -entry %s -user %s -pass %s -timeout 7000 2>&1"
                 % (path, USER, PASS), check=False, timeout=120)
        took = time.time() - t
    finally:
        sh("sudo iptables " + rule % "-D", check=False)
    print(out, "took %.1fs with the hop ports dropped" % took)
    if '"amneziawg":-1' in out.replace(" ", "") or '"amneziawg"' not in out:
        return ["awg probe: the main port did not work: %s" % out[-300:]]
    if took > 4:
        return ["awg probe waited for the dropped hop ports: %.1fs" % took]
    return []


def awg_client_test(entry):
    a = next(p for p in entry["protocols"] if p["type"] == "amneziawg")
    conf = """[Interface]
PrivateKey = %s
Jc = %d
Jmin = %d
Jmax = %d
S1 = %d
S2 = %d
H1 = %d
H2 = %d
H3 = %d
H4 = %d

[Peer]
PublicKey = %s
Endpoint = 10.200.0.1:%d
AllowedIPs = 10.64.0.1/32
PersistentKeepalive = 5
""" % (pvcreds.awg_private(USER, PASS), a["jc"], a["jmin"], a["jmax"], a["s1"], a["s2"], a["h1"], a["h2"],
       a["h3"], a["h4"], a["public_key"], a["port"])
    with open("/tmp/awgc.conf", "w") as f:
        f.write(conf)
    # a client left from an earlier run of this test goes first
    cmds = """ip netns del c1 2>/dev/null; ip link del vh 2>/dev/null; sleep 1
set -e
ip netns add c1
ip link add vh type veth peer name vc
ip link set vc netns c1
ip addr add 10.200.0.1/24 dev vh; ip link set vh up
ip netns exec c1 ip addr add 10.200.0.2/24 dev vc
ip netns exec c1 ip link set vc up; ip netns exec c1 ip link set lo up
ip netns exec c1 ip link add awgc type amneziawg 2>/dev/null || ip netns exec c1 amneziawg-go awgc
sleep 1
ip netns exec c1 awg setconf awgc /tmp/awgc.conf
ip netns exec c1 ip addr add %s/32 dev awgc
ip netns exec c1 ip link set awgc up
ip netns exec c1 ip route add 10.64.0.1/32 dev awgc
ip netns exec c1 ping -c 3 -W 3 10.64.0.1
""" % pvcreds.awg_address(USER)
    p = subprocess.run(["sudo", "bash", "-c", cmds], capture_output=True, text=True)
    print(p.stdout[-1500:], p.stderr[-1500:])
    if p.returncode != 0:
        return ["awg client could not reach the server"]
    if not a.get("hop"):
        return ["awg entry has no hop ports"]
    # a fresh tunnel through one of the hop ports (what the app moves to
    # when a network cuts the flow on the main port)
    hop_port = a["hop"][0] + 7
    with open("/tmp/awgc.conf", "w") as f:
        f.write(conf.replace("Endpoint = 10.200.0.1:%d" % a["port"], "Endpoint = 10.200.0.1:%d" % hop_port))
    again = """set -e
ip netns exec c1 ip link del awgc
ip netns exec c1 ip link add awgc type amneziawg 2>/dev/null || ip netns exec c1 amneziawg-go awgc
sleep 1
ip netns exec c1 awg setconf awgc /tmp/awgc.conf
ip netns exec c1 ip addr add %s/32 dev awgc
ip netns exec c1 ip link set awgc up
ip netns exec c1 ip route add 10.64.0.1/32 dev awgc
ip netns exec c1 ping -c 3 -W 3 10.64.0.1
ip netns exec c1 awg show awgc
""" % pvcreds.awg_address(USER)
    p = subprocess.run(["sudo", "bash", "-c", again], capture_output=True, text=True)
    print("hop port %d:" % hop_port, p.stdout[-1500:], p.stderr[-1500:])
    return [] if p.returncode == 0 else ["awg client could not reach the server on hop port %d" % hop_port]


if __name__ == "__main__":
    main()
