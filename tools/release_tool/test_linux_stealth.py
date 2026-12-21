"""The low-footprint Linux server: only Reality (Vision) and XHTTP on 443."""
import json
import unittest

import linux


def params(**kw):
    p = linux.new_params(dict({"reality_private": "k", "reality_public": "K", "hy2_pin": "x",
                               "vless_dec": "d", "vless_enc": "e", "domain": "example.com",
                               "domain_info": {}}, **kw))
    return p


class Stealth(unittest.TestCase):
    def test_template_has_only_reality_and_xhttp(self):
        t = linux.xray_template(params(stealth=True))
        tags = [ib["tag"] for ib in t["inbounds"]]
        self.assertEqual(tags, ["vless-vision", "vless-xhttp"])
        vision, xhttp = t["inbounds"]
        self.assertEqual(vision["port"], 443)
        self.assertEqual(vision["settings"]["fallbacks"], [{"dest": linux.XHTTP_SOCKET}])
        self.assertEqual(xhttp["listen"], linux.XHTTP_SOCKET)        # behind 443, no port of its own

    def test_entry_and_agent(self):
        p = params(stealth=True)
        e = linux.server_entry("s1", "1.2.3.4", p)
        self.assertEqual([x["type"] for x in e["protocols"]], ["vless-reality-vision", "vless-xhttp-reality"])
        self.assertEqual({x["port"] for x in e["protocols"]}, {443})
        self.assertTrue(e["stealth"])
        self.assertEqual(linux.agent_inbounds(p), {"vless-vision": "vless-vision", "vless-xhttp": "vless"})

    def test_only_xhttp(self):
        p = params(stealth=True, only="xhttp", vision_port=443)
        t = linux.xray_template(p)
        self.assertEqual([ib["tag"] for ib in t["inbounds"]], ["vless-xhttp"])
        x = t["inbounds"][0]
        self.assertEqual(x["port"], 443)                           # Reality + XHTTP directly on 443
        self.assertEqual(x["streamSettings"]["security"], "reality")
        e = linux.server_entry("s1", "1.2.3.4", p)
        self.assertEqual([(x["type"], x["port"]) for x in e["protocols"]], [("vless-xhttp-reality", 443)])
        self.assertEqual(linux.agent_inbounds(p), {"vless-xhttp": "vless"})
        self.assertEqual(linux.protocol_choice(p), "xhttp")

    def test_only_vision(self):
        p = params(stealth=True, only="vision", vision_port=443)
        t = linux.xray_template(p)
        self.assertEqual([ib["tag"] for ib in t["inbounds"]], ["vless-vision"])
        self.assertNotIn("fallbacks", t["inbounds"][0]["settings"])  # nothing behind it
        e = linux.server_entry("s1", "1.2.3.4", p)
        self.assertEqual([(x["type"], x["port"]) for x in e["protocols"]], [("vless-reality-vision", 443)])
        self.assertEqual(linux.agent_inbounds(p), {"vless-vision": "vless-vision"})

    def test_only_awg(self):
        p = params(stealth=True, only="awg", vision_port=443)
        p["awg"].update({"public": "PUB", "port": 51820})
        self.assertEqual(linux.xray_template(p)["inbounds"], [])         # Xray: nothing for users
        e = linux.server_entry("s1", "1.2.3.4", p, awg=True)
        self.assertEqual([x["type"] for x in e["protocols"]], ["amneziawg"])
        self.assertEqual(linux.agent_inbounds(p), {})
        self.assertTrue(linux.awg_on(p))
        self.assertFalse(linux.awg_on(params(stealth=True)))
        self.assertTrue(linux.awg_on(params()))
        self.assertEqual(linux.protocol_choice(p), "awg")
        self.assertIn("AmneziaWG", linux.form_summary(p)[0])

    def test_form_choice(self):
        p = {}
        for choice, stealth, only in (("xhttp", True, "xhttp"), ("vision", True, "vision"),
                                      ("awg", True, "awg"), ("both", True, None), ("full", False, None),
                                      (True, True, None)):
            self.assertIsNone(linux.form_params(p, "", "", choice, ""))
            self.assertEqual((p["stealth"], p.get("only")), (stealth, only), choice)
        self.assertIn("پروتکل", linux.form_params(p, "", "", "nope", ""))
        self.assertIn("فقط با XHTTP", linux.form_summary(dict(stealth=True, only="xhttp"))[0])
        # "only" means nothing on a full server
        self.assertIsNone(linux.stealth_only({"stealth": False, "only": "xhttp"}))

    def test_normal_server_unchanged(self):
        p = params()
        tags = [ib["tag"] for ib in linux.xray_template(p)["inbounds"]]
        self.assertIn("hy2", tags)
        self.assertIn("ss", tags)
        self.assertIn("vless-dns", tags)
        self.assertNotIn("stealth", linux.server_entry("s1", "1.2.3.4", p))
        self.assertIn("hy2", linux.agent_inbounds(p))


if __name__ == "__main__":
    unittest.main()


class Dedicated(unittest.TestCase):
    def test_entry_group_and_replace(self):
        import provision
        p = params(stealth=True, dedicated=12)
        e = linux.server_entry("r12", "5.6.7.8", p)
        self.assertEqual(e["group"], provision.dedicated_group(12))
        self.assertNotEqual(provision.dedicated_group(12), provision.dedicated_group(13))
        self.assertNotIn("12", e["group"][:3])
        old = dict(linux.server_entry("r12-old", "1.1.1.1", p))
        extra = dict(old, name="r12-old-2", host="1.1.1.2", extra_of="r12-old")
        shared = linux.server_entry("de1", "9.9.9.9", params(stealth=True))
        self.assertNotIn("group", shared)
        cfg = {"linux_servers": [shared, old, extra]}
        out = provision.add_linux_server(cfg, e, replace_group=True)
        self.assertEqual([s["name"] for s in out["linux_servers"]], ["de1", "r12"])
        kept = provision.add_linux_server(cfg, e)
        self.assertEqual(len(kept["linux_servers"]), 4)
        # protocol choice keeps the group
        out = provision.apply_protocol_choice(out)
        self.assertEqual(out["linux_servers"][1]["group"], e["group"])


class FormParams(unittest.TestCase):
    """The «سرور لینوکس» form, shared by the release tool and Persian Admin."""

    def test_fields(self):
        p = {"domain": "old.example.com", "domain_info": {"x": 1}, "dedicated": 7}
        self.assertIsNone(linux.form_params(p, " A.Example.com. ", " tok ", True, "12", ["5.5.5.5"]))
        self.assertEqual((p["domain"], p["cf_token"], p["stealth"], p["dedicated"], p["extra_ips"]),
                         ("a.example.com", "tok", True, 12, ["5.5.5.5"]))
        self.assertNotIn("domain_info", p)               # another domain: looked up again
        self.assertIsNone(linux.form_params(p, "", "", False, ""))
        self.assertNotIn("domain", p)
        self.assertNotIn("dedicated", p)                  # shared again
        self.assertEqual(p["extra_ips"], ["5.5.5.5"])     # not in the form: kept

    def test_errors(self):
        self.assertIn("عدد", linux.form_params({}, "", "", True, "12a"))
        self.assertIn("دامنه", linux.form_params({}, "bad domain", "", True, ""))

    def test_summary(self):
        self.assertIn("کم‌ردپا", linux.form_summary({"stealth": True})[0])
        lines = linux.form_summary({"stealth": False, "dedicated": 12})
        self.assertIn("کد 12", lines[0])
        self.assertIn("AmneziaWG", lines[1])

    def test_server_name(self):
        self.assertEqual(linux.server_name({"name": "de 1/x", "id": "r1"}), "de-1-x")
        self.assertEqual(linux.server_name({"id": "r1"}), "r1")


class StealthUserCheck(unittest.TestCase):
    """«بررسی کاربر» on a low-footprint server: TCP 443, no AmneziaWG/UDP."""

    class Host:
        def __init__(self, cap):
            self.cap, self.cmds = cap, []

        def run(self, cmd, timeout=None, check=True):
            self.cmds.append(cmd)
            if "state.json" in cmd:
                return '{"seen": {"u1|vless-xhttp": 1}}'
            if cmd.startswith("command -v"):
                return "/usr/bin/tcpdump"
            if "tcpdump" in cmd:
                return self.cap
            return ""

    def test_connections_reach_443(self):
        h = self.Host("15:40:49.98 eth0 In  IP 5.1.2.3.40000 > 94.158.245.94.443: Flags [S], length 0\n" * 3)
        out = linux.user_check(h, {"stealth": True, "awg": {"port": 24384}}, "U1", "5.1.2.3", seconds=5)
        text = "\n".join(out)
        self.assertIn("کم‌ردپا", text)
        self.assertNotIn("AmneziaWG او", text)
        self.assertIn("vless-xhttp", text)
        self.assertIn("✓ 3 اتصال تازه به 443 رسید: 5.1.2.3 ×3", text)
        dump = [c for c in h.cmds if "tcpdump -n" in c][0]
        self.assertIn("-Q in", dump)
        self.assertIn("src host 5.1.2.3", dump)
        self.assertNotIn("udp", dump)

    def test_nothing_reaches(self):
        out = linux.user_check(self.Host(""), {"stealth": True}, "u1", seconds=5)
        self.assertIn("هیچ اتصال تازه‌ای", out[-1])


class NeighborNames(unittest.TestCase):
    """Reality never borrows a name a filter blocks on sight."""

    def test_suspicious(self):
        for n in ("www.gatekeepvpn.xyz", "v2ray-panel.net", "my-proxy.io", "xray.example.org"):
            self.assertTrue(linux.sni_suspicious(n), n)
        for n in ("www.speedtest.net", "shop.dentalcare.de", "blog.example-garden.com"):
            self.assertFalse(linux.sni_suspicious(n), n)
        self.assertIn("'vpn'", linux.NEIGHBOR_PY)          # the search on the server skips them too

    def test_stored_vpn_name_is_replaced(self):
        class H:
            def __init__(self):
                self.cmds = []

            def run(self, cmd, check=True, timeout=None):
                self.cmds.append(cmd)
                if cmd.startswith("ip -4 route"):
                    return "94.158.245.147"
                if cmd.startswith("python3 /tmp/pv-neighbor.py") and cmd.count(" ") == 2:
                    return '{"found": {"ip": "94.158.245.9", "name": "shop.example-garden.com", "ms": 50}, ' \
                           '"certs": 9, "fit": 2}'
                return ""

            def write(self, path, data, mode=None):
                pass
        p = params(stealth=True, neighbor={"ip": "94.158.245.222", "name": "www.gatekeepvpn.xyz"})
        h = H()
        linux.ensure_neighbor(h, p, log=print)
        self.assertEqual(p["neighbor"]["name"], "shop.example-garden.com")
        self.assertIn("www.gatekeepvpn.xyz", p["old_names"])
        self.assertEqual(linux.reality_sni(p), "shop.example-garden.com")
        # the stored name was not checked again, a search was made
        self.assertFalse(any("94.158.245.222" in c for c in h.cmds))


class AbuseProtection(unittest.TestCase):
    """What users may not do through a server (a provider suspended one)."""

    def test_xray_blocks_mail_worm_ports_and_the_provider(self):
        p = params(stealth=True, wan_net="94.158.245.0/24")
        rules = linux.xray_template(p)["routing"]["rules"]
        self.assertIn({"port": "23,25,135-139,445,465,587,2323", "outboundTag": "block"}, rules)
        self.assertIn({"ip": ["94.158.245.0/24"], "outboundTag": "block"}, rules)
        self.assertNotIn("wan_net", json.dumps(linux.xray_template(params(stealth=True))["routing"]))

    def test_awg_egress_script(self):
        sh = linux.egress_script("94.158.245.0/24")
        for want in ("94.158.245.0/24\" -j pv-x-provider", "192.168.0.0/16", "--dports 25,465,587 -j pv-x-mail",
                     "--dports 23,135:139,445,2323 -j pv-x-worm", "--hashlimit-above 60/sec",
                     "-j pv-x-rate", '--log-prefix "pv-egress:$k "', "-I FORWARD 1 -i \"$IF\" -j pv-egress",
                     "iptables -X pv-egress", "iptables -X pv-x-$k"):
            self.assertIn(want, sh)
        p = params()
        p["awg"].update({"priv": "K", "port": 27775, "hop": [48900, 48950]})

        class H:
            def run(self, cmd, check=True, timeout=None):
                return "eth0"
        conf = linux.awg_conf(H(), p)
        self.assertIn(linux.EGRESS_SH + " up %i", conf)
        self.assertIn(linux.EGRESS_SH + " down %i", conf)

    def test_wan_net(self):
        class H:
            def __init__(self, out):
                self.out = out

            def run(self, cmd, check=True, timeout=None):
                return self.out
        self.assertEqual(linux.wan_net(H("94.158.245.206/24\n")), "94.158.245.0/24")
        self.assertEqual(linux.wan_net(H("94.158.245.206/32")), "94.158.245.0/24")
        self.assertIsNone(linux.wan_net(H("10.1.0.4/16")))           # private: not the provider's
        self.assertIsNone(linux.wan_net(H("")))

    def test_neighbor_search_is_gentle(self):
        self.assertNotIn("ThreadPoolExecutor", linux.NEIGHBOR_PY)   # one address at a time
        self.assertIn("random.shuffle(ips)", linux.NEIGHBOR_PY)
        self.assertIn("time.sleep(0.35)", linux.NEIGHBOR_PY)
        compile(linux.NEIGHBOR_PY, "pv-neighbor.py", "exec")


class RadiusLine(unittest.TestCase):
    def test_lines(self):
        self.assertIsNone(linux.radius_line({}, 1000))
        self.assertIn("✓", linux.radius_line({"ok_at": 990}, 1000))
        line = linux.radius_line({"ok_at": 100, "err_at": 1000, "err": "timed out"}, 1000)
        self.assertIn("✗", line)
        self.assertIn("timed out", line)
        self.assertIn("هرگز", linux.radius_line({"err_at": 1000, "err": "x"}, 1000))
