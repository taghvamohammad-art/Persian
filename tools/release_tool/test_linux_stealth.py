"""The low-footprint Linux server: only Reality (Vision) and XHTTP on 443."""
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
