#!/usr/bin/env python3
"""Unit tests for scripts/aggregate.py (run: python3 -m unittest discover -s tests -v)."""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import aggregate as ag  # noqa: E402

UUID = "11111111-1111-1111-1111-111111111111"


def vmess_link(**kw):
    j = {"v": "2", "ps": "test", "add": "1.2.3.4", "port": "443", "id": UUID,
         "aid": "0", "scy": "auto", "net": "ws", "type": "none",
         "host": "cdn.example.com", "path": "/ws", "tls": "tls",
         "sni": "cdn.example.com"}
    j.update(kw)
    return "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()


class ParseTests(unittest.TestCase):
    def test_vmess_ws_tls(self):
        n = ag.parse_link(vmess_link(path="/ws?ed=2048"))
        self.assertEqual(n["proto"], "vmess")
        self.assertEqual(n["security"], "tls")
        self.assertEqual(n["net"], "ws")
        self.assertEqual(n["ws_host"], "cdn.example.com")
        self.assertEqual(n["ws_path"], "/ws?ed=2048")
        o = ag.singbox_outbound(n, "t")
        self.assertEqual(o["type"], "vmess")
        self.assertEqual(o["tls"]["server_name"], "cdn.example.com")
        self.assertEqual(o["transport"]["type"], "ws")
        c = ag.clash_proxy(n, "t")
        self.assertEqual(c["type"], "vmess")
        self.assertEqual(c["network"], "ws")
        self.assertEqual(c["ws-opts"]["headers"]["Host"], "cdn.example.com")

    def test_vmess_raw_maps_to_tcp(self):
        n = ag.parse_link(vmess_link(net="raw", tls="", host="", path=""))
        self.assertEqual(n["net"], "tcp")
        self.assertEqual(n["security"], "none")

    def test_vmess_grpc(self):
        n = ag.parse_link(vmess_link(net="grpc", path="mysvc", tls="tls"))
        self.assertEqual(n["net"], "grpc")
        self.assertEqual(n["service_name"], "mysvc")
        o = ag.singbox_outbound(n, "t")
        self.assertEqual(o["transport"], {"type": "grpc", "service_name": "mysvc"})
        # render_uri must keep the grpc service name in "path"
        uri = ag.render_uri(n, "US-vmess-001")
        j = json.loads(base64.b64decode(uri.split("://", 1)[1]).decode())
        self.assertEqual(j["path"], "mysvc")
        self.assertEqual(j["ps"], "US-vmess-001")

    def test_vless_reality_vision(self):
        pbk = "A" * 43
        link = (f"vless://{UUID}@1.2.3.4:443?encryption=none&security=reality"
                f"&sni=www.microsoft.com&fp=chrome&pbk={pbk}&sid=abcd"
                f"&type=tcp&flow=xtls-rprx-vision#reality")
        n = ag.parse_link(link)
        self.assertEqual(n["security"], "reality")
        self.assertEqual(n["flow"], "xtls-rprx-vision")
        self.assertEqual(n["pbk"], pbk)
        self.assertEqual(n["sid"], "abcd")
        o = ag.singbox_outbound(n, "t")
        self.assertEqual(o["flow"], "xtls-rprx-vision")
        self.assertTrue(o["tls"]["reality"]["enabled"])
        self.assertEqual(o["tls"]["reality"]["public_key"], pbk)
        self.assertEqual(o["tls"]["utls"]["fingerprint"], "chrome")
        c = ag.clash_proxy(n, "t")
        self.assertEqual(c["reality-opts"], {"public-key": pbk, "short-id": "abcd"})
        self.assertEqual(c["client-fingerprint"], "chrome")
        self.assertEqual(c["flow"], "xtls-rprx-vision")

    def test_vless_reality_without_pbk_rejected(self):
        link = f"vless://{UUID}@1.2.3.4:443?security=reality&sni=www.microsoft.com&type=tcp#x"
        self.assertIsNone(ag.parse_link(link))

    def test_vless_ws_none(self):
        link = f"vless://{UUID}@ws.example.com:80?type=ws&host=ws.example.com&path=%2Fabc&security=none#x"
        n = ag.parse_link(link)
        self.assertEqual(n["net"], "ws")
        self.assertEqual(n["security"], "none")
        self.assertEqual(n["ws_path"], "/abc")
        o = ag.singbox_outbound(n, "t")
        self.assertNotIn("tls", o)
        self.assertEqual(o["transport"]["path"], "/abc")

    def test_vless_xhttp_rejected(self):
        link = f"vless://{UUID}@1.2.3.4:443?type=xhttp&security=tls&sni=x.com#x"
        self.assertIsNone(ag.parse_link(link))

    def test_trojan_ws(self):
        link = "trojan://pass123@1.2.3.4:443?sni=t.example.com&type=ws&host=t.example.com&path=%2Fws#t"
        n = ag.parse_link(link)
        self.assertEqual(n["proto"], "trojan")
        self.assertEqual(n["security"], "tls")
        self.assertEqual(n["net"], "ws")
        o = ag.singbox_outbound(n, "t")
        self.assertEqual(o["password"], "pass123")
        self.assertEqual(o["tls"]["server_name"], "t.example.com")
        c = ag.clash_proxy(n, "t")
        self.assertEqual(c["sni"], "t.example.com")
        self.assertEqual(c["network"], "ws")

    def test_ss_sip002(self):
        ui = base64.urlsafe_b64encode(b"aes-256-gcm:pw123").decode().rstrip("=")
        n = ag.parse_link(f"ss://{ui}@1.2.3.4:8388#ss1")
        self.assertEqual(n["cipher"], "aes-256-gcm")
        self.assertEqual(n["user"], "pw123")
        self.assertEqual(n["host"], "1.2.3.4")
        self.assertEqual(n["port"], 8388)
        o = ag.singbox_outbound(n, "t")
        self.assertEqual(o["type"], "shadowsocks")
        self.assertEqual(o["method"], "aes-256-gcm")
        c = ag.clash_proxy(n, "t")
        self.assertEqual(c["type"], "ss")
        self.assertEqual(c["cipher"], "aes-256-gcm")

    def test_ss_legacy(self):
        d = base64.b64encode(b"chacha20-ietf-poly1305:pw@1.2.3.4:8388").decode()
        n = ag.parse_link(f"ss://{d}#ss2")
        self.assertEqual(n["cipher"], "chacha20-ietf-poly1305")
        self.assertEqual(n["user"], "pw")
        self.assertEqual(n["host"], "1.2.3.4")

    def test_ss_2022_plain(self):
        n = ag.parse_link("ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@1.2.3.4:443#ss3")
        self.assertEqual(n["cipher"], "2022-blake3-aes-128-gcm")
        self.assertEqual(n["user"], "AAAAAAAAAAAAAAAAAAAAAA==")

    def test_ss_plugin(self):
        ui = base64.urlsafe_b64encode(b"aes-256-gcm:pw").decode().rstrip("=")
        link = f"ss://{ui}@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#ss4"
        n = ag.parse_link(link)
        self.assertEqual(n["plugin"], "obfs-local")
        self.assertEqual(n["plugin_opts"], "obfs=http;obfs-host=example.com")
        c = ag.clash_proxy(n, "t")
        self.assertEqual(c["plugin-opts"], {"obfs": "http", "obfs-host": "example.com"})
        o = ag.singbox_outbound(n, "t")
        self.assertEqual(o["plugin"], "obfs-local")
        self.assertEqual(o["plugin_opts"], "obfs=http;obfs-host=example.com")

    def test_hysteria2(self):
        link = "hysteria2://pw@1.2.3.4:443?sni=example.com&insecure=1&obfs=salamander&obfs-password=op#h"
        n = ag.parse_link(link)
        self.assertEqual(n["proto"], "hysteria2")
        self.assertEqual(n["user"], "pw")
        self.assertEqual(n["obfs"], "salamander")
        self.assertEqual(n["obfs_password"], "op")
        o = ag.singbox_outbound(n, "t")
        self.assertEqual(o["type"], "hysteria2")
        self.assertEqual(o["obfs"], {"type": "salamander", "password": "op"})
        self.assertEqual(o["tls"]["alpn"], ["h3"])
        c = ag.clash_proxy(n, "t")
        self.assertEqual(c["type"], "hysteria2")
        self.assertEqual(c["obfs"], "salamander")

    def test_hy2_alias(self):
        n = ag.parse_link("hy2://pw@1.2.3.4:443?sni=example.com#h")
        self.assertEqual(n["proto"], "hysteria2")

    def test_tuic(self):
        link = f"tuic://{UUID}:pw@1.2.3.4:443?congestion_control=bbr&alpn=h3&sni=example.com#t"
        n = ag.parse_link(link)
        self.assertEqual(n["proto"], "tuic")
        self.assertEqual(n["user"], UUID)
        self.assertEqual(n["password"], "pw")
        o = ag.singbox_outbound(n, "t")
        self.assertEqual(o["type"], "tuic")
        self.assertEqual(o["congestion_control"], "bbr")
        c = ag.clash_proxy(n, "t")
        self.assertEqual(c["type"], "tuic")
        self.assertEqual(c["congestion-controller"], "bbr")

    def test_anytls(self):
        n = ag.parse_link("anytls://pw@1.2.3.4:443?sni=example.com&fp=chrome#a")
        self.assertEqual(n["proto"], "anytls")
        self.assertEqual(n["user"], "pw")
        o = ag.singbox_outbound(n, "t")
        self.assertEqual(o["type"], "anytls")
        self.assertEqual(o["tls"]["utls"]["fingerprint"], "chrome")
        c = ag.clash_proxy(n, "t")
        self.assertEqual(c["type"], "anytls")

    def test_invalid_hosts_rejected(self):
        self.assertIsNone(ag.parse_link(f"vless://{UUID}@127.0.0.1:443?type=tcp#x"))
        self.assertIsNone(ag.parse_link(f"vless://{UUID}@192.168.1.1:443?type=tcp#x"))
        self.assertIsNone(ag.parse_link("vless://not-a-uuid@1.2.3.4:443?type=tcp#x"))

    def test_bad_percent_path_sanitized(self):
        link = f"vless://{UUID}@1.2.3.4:443?type=ws&security=tls&sni=x.com&path=%2Fws%--#x"
        n = ag.parse_link(link)
        self.assertEqual(n["ws_path"], "/ws%25--")


class ExtractTests(unittest.TestCase):
    def test_extract_plain(self):
        txt = "\n".join([f"vless://{UUID}@1.2.3.{i}:443?type=tcp#n{i}" for i in range(6)])
        self.assertEqual(len(ag.extract_links(txt)), 6)

    def test_extract_whole_base64(self):
        inner = "\n".join([f"trojan://pw@1.2.3.{i}:443#n{i}" for i in range(3)])
        txt = base64.b64encode(inner.encode()).decode()
        self.assertEqual(len(ag.extract_links(txt)), 3)

    def test_extract_per_line_base64(self):
        lines = []
        for i in range(4):
            l = f"vless://{UUID}@1.2.3.{i}:443?type=ws&security=tls&sni=x.com#n{i}"
            lines.append(base64.urlsafe_b64encode(l.encode()).decode().rstrip("="))
        self.assertEqual(len(ag.extract_links("\n".join(lines))), 4)


class ClashYamlTests(unittest.TestCase):
    YAML = """
proxies:
  - name: r1
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: www.microsoft.com
    flow: xtls-rprx-vision
    network: tcp
    client-fingerprint: chrome
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: abcd
  - name: v1
    type: vmess
    server: 5.6.7.8
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    alterId: 0
    cipher: auto
    tls: true
    servername: cdn.example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.com
  - name: s1
    type: ss
    server: 9.9.9.9
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - name: h1
    type: hysteria2
    server: 8.8.8.8
    port: 443
    password: pw
    sni: example.com
"""
    def test_parse_clash_yaml(self):
        nodes = ag.nodes_from_clash_yaml(self.YAML)
        self.assertEqual(len(nodes), 4)
        by = {n["proto"]: n for n in nodes}
        self.assertEqual(by["vless"]["security"], "reality")
        self.assertEqual(by["vless"]["flow"], "xtls-rprx-vision")
        self.assertEqual(by["vmess"]["net"], "ws")
        self.assertEqual(by["vmess"]["ws_host"], "cdn.example.com")
        self.assertEqual(by["ss"]["cipher"], "aes-256-gcm")
        self.assertEqual(by["hysteria2"]["user"], "pw")


class KeyAndUriTests(unittest.TestCase):
    def test_dedupe_and_backend_keys(self):
        a = ag.parse_link(vmess_link())
        b = ag.parse_link(vmess_link(ps="other name"))
        self.assertEqual(ag.node_key(a), ag.node_key(b))
        c = ag.parse_link(vmess_link(path="/other"))
        self.assertNotEqual(ag.node_key(a), ag.node_key(c))
        self.assertEqual(ag.backend_key(a), ag.backend_key(b))

    def test_render_uri_vless_fragment(self):
        link = f"vless://{UUID}@1.2.3.4:443?type=tcp&security=tls&sni=x.com#old"
        n = ag.parse_link(link)
        uri = ag.render_uri(n, "US-vless-001-100ms")
        self.assertTrue(uri.startswith(f"vless://{UUID}@1.2.3.4:443?"))
        self.assertTrue(uri.endswith("#US-vless-001-100ms"))
        self.assertNotIn("#old", uri)


class ChinaReachabilityTests(unittest.TestCase):
    def test_globalping_filter(self):
        from unittest import mock

        class FakeGP:
            def __init__(self):
                self.ids = {}

            def __call__(self, method, url, body=None, timeout=20):
                if method == "POST":
                    key = (body["target"], body["measurementOptions"]["port"])
                    mid = f"m{len(self.ids) + 1}"
                    self.ids[mid] = key
                    return {"id": mid}, {"X-RateLimit-Remaining": "50"}
                key = self.ids[url.rsplit("/", 1)[-1]]
                tcp = None if key[0] == "10.0.0.1" or key[0] == "8.8.8.8" else 30
                return {"status": "finished",
                        "results": [{"result": {"status": "finished", "timings": {"tcp": tcp}}}]}, {}

        def mk(host, port, proto="vless"):
            return {"proto": proto, "host": host, "port": port, "user": UUID, "name": "",
                    "raw": "", "net": "tcp", "security": "none", "sni": "",
                    "ws_host": host, "ws_path": "/", "service_name": "", "flow": "",
                    "pbk": "", "sid": ""}

        nodes = [mk("199.19.77.87", 443), mk("8.8.8.8", 81), mk("104.18.41.157", 443),
                 mk("example.com", 443, "hysteria2")]
        nodes[0]["china_ok_prior"] = True
        fake = FakeGP()
        with mock.patch.object(ag, "_gp_http", fake), mock.patch("time.sleep"):
            reach, info, blocked = ag.stage_china_reachability(nodes)
        self.assertTrue(reach[ag.state_id(nodes[0])])
        self.assertFalse(reach[ag.state_id(nodes[1])])
        self.assertIsNone(reach[ag.state_id(nodes[2])])  # CF anycast left unknown
        self.assertIsNone(reach[ag.state_id(nodes[3])])  # UDP not checked
        self.assertEqual(info["skipped_state"], 1)
        self.assertEqual(info["checked"], 1)  # only the blocked host was measured
        self.assertEqual(blocked, ["8.8.8.8:81"])

        # A target remembered as blocked is skipped without spending quota.
        with mock.patch.object(ag, "_gp_http", fake), mock.patch("time.sleep"):
            reach2, info2, blocked2 = ag.stage_china_reachability(nodes, {"8.8.8.8:81": "x"})
        self.assertFalse(reach2[ag.state_id(nodes[1])])
        self.assertEqual(info2["skipped_blocked"], 1)
        self.assertEqual(info2["checked"], 0)
        self.assertEqual(blocked2, [])


class SingboxSchemaTests(unittest.TestCase):
    def test_all_outbounds_pass_singbox_check(self):
        sb = ag.find_singbox()
        if not sb:
            self.skipTest("sing-box binary not found")
        pbk = "A" * 43
        links = [
            vmess_link(),
            vmess_link(net="grpc", path="svc", tls="tls"),
            f"vless://{UUID}@1.2.3.4:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk={pbk}&sid=abcd&type=tcp&flow=xtls-rprx-vision#r",
            f"vless://{UUID}@ws.example.com:80?type=ws&host=ws.example.com&path=%2Fabc&security=none#w",
            f"vless://{UUID}@1.2.3.4:443?type=grpc&security=tls&sni=x.com&serviceName=svc#g",
            f"vless://{UUID}@1.2.3.4:443?type=httpupgrade&security=tls&sni=x.com&host=x.com&path=%2F#hu",
            "trojan://pw@1.2.3.4:443?sni=t.example.com&type=ws&host=t.example.com&path=%2Fws#t",
            "hysteria2://pw@1.2.3.4:443?sni=example.com&obfs=salamander&obfs-password=op#h",
            f"tuic://{UUID}:pw@1.2.3.4:443?congestion_control=bbr&alpn=h3&sni=example.com#t",
            "anytls://pw@1.2.3.4:443?sni=example.com&fp=chrome#a",
            "ss://" + base64.urlsafe_b64encode(b"aes-256-gcm:pw").decode().rstrip("=") + "@1.2.3.4:8388#s",
        ]
        nodes = [ag.parse_link(l) for l in links]
        self.assertTrue(all(nodes))
        items = [(n, 25000 + i) for i, n in enumerate(nodes)]
        cfg = ag._build_batch_config(items, 0)
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "cfg.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            r = subprocess.run([sb, "check", "-c", p], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)


if __name__ == "__main__":
    unittest.main()
