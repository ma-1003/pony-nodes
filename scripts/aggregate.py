#!/usr/bin/env python3
"""pony-nodes: aggregate public free proxy nodes, dedupe, liveness-test, publish.

Sources are public aggregators only, no login required.
Runs in GitHub Actions (real direct egress) and locally in the VM
(VM egress is proxied / TCP-reset, so a <5% pass rate there means
env_blocked, NOT that all nodes are dead -- keep everything then).
Stdlib only, except PyYAML if available (falls back to hand-written YAML).
"""
import base64
import concurrent.futures
import json
import os
import re
import socket
import sys
import urllib.request
import urllib.error
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, unquote, parse_qs

try:
    import yaml
    HAVE_YAML = True
except Exception:
    HAVE_YAML = False

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")
DOCS = os.path.join(ROOT, "docs")

SOURCES = [
    "https://raw.githubusercontent.com/free18/v2ray/main/v.txt",
    "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/nodes.txt",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/static/sub_en",
    "https://raw.githubusercontent.com/CNT-Cafe/Public-Configs/main/%E2%9C%A7%20Public%20Configs",
    # Date-stamped backup only; will 404 after the day passes -- skip on failure.
    "https://raw.githubusercontent.com/clashfreenodecom/clashfreenode.com/main/feed/clash-20261209.yaml",
]

LINK_RE = re.compile(
    r"(?:vmess|vless|trojan|ss|ssr|hy2|hysteria2|tuic|anytls|wireguard)://[^\s\"'<>`]+"
)

# flag emoji (two regional indicators) -> country code
FLAG_MAP = {
    "🇺🇸": "US", "🇯🇵": "JP", "🇸🇬": "SG", "🇭🇰": "HK", "🇹🇼": "TW",
    "🇰🇷": "KR", "🇬🇧": "GB", "🇩🇪": "DE", "🇫🇷": "FR", "🇨🇦": "CA",
    "🇳🇱": "NL", "🇦🇺": "AU", "🇧🇷": "BR", "🇮🇳": "IN", "🇹🇭": "TH",
    "🇻🇳": "VN", "🇮🇩": "ID", "🇲🇾": "MY", "🇵🇭": "PH", "🇷🇺": "RU",
    "🇹🇷": "TR", "🇮🇹": "IT", "🇪🇸": "ES", "🇵🇱": "PL", "🇸🇪": "SE",
    "🇨🇭": "CH", "🇦🇹": "AT", "🇳🇴": "NO", "🇫🇮": "FI", "🇩🇰": "DK",
    "🇮🇪": "IE", "🇵🇹": "PT", "🇬🇷": "GR", "🇨🇿": "CZ", "🇺🇦": "UA",
    "🇲🇽": "MX", "🇦🇷": "AR", "🇨🇱": "CL", "🇿🇦": "ZA", "🇦🇪": "AE",
    "🇮🇱": "IL", "🇳🇿": "NZ", "🇷🇴": "RO", "🇭🇺": "HU",
}
NAME_MAP = [
    ("美国", "US"), ("日本", "JP"), ("新加坡", "SG"), ("香港", "HK"),
    ("台湾", "TW"), ("韩国", "KR"), ("英国", "GB"), ("德国", "DE"),
    ("法国", "FR"), ("加拿大", "CA"), ("荷兰", "NL"), ("澳大利亚", "AU"),
    ("澳洲", "AU"), ("巴西", "BR"), ("印度", "IN"), ("泰国", "TH"),
    ("越南", "VN"), ("印尼", "ID"), ("马来西亚", "MY"), ("菲律宾", "PH"),
    ("俄罗斯", "RU"), ("土耳其", "TR"), ("意大利", "IT"), ("西班牙", "ES"),
    ("波兰", "PL"), ("瑞典", "SE"), ("瑞士", "CH"), ("奥地利", "AT"),
    ("挪威", "NO"), ("芬兰", "FI"), ("丹麦", "DK"), ("爱尔兰", "IE"),
    ("葡萄牙", "PT"), ("墨西哥", "MX"), ("阿根廷", "AR"), ("南非", "ZA"),
    ("阿联酋", "AE"), ("以色列", "IL"), ("新西兰", "NZ"), ("罗马尼亚", "RO"),
    ("USA", "US"), ("US", "US"), ("Japan", "JP"), ("Singapore", "SG"),
    ("Hong Kong", "HK"), ("Taiwan", "TW"), ("Korea", "KR"), ("United Kingdom", "GB"),
    ("UK", "GB"), ("Germany", "DE"), ("France", "FR"), ("Canada", "CA"),
    ("Netherlands", "NL"), ("Australia", "AU"), ("Brazil", "BR"),
    ("India", "IN"), ("Thailand", "TH"), ("Vietnam", "VN"),
    ("Turkey", "TR"), ("Italy", "IT"), ("Spain", "ES"), ("Poland", "PL"),
    ("Sweden", "SE"), ("Mexico", "MX"),
]
CODE_RE = re.compile(r"\b(US|JP|SG|HK|TW|KR|GB|DE|FR|CA|NL|AU|BR|IN|TH|VN|ID|MY|PH|RU|TR|IT|ES|PL|SE|CH|AT|NO|FI|DK|IE|PT|MX|AR|CL|ZA|AE|IL|NZ|RO|HU|CZ|UA)\b")


def beijing_now():
    return datetime.now(timezone(timedelta(hours=8)))


def b64decode_padded(s):
    s = re.sub(r"\s+", "", s)
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def fetch(url, timeout=25):
    req = urllib.request.Request(url, headers={"User-Agent": "pony-nodes/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="ignore")


def extract_links(text):
    links = LINK_RE.findall(text)
    if len(links) >= 5:
        return links
    # whole-file base64 subscription?
    try:
        decoded = b64decode_padded(text.strip()).decode("utf-8", errors="ignore")
        links2 = LINK_RE.findall(decoded)
        if links2:
            return links2
    except Exception:
        pass
    # per-line base64
    out = list(links)
    for line in text.splitlines():
        line = line.strip()
        if len(line) > 20 and "://" not in line:
            try:
                d = b64decode_padded(line).decode("utf-8", errors="ignore")
                out.extend(LINK_RE.findall(d))
            except Exception:
                continue
    return out


def parse_link(link):
    """Return dict(proto, host, port, user, name, raw) or None."""
    try:
        m = re.match(r"^([a-z0-9]+)://(.*)$", link, re.I)
        if not m:
            return None
        proto = m.group(1).lower()
        rest = m.group(2)
        # fragment = display name
        if "#" in rest:
            rest, frag = rest.split("#", 1)
            name = unquote(frag)
        else:
            name = ""
        host, port, user = "", 0, ""
        if proto == "vmess":
            try:
                j = json.loads(b64decode_padded(rest).decode("utf-8", errors="ignore"))
                host = j.get("add") or j.get("host") or ""
                port = int(j.get("port") or 0)
                user = j.get("id") or ""
                name = name or j.get("ps") or ""
                return {"proto": proto, "host": host, "port": port, "user": user,
                        "name": name, "raw": link, "vmess": j}
            except Exception:
                return None
        if proto in ("vless", "trojan", "tuic", "hy2", "hysteria2", "anytls", "wireguard"):
            p = urlparse(link)
            host = p.hostname or ""
            port = p.port or 0
            user = unquote(p.username or "")
            return {"proto": proto, "host": host, "port": port, "user": user,
                    "name": name, "raw": link, "parsed": p}
        if proto == "ss":
            # ss://base64(method:password)@host:port  or ss://base64(method:password@host:port)
            try:
                if "@" in rest:
                    info_b64, hostport = rest.rsplit("@", 1)
                    info = b64decode_padded(info_b64).decode("utf-8", errors="ignore")
                    if ":" in info:
                        _, user = info.split(":", 1)
                    else:
                        user = info
                    hp = hostport.split(":")
                    host = hp[0]
                    port = int(hp[1]) if len(hp) > 1 else 0
                else:
                    d = b64decode_padded(rest).decode("utf-8", errors="ignore")
                    # method:password@host:port
                    if "@" in d:
                        info, hostport = d.rsplit("@", 1)
                        _, user = info.split(":", 1) if ":" in info else ("", info)
                        hp = hostport.split(":")
                        host = hp[0]
                        port = int(hp[1]) if len(hp) > 1 else 0
                    else:
                        return None
                return {"proto": proto, "host": host, "port": port, "user": user,
                        "name": name, "raw": link}
            except Exception:
                return None
        # ssr and others: best-effort urlparse
        p = urlparse(link)
        host = p.hostname or ""
        port = p.port or 0
        return {"proto": proto, "host": host, "port": port, "user": "",
                "name": name, "raw": link, "parsed": p}
    except Exception:
        return None


def country_of(name):
    if not name:
        return "Other"
    for flag, code in FLAG_MAP.items():
        if flag in name:
            return code
    for kw, code in NAME_MAP:
        if kw in name:
            return code
    m = CODE_RE.search(name)
    if m:
        return m.group(1)
    return "Other"


def tcp_test(host, port, timeout=3):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def clash_proxy(node, new_name):
    proto, host, port = node["proto"], node["host"], node["port"]
    if proto == "vmess":
        j = node.get("vmess", {})
        d = {"name": new_name, "type": "vmess", "server": host, "port": port,
             "uuid": j.get("id", ""), "alterId": int(j.get("aid") or 0),
             "cipher": j.get("scy") or "auto", "tls": bool(j.get("tls")),
             "skip-cert-verify": True}
        if j.get("net") == "ws":
            d["network"] = "ws"
            d["ws-opts"] = {"path": j.get("path") or "/", "headers": {"Host": j.get("host") or host}}
        if j.get("sni"):
            d["servername"] = j["sni"]
        return d
    if proto == "vless":
        p = node.get("parsed")
        q = parse_qs(p.query) if p else {}
        d = {"name": new_name, "type": "vless", "server": host, "port": port,
             "uuid": node["user"], "tls": q.get("security", [""])[0] in ("tls", "reality"),
             "skip-cert-verify": True}
        if q.get("sni"):
            d["servername"] = q["sni"][0]
        if q.get("flow"):
            d["flow"] = q["flow"][0]
        net = q.get("type", ["tcp"])[0]
        if net == "ws":
            d["network"] = "ws"
            d["ws-opts"] = {"path": q.get("path", ["/"])[0],
                            "headers": {"Host": q.get("host", [host])[0]}}
        return d
    if proto == "trojan":
        p = node.get("parsed")
        q = parse_qs(p.query) if p else {}
        d = {"name": new_name, "type": "trojan", "server": host, "port": port,
             "password": node["user"], "sni": q.get("sni", [host])[0],
             "skip-cert-verify": True}
        return d
    if proto == "ss":
        # cipher/password best effort from raw
        cipher, password = "aes-256-gcm", node["user"]
        try:
            rest = node["raw"].split("://", 1)[1].split("#")[0]
            if "@" in rest:
                info = b64decode_padded(rest.rsplit("@", 1)[0]).decode("utf-8", errors="ignore")
                if ":" in info:
                    cipher, password = info.split(":", 1)
        except Exception:
            pass
        return {"name": new_name, "type": "ss", "server": host, "port": port,
                "cipher": cipher, "password": password, "udp": True}
    return None


def singbox_outbound(node, new_name):
    proto = node["proto"]
    base = {"tag": new_name, "server": node["host"], "server_port": node["port"]}
    if proto == "vmess":
        j = node.get("vmess", {})
        return {**base, "type": "vmess", "uuid": j.get("id", ""),
                "security": j.get("scy") or "auto", "alter_id": int(j.get("aid") or 0)}
    if proto == "vless":
        return {**base, "type": "vless", "uuid": node["user"], "flow": ""}
    if proto == "trojan":
        return {**base, "type": "trojan", "password": node["user"]}
    if proto == "ss":
        cipher, password = "aes-256-gcm", node["user"]
        try:
            rest = node["raw"].split("://", 1)[1].split("#")[0]
            if "@" in rest:
                info = b64decode_padded(rest.rsplit("@", 1)[0]).decode("utf-8", errors="ignore")
                if ":" in info:
                    cipher, password = info.split(":", 1)
        except Exception:
            pass
        return {**base, "type": "shadowsocks", "method": cipher, "password": password}
    return None


def main():
    os.makedirs(DIST, exist_ok=True)
    os.makedirs(DOCS, exist_ok=True)
    sources_stat = []
    seen = set()
    nodes = []  # parsed dicts in source order
    for url in SOURCES:
        try:
            text = fetch(url)
            links = extract_links(text)
            # YAML-only source (clashfreenode): no raw links -> count 0, skip
            kept = 0
            for link in links:
                parsed = parse_link(link)
                if not parsed or not parsed["host"] or not parsed["port"]:
                    continue
                key = (parsed["proto"], parsed["host"], parsed["port"], parsed["user"])
                if key in seen:
                    continue
                seen.add(key)
                parsed["country"] = country_of(parsed["name"])
                nodes.append(parsed)
                kept += 1
            sources_stat.append({"url": url, "fetched": True, "count": kept})
            print(f"OK {url} -> {kept} new")
        except Exception as e:
            sources_stat.append({"url": url, "fetched": False, "count": 0, "error": str(e)[:120]})
            print(f"FAIL {url}: {e}")

    print(f"deduped total: {len(nodes)}")

    # TCP liveness test (only nodes with a host/port)
    tested = True
    reason = ""
    passed = 0
    alive = nodes
    if nodes:
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
            results = list(ex.map(lambda n: tcp_test(n["host"], n["port"], 3), nodes))
        passed = sum(results)
        rate = passed / len(nodes) if nodes else 0
        print(f"tcp test: {passed}/{len(nodes)} = {rate:.1%}")
        if rate < 0.05:
            tested = False
            reason = "env_blocked"
            alive = nodes  # keep everything, do not emit an empty file
            print("pass rate <5% -> env egress blocked, keeping all nodes, tested=false")
        else:
            alive = [n for n, ok in zip(nodes, results) if ok]

    # Cap at 500 for Clash import safety, keep source order
    capped = alive[:500]

    # Assign display names
    counters = Counter()
    for n in capped:
        counters[(n["country"], n["proto"])] += 1
        n["display"] = f"{n['country']}-{n['proto']}-{counters[(n['country'], n['proto'])]:03d}"

    # sub.txt / sub_base64.txt (all capped nodes, raw links)
    sub_txt = "\n".join(n["raw"] for n in capped) + ("\n" if capped else "")
    with open(os.path.join(DIST, "sub.txt"), "w", encoding="utf-8") as f:
        f.write(sub_txt)
    with open(os.path.join(DIST, "sub_base64.txt"), "w", encoding="utf-8") as f:
        f.write(base64.b64encode(sub_txt.encode("utf-8")).decode())

    # clash.yaml
    proxies = []
    for n in capped:
        p = clash_proxy(n, n["display"])
        if p:
            proxies.append(p)
    names = [p["name"] for p in proxies]
    clash = {
        "port": 7890, "socks-port": 7891, "allow-lan": False,
        "mode": "rule", "log-level": "info",
        "proxies": proxies,
        "proxy-groups": [
            {"name": "自动选择", "type": "url-test", "proxies": names,
             "url": "http://www.gstatic.com/generate_204", "interval": 300},
            {"name": "手动选择", "type": "select", "proxies": names},
            {"name": "PROXY", "type": "select", "proxies": ["自动选择", "手动选择"]},
        ],
        "rules": [
            "GEOIP,CN,DIRECT", "DOMAIN-SUFFIX,cn,DIRECT",
            "MATCH,PROXY",
        ],
    }
    with open(os.path.join(DIST, "clash.yaml"), "w", encoding="utf-8") as f:
        if HAVE_YAML:
            yaml.safe_dump(clash, f, allow_unicode=True, sort_keys=False)
        else:
            f.write("# fallback: PyYAML missing, proxies as JSON comment\n")
            f.write(json.dumps(clash, ensure_ascii=False, indent=2))

    # singbox.json
    outbounds = []
    for n in capped:
        o = singbox_outbound(n, n["display"])
        if o:
            outbounds.append(o)
    singbox = {"outbounds": [{"type": "direct", "tag": "direct"},
                             {"type": "block", "tag": "block"}] + outbounds}
    with open(os.path.join(DIST, "singbox.json"), "w", encoding="utf-8") as f:
        json.dump(singbox, f, ensure_ascii=False, indent=2)

    by_country = dict(Counter(n["country"] for n in capped).most_common())
    by_protocol = dict(Counter(n["proto"] for n in capped).most_common())
    stats = {
        "updated_at": beijing_now().strftime("%Y-%m-%d %H:%M:%S"),
        "updated_at_tz": "Asia/Shanghai",
        "total": len(capped),
        "total_deduped": len(nodes),
        "tested": tested,
        "reason": reason,
        "tcp_passed": passed,
        "tcp_total": len(nodes),
        "by_country": by_country,
        "by_protocol": by_protocol,
        "sources": sources_stat,
    }
    with open(os.path.join(DIST, "stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, indent=2)
    with open(os.path.join(DOCS, "stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, indent=2)

    print(json.dumps(stats, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
