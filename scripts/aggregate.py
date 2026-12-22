#!/usr/bin/env python3
"""pony-nodes v3: aggregate public free proxy nodes, dedupe, REAL end-to-end verify
with sing-box, rank by stability/speed, publish.

Why v3
------
The old pipeline hand-rolled VLESS/Trojan probes and a WebSocket-101 handshake for
VMess. That had three fatal problems:
  1. False positives: any HTTP 200/301/302 was treated as alive (nginx fallback
     pages of dead trojan creds) and VMess only checked a WS upgrade (no auth).
  2. Coverage holes: SS, VLESS-REALITY, VMess-tcp, gRPC/HTTPUpgrade, Hysteria2,
     TUIC, AnyTLS were never tested and never published, even though they are
     ~60% of modern free-node lists.
  3. Only the first 3500 of ~11k candidates were tested, and stale nodes were
     mixed with fresh ones with no history.

v3 tests every protocol with a real client core (sing-box) through local SOCKS
inbounds: HTTP 204 (Cloudflare), HTTP 204 (Google) in a fresh process, HTTPS 204
via curl, plus exit-IP geo and a small speed test. Only nodes that pass every
stage are published, capped to a few dozen, ordered by multi-run stability and
speed. Nodes that passed last run are kept in data/state.json and retested
first. If nothing passes, dist/ is left untouched (never publish untested nodes).

Usage:
  python3 scripts/aggregate.py                 # full run (needs sing-box)
  python3 scripts/aggregate.py --verify-file dist/sub.txt
  SINGBOX_BIN=/path/to/sing-box python3 scripts/aggregate.py
"""
import argparse
import asyncio
import base64
import concurrent.futures
import contextlib
import gzip
import hashlib
import html as html_lib
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, quote, unquote, urlparse

try:
    import yaml
    HAVE_YAML = True
except Exception:
    HAVE_YAML = False

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")
DOCS = os.path.join(ROOT, "docs")
DATA = os.path.join(ROOT, "data")
STATE_PATH = os.path.join(DATA, "state.json")

# ------------------------------ tunables ------------------------------
OUTPUT_LIMIT = 80          # published nodes (user: "几十个就行")
CANDIDATE_LIMIT = 5000     # nodes that reach sing-box stage 1
TCP_POOL_LIMIT = 10000     # nodes that get a TCP pre-check
MAX_PER_SOURCE = 1500      # cap per source before round-robin selection
TCP_TIMEOUT = 2.5
TCP_CONCURRENCY = 400
SB_BATCH_SIZE = 400
SB_CONCURRENCY = 300
SB_TIMEOUT = 8.0
SPEED_BYTES = 300_000
SPEED_TIMEOUT = 10.0
MAX_PER_COUNTRY = 30
MAX_PER_BACKEND = 3
STATE_KEEP_DAYS = 7
STATE_MAX_UNKNOWN = 0     # with a Globalping token (500 tests/h) spend quota on fresh nodes; old unverified state nodes were always blocked

# ------------------------------ sources ------------------------------
# Curated public sources. Small, frequently-verified sources first; big bulk
# aggregators after. Pool selection is round-robin across sources, and next
# runs reorder by historical yield (data/state.json -> source_stats).
SOURCES = [
    # --- verified / high-yield aggregators ---
    "https://radarhub.top/v2ray.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/stable/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt",
    # --- small / fresh curated lists ---
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub",
    "https://raw.githubusercontent.com/haiwanai/free-nodes/main/sub.txt",
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription_num",
    "https://raw.githubusercontent.com/ProblemTheCode/SylphNet-public/refs/heads/main/sub/sub_plain.txt",
    "https://blog.bgcbuilding.com/freeharbor/sub/best.txt",
    "https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/fastest.txt",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/mix",
    "https://raw.githubusercontent.com/Nima-Monajjemy/v2ray-configs/main/configs.txt",
    "https://raw.githubusercontent.com/Nima-Monajjemy/v2ray-configs-nofolter/main/configs.txt",
    "https://raw.githubusercontent.com/yy1588133/proxy-pool/main/v2ray.txt",
    "https://raw.githubusercontent.com/mfuu/FreeProxies/master/sub",
    "https://raw.githubusercontent.com/WilliamStar007/ClashX-V2Ray-TopFreeProxy/main/combine/v2ray.config.txt",
    "https://raw.githubusercontent.com/bily1258-design/beimi/main/output/subscribe_b64.txt",
    "https://raw.githubusercontent.com/ts-sf/fly/main/v2",
    "https://raw.githubusercontent.com/Ashkan-m/v2ray/main/Sub.txt",
    "https://raw.githubusercontent.com/awesome-vpn/awesome-vpn/master/all",
    "https://raw.githubusercontent.com/kooker/FreeSubsCheck/main/base64.txt",
    "https://raw.githubusercontent.com/jagger235711/V2rayCollector/main/results/mixed_tested.txt",
    "https://raw.githubusercontent.com/pashadolf/Eternal-Sub/main/Github-Gemini.txt",
    "https://raw.githubusercontent.com/v2raydog-node/free-nodes/main/v2ray.txt",
    "https://raw.githubusercontent.com/wenxig/alvin9999-sub/refs/heads/main/data/sub.txt",
    "https://nodes.udptoos.com/subscriptions/base64.txt",
    "https://raw.githubusercontent.com/SoliSpirit/SolVPN/main/all_configs.txt",
    # --- original aggregators ---
    "https://raw.githubusercontent.com/free18/v2ray/main/v.txt",
    "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/nodes.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/static/sub_en",
    "https://raw.githubusercontent.com/CNT-Cafe/Public-Configs/main/%E2%9C%A7%20Public%20Configs",
    # --- bulk wild sources (large, lower live rate, sampled via per-source cap) ---
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/Eleven1985/Scrape-By-Country/main/configs/protocols/AllProtocols.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/server.txt",
    "https://raw.githubusercontent.com/fifthidea/sub/main/sub/sub-full-base64.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
    "https://raw.githubusercontent.com/Firmfox/Proxify/main/v2ray_configs/separated_by_protocol/mixed.txt",
    "https://raw.githubusercontent.com/mheidari98/.proxy/main/all",
    "https://raw.githubusercontent.com/LalatinaHub/Mineral/master/result/nodes",
    "https://raw.githubusercontent.com/Mahdi0024/ProxyCollector/master/sub/proxies.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/all_valid_proxies.txt",
    "https://raw.githubusercontent.com/Argh94/Proxy-List/main/All_Config.txt",
    "https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/nodev2ray.txt",
    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/clashnode.txt",
]

# Telegram web preview, no API key / no login. Raw links + posted sub URLs.
TELEGRAM_CHANNELS = [
    "proxygogogo",
    "CNTCafe",
    "dns68",
    "v2ray_configs_pool",
    "ssrsub",
    "v2rayfree",
    "nodeshare",
    "freenodedaily",
    "jichangcha",
]

# ------------------------------ regex / maps ------------------------------
LINK_RE = re.compile(
    r"(?:vmess|vless|trojan|ss|ssr|hy2|hysteria2|tuic|anytls|wireguard|wg)://[^\s\"'<>`]+"
)
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
SUB_URL_RE = re.compile(
    r"https?://[^\s\"'<>]+(?:/api/v1/client/subscribe\?[^\s\"'<>]*|/subs/[^\s\"'<>]*|/sub[^\s\"'<>]*|v2ray\.php\?key=[A-Za-z0-9]+|clash\.php\?[^\s\"'<>]*|\.txt|\.yaml|\.yml|\.json)"
)
ALLOWED_NETS = {"tcp", "ws", "grpc", "http", "httpupgrade", "quic"}
SS_CIPHERS = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "chacha20-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "rc4-md5",
    "chacha20-ietf", "xchacha20", "none",
}
VMESS_CIPHERS = {"auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero", "aes-128-ctr"}
FP_MAP = {
    "chrome": "chrome", "firefox": "firefox", "safari": "safari", "ios": "ios",
    "android": "android", "edge": "edge", "360": "360", "qq": "qq",
    "random": "random", "randomized": "randomized", "randomizednoalpn": "randomized",
}

FLAG_MAP = {
    "🇺🇸": "US", "🇯🇵": "JP", "🇸🇬": "SG", "🇭🇰": "HK", "🇹🇼": "TW",
    "🇰🇷": "KR", "🇬🇧": "GB", "🇩🇪": "DE", "🇫🇷": "FR", "🇨🇦": "CA",
    "🇳🇱": "NL", "🇦🇺": "AU", "🇧🇷": "BR", "🇮🇳": "IN", "🇹🇭": "TH",
    "🇻🇳": "VN", "🇮🇩": "ID", "🇲🇾": "MY", "🇵🇭": "PH", "🇷🇺": "RU",
    "🇹🇷": "TR", "🇮🇹": "IT", "🇪🇸": "ES", "🇵🇱": "PL", "🇸🇪": "SE",
    "🇨🇭": "CH", "🇦🇹": "AT", "🇳🇴": "NO", "🇫🇮": "FI", "🇩🇰": "DK",
    "🇮🇪": "IE", "🇵🇹": "PT", "🇬🇷": "GR", "🇨🇿": "CZ", "🇺🇦": "UA",
    "🇲🇽": "MX", "🇦🇷": "AR", "🇨🇱": "CL", "🇿🇦": "ZA", "🇦🇪": "AE",
    "🇮🇱": "IL", "🇳🇿": "NZ", "🇷🇴": "RO", "🇭🇺": "HU", "🇨🇳": "CN",
}
NAME_MAP = [
    ("中国", "CN"), ("美国", "US"), ("日本", "JP"), ("新加坡", "SG"), ("香港", "HK"),
    ("台湾", "TW"), ("韩国", "KR"), ("英国", "GB"), ("德国", "DE"),
    ("法国", "FR"), ("加拿大", "CA"), ("荷兰", "NL"), ("澳大利亚", "AU"),
    ("澳洲", "AU"), ("巴西", "BR"), ("印度", "IN"), ("泰国", "TH"),
    ("越南", "VN"), ("印尼", "ID"), ("马来西亚", "MY"), ("菲律宾", "PH"),
    ("俄罗斯", "RU"), ("土耳其", "TR"), ("意大利", "IT"), ("西班牙", "ES"),
    ("波兰", "PL"), ("瑞典", "SE"), ("瑞士", "CH"), ("奥地利", "AT"),
    ("挪威", "NO"), ("芬兰", "FI"), ("丹麦", "DK"), ("爱尔兰", "IE"),
    ("葡萄牙", "PT"), ("墨西哥", "MX"), ("阿根廷", "AR"), ("南非", "ZA"),
    ("阿联酋", "AE"), ("以色列", "IL"), ("新西兰", "NZ"), ("罗马尼亚", "RO"),
    ("USA", "US"), ("Japan", "JP"), ("Singapore", "SG"),
    ("Hong Kong", "HK"), ("Taiwan", "TW"), ("Korea", "KR"), ("United Kingdom", "GB"),
    ("UK", "GB"), ("Germany", "DE"), ("France", "FR"), ("Canada", "CA"),
    ("Netherlands", "NL"), ("Australia", "AU"), ("Brazil", "BR"),
    ("India", "IN"), ("Thailand", "TH"), ("Vietnam", "VN"),
    ("Turkey", "TR"), ("Italy", "IT"), ("Spain", "ES"), ("Poland", "PL"),
    ("Sweden", "SE"), ("Mexico", "MX"),
]
CODE_RE = re.compile(
    r"\b(US|JP|SG|HK|TW|KR|GB|DE|FR|CA|NL|AU|BR|IN|TH|VN|ID|MY|PH|RU|TR|IT|ES|PL|SE|CH|AT|NO|FI|DK|IE|PT|MX|AR|CL|ZA|AE|IL|NZ|RO|HU|CZ|UA|CN)\b"
)

# Cloudflare anycast ranges: nodes fronted by these are usually reachable from
# mainland China even when the backend is a dead-ish CF worker.
CF_NETS = [ipaddress.ip_network(n) for n in (
    "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "162.158.0.0/15",
    "162.159.0.0/16", "188.114.96.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "131.0.72.0/22", "173.245.48.0/20",
)]


def beijing_now():
    return datetime.now(timezone(timedelta(hours=8)))


def build_sources():
    """Static sources + date-based daily subscriptions (today and yesterday, Beijing time)."""
    urls = list(SOURCES)
    now = beijing_now()
    for delta in (0, 1):
        d = now - timedelta(days=delta)
        ymd = d.strftime("%Y%m%d")
        ym = d.strftime("%Y/%m")
        urls.append(f"https://freeclashnode.com/uploads/{ym}/{ymd}.yaml")
        urls.append(f"https://freeclashnode.com/uploads/{ym}/{ymd}.txt")
    return urls


# ------------------------------ small helpers ------------------------------
def b64_decode(s):
    s = re.sub(r"\s+", "", s or "").replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s)
    except Exception:
        return b""


def is_ip(s):
    if not s:
        return False
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        return False


def valid_host(host):
    if not host:
        return False
    h = host.strip("[]").lower()
    if h == "localhost" or h.endswith(".local") or h.endswith(".lan"):
        return False
    try:
        return ipaddress.ip_address(h).is_global
    except ValueError:
        return "." in h and len(h) < 254


def norm_uuid(s):
    s = (s or "").strip()
    if re.fullmatch(r"[0-9a-fA-F]{32}", s):
        s = f"{s[:8]}-{s[8:12]}-{s[12:16]}-{s[16:20]}-{s[20:]}"
    return s if UUID_RE.match(s) else ""


def norm_fp(fp):
    return FP_MAP.get((fp or "").strip().lower(), "")


def parse_alpn(s):
    if not s:
        return []
    if isinstance(s, list):
        return [str(x).strip() for x in s if str(x).strip()]
    return [x.strip() for x in str(s).split(",") if x.strip()]


def qget(q, *names, default=""):
    for n in names:
        v = q.get(n)
        if v and v[0] != "":
            return v[0]
    return default


def clean_text(t):
    return (t or "").replace("\u200b", "").replace("\ufeff", "").replace("\u2060", "")


def _fix_path(p):
    """Escape stray '%' that would make sing-box reject the ws path."""
    return re.sub(r"%(?![0-9A-Fa-f]{2})", "%25", p or "/")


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


def is_cf_host(host):
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return any(ip in net for net in CF_NETS)


def is_cf_domain(host):
    h = (host or "").lower().rstrip(".")
    return any(h.endswith(s) for s in (".workers.dev", ".pages.dev", ".trycloudflare.com",
                                        ".cdn.cloudflare.net", ".cloudflare.net"))


# ------------------------------ fetching ------------------------------
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0 Safari/537.36 pony-nodes/3.0")


def fetch_text(url, timeout=25, retries=1, headers=None):
    h = {"User-Agent": UA, "Accept": "*/*"}
    if headers:
        h.update(headers)
    last = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=h)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                if (r.headers.get("Content-Encoding") or "").lower() == "gzip":
                    raw = gzip.decompress(raw)
                return raw.decode("utf-8", errors="ignore")
        except Exception as e:  # noqa: BLE001
            last = e
            if attempt < retries:
                time.sleep(1.0 + attempt)
    raise last


def fetch_sources(urls):
    """Fetch all URLs in parallel, return {url: (text|None, error)}."""
    out = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futs = {ex.submit(fetch_text, u, 25, 1): u for u in urls}
        for fut in concurrent.futures.as_completed(futs):
            u = futs[fut]
            try:
                out[u] = (fut.result(), "")
            except Exception as e:  # noqa: BLE001
                out[u] = (None, str(e)[:160])
    return out


def fetch_telegram_channels(channels=TELEGRAM_CHANNELS):
    """Fetch t.me/s/<channel> preview pages (no login) and posted sub URLs.

    Returns list of (label, text). Best-effort: any failure -> skip.
    """
    out = []
    seen_sub = set()
    for ch in channels:
        url = f"https://t.me/s/{ch}"
        try:
            page = fetch_text(url, timeout=20, retries=1)
        except Exception as e:  # noqa: BLE001
            print(f"TG {ch}: FAIL {e}")
            out.append((f"telegram:{ch}", ""))
            continue
        page = html_lib.unescape(page)
        out.append((f"telegram:{ch}", page))
        subs = []
        for m in SUB_URL_RE.findall(page):
            u = m.rstrip(".,);")
            low = u.lower()
            if any(x in low for x in ("t.me", "telegram.org", "telesco.pe", "cdn", "/file", ".jpg", ".png", ".mp4", ".webp", "muse.ai")):
                continue
            if u in seen_sub:
                continue
            seen_sub.add(u)
            subs.append(u)
        for u in subs[:8]:
            try:
                txt = fetch_text(u, timeout=20, retries=0)
                out.append((f"telegram-sub:{ch}:{u[:70]}", txt))
                print(f"TG {ch} sub {u[:60]} -> {len(txt)}B")
            except Exception as e:  # noqa: BLE001
                print(f"TG {ch} sub {u[:60]}: FAIL {e}")
        time.sleep(0.3)
    return out


# ------------------------------ link extraction ------------------------------
def extract_links(text):
    text = clean_text(text)
    links = LINK_RE.findall(text)
    if len(links) >= 5:
        return links
    out = list(links)
    # per-line base64 (common in "per-line base64" subscription formats)
    lines = [l.strip() for l in text.splitlines() if len(l.strip()) > 20 and "://" not in l]
    if len(lines) >= 2:
        for line in lines:
            d = b64_decode(line).decode("utf-8", errors="ignore")
            if "://" in d:
                out.extend(LINK_RE.findall(d))
        if len(out) > len(links):
            return out
    # whole-text base64
    decoded = b64_decode(text.strip()).decode("utf-8", errors="ignore")
    out.extend(LINK_RE.findall(decoded))
    return out


# ------------------------------ parsing ------------------------------
def _norm_net(raw):
    n = (raw or "tcp").strip().lower()
    if n in ("raw", "tcp", "none", ""):
        return "tcp"
    if n in ("h2", "http"):
        return "http"
    if n in ("httpupgrade",):
        return "httpupgrade"
    if n in ("ws", "websocket"):
        return "ws"
    if n in ("grpc", "gun"):
        return "grpc"
    if n == "quic":
        return "quic"
    return n  # xhttp / splithttp / kcp -> caller rejects


def parse_link(link):
    """Parse a share URI into a normalized node dict, or None."""
    try:
        link = clean_text(link).strip().strip('"\'<>`')
        if not link or "..." in link or "\u2026" in link:
            return None
        m = re.match(r"^([a-z0-9]+)://(.*)$", link, re.I)
        if not m:
            return None
        proto = m.group(1).lower()
        if proto == "hy2":
            proto = "hysteria2"
        if proto in ("wireguard", "wg", "ssr"):
            return None
        rest = m.group(2)
        if "#" in rest:
            rest, frag = rest.split("#", 1)
            name = unquote(frag)
        else:
            name = ""

        if proto == "vmess":
            return _parse_vmess(link, rest, name)
        if proto in ("vless", "trojan"):
            return _parse_vless_trojan(proto, link, name)
        if proto == "ss":
            return _parse_ss(link, rest, name)
        if proto in ("hysteria2", "tuic", "anytls"):
            return _parse_simple(proto, link, name)
        return None
    except Exception:  # noqa: BLE001
        return None


def _parse_vmess(link, rest, name):
    raw = b64_decode(rest)
    if not raw:
        return None
    j = json.loads(raw.decode("utf-8", errors="ignore"))
    if not isinstance(j, dict):
        return None
    host = str(j.get("add") or j.get("host") or "").strip().strip("[]")
    try:
        port = int(str(j.get("port") or 0).strip())
    except ValueError:
        return None
    uuid = norm_uuid(str(j.get("id") or ""))
    if not valid_host(host) or not (1 <= port <= 65535) or not uuid:
        return None
    net = _norm_net(j.get("net"))
    if net not in ALLOWED_NETS:
        return None
    if net == "tcp" and str(j.get("type") or "").lower() == "http":
        return None  # tcp http-header obfs unsupported by sing-box
    tls_val = str(j.get("tls") or "").lower()
    security = "tls" if tls_val in ("tls", "1", "true") else "none"
    sni = str(j.get("sni") or "").strip()
    ws_host = str(j.get("host") or "").strip()
    if not ws_host:
        ws_host = sni or ("" if is_ip(host) else host)
    if not sni:
        sni = ws_host if (ws_host and not is_ip(ws_host)) else ("" if is_ip(host) else host)
    ws_path = str(j.get("path") or "/").strip() or "/"
    if not ws_path.startswith("/"):
        ws_path = "/" + ws_path
    ws_path = _fix_path(ws_path)
    service_name = ""
    if net == "grpc":
        service_name = str(j.get("path") or j.get("serviceName") or "").strip().strip("/")
    cipher = str(j.get("scy") or j.get("security") or "auto").lower()
    if cipher not in VMESS_CIPHERS:
        cipher = "auto"
    try:
        aid = int(str(j.get("aid") or 0).strip() or 0)
    except ValueError:
        aid = 0
    node = {
        "proto": "vmess", "host": host, "port": port, "user": uuid,
        "name": name or str(j.get("ps") or ""), "raw": link, "vmess": j,
        "net": net, "security": security,
        "sni": sni, "ws_host": ws_host, "ws_path": ws_path,
        "service_name": service_name, "flow": "",
        "alpn": parse_alpn(j.get("alpn")), "fp": norm_fp(j.get("fp")),
        "pbk": "", "sid": "", "insecure": True,
        "vmess_aid": aid, "vmess_scy": cipher,
    }
    return node


def _parse_vless_trojan(proto, link, name):
    p = urlparse(link)
    host = (p.hostname or "").strip()
    try:
        port = p.port or 0
    except ValueError:
        return None
    if not valid_host(host) or not (1 <= port <= 65535):
        return None
    user = unquote(p.username or "").strip()
    if proto == "vless":
        user = norm_uuid(user)
        if not user:
            return None
    elif not user:
        return None
    q = {k.lower(): v for k, v in parse_qs(p.query, keep_blank_values=True).items()}
    net = _norm_net(qget(q, "type", "net", "network", default="tcp"))
    if net not in ALLOWED_NETS:
        return None
    if net == "tcp" and qget(q, "headertype", "header_type").lower() == "http":
        return None
    default_sec = "tls" if proto == "trojan" else "none"
    sec = qget(q, "security", default=default_sec).lower()
    if sec in ("false", "0", ""):
        sec = "none"
    if sec in ("xtls",):
        sec = "tls"
    if sec not in ("none", "tls", "reality"):
        sec = default_sec
    sni = qget(q, "sni", "peer", "servername").strip()
    ws_host = qget(q, "host", "ws-host", "ws_host").strip()
    if not ws_host:
        ws_host = sni or ("" if is_ip(host) else host)
    if not sni:
        if ws_host and not is_ip(ws_host):
            sni = ws_host
        elif not is_ip(host):
            sni = host
    path = unquote(qget(q, "path", "servicepath") or "/")
    if not path.startswith("/"):
        path = "/" + path
    path = _fix_path(path)
    service_name = ""
    if net == "grpc":
        service_name = unquote(qget(q, "servicename", "service_name", "path")).strip().strip("/")
    flow = qget(q, "flow") if (proto == "vless" and net == "tcp") else ""
    fp = norm_fp(qget(q, "fp", "fingerprint"))
    pbk = qget(q, "pbk", "publickey", "public_key").strip()
    sid = qget(q, "sid", "shortid", "short_id").strip()
    if sec == "reality":
        if not pbk or len(pbk) < 32 or not sni or is_ip(sni):
            return None
        if not fp:
            fp = "chrome"
    return {
        "proto": proto, "host": host, "port": port, "user": user,
        "name": name, "raw": link, "query": q,
        "net": net, "security": sec,
        "sni": sni, "ws_host": ws_host, "ws_path": path,
        "service_name": service_name, "flow": flow,
        "alpn": parse_alpn(qget(q, "alpn")), "fp": fp,
        "pbk": pbk, "sid": sid, "insecure": True,
    }


def _parse_ss(link, rest, name):
    main, _, qs = rest.partition("?")
    q = {k.lower(): v for k, v in parse_qs(qs, keep_blank_values=True).items()}
    main = main.strip().rstrip("/")
    if "@" in main:
        userinfo, hostport = main.rsplit("@", 1)
        u = unquote(userinfo)
        if ":" not in u:
            d = b64_decode(userinfo).decode("utf-8", errors="ignore")
            if ":" in d:
                u = d
        if ":" not in u:
            return None
        cipher, password = u.split(":", 1)
    else:
        d = b64_decode(main).decode("utf-8", errors="ignore")
        if "@" not in d:
            return None
        info, hostport = d.rsplit("@", 1)
        if ":" not in info:
            return None
        cipher, password = info.split(":", 1)
    hostport = hostport.split("/", 1)[0]
    hp = hostport.rsplit(":", 1)
    if len(hp) != 2:
        return None
    host = hp[0].strip("[]")
    try:
        port = int(hp[1])
    except ValueError:
        return None
    cipher = cipher.strip().lower()
    if cipher not in SS_CIPHERS or not valid_host(host) or not (1 <= port <= 65535) or not password:
        return None
    plugin = ""
    plugin_opts = ""
    raw_plugin = unquote(qget(q, "plugin"))
    if raw_plugin:
        parts = raw_plugin.split(";")
        pname = parts[0].strip().lower()
        if pname in ("obfs-local", "simple-obfs", "obfs"):
            plugin = "obfs-local"
        elif pname == "v2ray-plugin":
            plugin = "v2ray-plugin"
        else:
            plugin = pname
        plugin_opts = ";".join(parts[1:])
    return {
        "proto": "ss", "host": host, "port": port, "user": password,
        "cipher": cipher, "plugin": plugin, "plugin_opts": plugin_opts,
        "name": name, "raw": link,
        "net": "tcp", "security": "none",
        "sni": "", "ws_host": host, "ws_path": "/",
        "service_name": "", "flow": "", "alpn": [], "fp": "",
        "pbk": "", "sid": "", "insecure": True,
    }


def _parse_simple(proto, link, name):
    p = urlparse(link)
    host = (p.hostname or "").strip()
    try:
        port = p.port or 0
    except ValueError:
        return None
    if not valid_host(host) or not (1 <= port <= 65535):
        return None
    q = {k.lower(): v for k, v in parse_qs(p.query, keep_blank_values=True).items()}
    user = unquote(p.username or "").strip()
    pwd = unquote(p.password or "").strip()
    sni = qget(q, "sni", "peer", "servername").strip()
    if not sni and not is_ip(host):
        sni = host
    alpn = parse_alpn(qget(q, "alpn"))
    node = {
        "proto": proto, "host": host, "port": port,
        "name": name, "raw": link, "query": q,
        "net": "tcp", "security": "tls", "sni": sni, "ws_host": sni or host,
        "ws_path": "/", "service_name": "", "flow": "",
        "alpn": alpn, "fp": "", "pbk": "", "sid": "", "insecure": True,
    }
    if proto == "hysteria2":
        pw = user or unquote(qget(q, "auth", "password"))
        if not pw:
            return None
        node["user"] = pw
        node["obfs"] = qget(q, "obfs").lower()
        node["obfs_password"] = unquote(qget(q, "obfs-password", "obfspassword"))
        node["alpn"] = alpn or ["h3"]
        return node
    if proto == "tuic":
        if pwd:
            uuid_raw, pw = user, pwd
        elif ":" in user:
            uuid_raw, pw = user.split(":", 1)
        else:
            uuid_raw, pw = user, unquote(qget(q, "password"))
        uuid = norm_uuid(uuid_raw)
        if not uuid or not pw:
            return None
        node["user"] = uuid
        node["password"] = pw
        node["congestion"] = qget(q, "congestion_control", "congestion-controller", "congestion") or "bbr"
        node["alpn"] = alpn or ["h3"]
        node["disable_sni"] = qget(q, "disable_sni").lower() in ("1", "true")
        return node
    if proto == "anytls":
        pw = user or unquote(qget(q, "password"))
        if not pw:
            return None
        node["user"] = pw
        node["fp"] = norm_fp(qget(q, "fp", "fingerprint")) or "chrome"
        node["alpn"] = alpn
        return node
    return None


def nodes_from_clash_yaml(text):
    """Extract nodes from a Clash/Mihomo proxies: YAML (for yaml-only sources)."""
    if not HAVE_YAML:
        return []
    try:
        doc = yaml.safe_load(text)
    except Exception:  # noqa: BLE001
        return []
    if not isinstance(doc, dict) or not isinstance(doc.get("proxies"), list):
        return []
    out = []
    for p in doc["proxies"]:
        if not isinstance(p, dict):
            continue
        try:
            n = _node_from_clash(p)
            if n:
                out.append(n)
        except Exception:  # noqa: BLE001
            continue
    return out


def _node_from_clash(p):
    t = str(p.get("type") or "").lower()
    host = str(p.get("server") or "").strip()
    port = int(p.get("port") or 0)
    if not valid_host(host) or not (1 <= port <= 65535):
        return None
    name = str(p.get("name") or "")
    net = _norm_net(p.get("network") or "tcp")
    if net not in ALLOWED_NETS:
        return None
    sni = str(p.get("servername") or p.get("sni") or "").strip()
    ws_opts = p.get("ws-opts") or {}
    grpc_opts = p.get("grpc-opts") or {}
    ws_host = str((ws_opts.get("headers") or {}).get("Host") or p.get("host") or sni or host)
    ws_path = str(ws_opts.get("path") or p.get("path") or "/")
    if net == "ws" and ws_opts.get("v2ray-http-upgrade"):
        net = "httpupgrade"
    svc = str(grpc_opts.get("grpc-service-name") or "").strip()
    fp = norm_fp(p.get("client-fingerprint"))
    reality = p.get("reality-opts") or {}
    pbk = str(reality.get("public-key") or "")
    sid = str(reality.get("short-id") or "")
    sec = "reality" if pbk else ("tls" if p.get("tls") else "none")
    if t == "vmess":
        uuid = norm_uuid(str(p.get("uuid") or ""))
        if not uuid:
            return None
        j = {"v": "2", "ps": name, "add": host, "port": str(port), "id": uuid,
             "aid": str(p.get("alterId") or 0), "scy": str(p.get("cipher") or "auto"),
             "net": net if net != "tcp" else "tcp", "type": "none", "host": ws_host,
             "path": ws_path, "tls": "tls" if sec == "tls" else "", "sni": sni, "fp": fp}
        node = {"proto": "vmess", "host": host, "port": port, "user": uuid, "name": name,
                "raw": "vmess://" + base64.b64encode(json.dumps(j).encode()).decode(),
                "vmess": j, "net": net, "security": sec, "sni": sni, "ws_host": ws_host,
                "ws_path": ws_path, "service_name": svc, "flow": "",
                "alpn": parse_alpn(p.get("alpn")), "fp": fp, "pbk": "", "sid": "",
                "insecure": True, "vmess_aid": int(p.get("alterId") or 0),
                "vmess_scy": str(p.get("cipher") or "auto")}
        return node
    if t == "vless":
        uuid = norm_uuid(str(p.get("uuid") or ""))
        if not uuid:
            return None
        if sec == "reality" and (not pbk or not sni):
            return None
        node = {"proto": "vless", "host": host, "port": port, "user": uuid, "name": name,
                "raw": _build_uri(t, host, port, uuid, name, net, sec, sni, ws_host, ws_path,
                                  svc, str(p.get("flow") or ""), parse_alpn(p.get("alpn")), fp, pbk, sid),
                "net": net, "security": sec, "sni": sni, "ws_host": ws_host, "ws_path": ws_path,
                "service_name": svc, "flow": str(p.get("flow") or "") if net == "tcp" else "",
                "alpn": parse_alpn(p.get("alpn")), "fp": fp, "pbk": pbk, "sid": sid, "insecure": True}
        return node
    if t == "trojan":
        pw = str(p.get("password") or "")
        if not pw:
            return None
        node = {"proto": "trojan", "host": host, "port": port, "user": pw, "name": name,
                "raw": _build_uri(t, host, port, pw, name, net, sec, sni, ws_host, ws_path,
                                  svc, "", parse_alpn(p.get("alpn")), fp, "", ""),
                "net": net, "security": sec, "sni": sni, "ws_host": ws_host, "ws_path": ws_path,
                "service_name": svc, "flow": "", "alpn": parse_alpn(p.get("alpn")),
                "fp": fp, "pbk": "", "sid": "", "insecure": True}
        return node
    if t == "ss":
        cipher = str(p.get("cipher") or "").lower()
        pw = str(p.get("password") or "")
        if cipher not in SS_CIPHERS or not pw:
            return None
        return {"proto": "ss", "host": host, "port": port, "user": pw, "name": name,
                "raw": _build_uri("ss", host, port, pw, name, "tcp", "none", "", host, "/", "", "", [], "", "", "", cipher),
                "cipher": cipher, "plugin": str(p.get("plugin") or ""),
                "plugin_opts": _plugin_opts_to_str(p.get("plugin-opts")),
                "net": "tcp", "security": "none", "sni": "", "ws_host": host, "ws_path": "/",
                "service_name": "", "flow": "", "alpn": [], "fp": "", "pbk": "", "sid": "", "insecure": True}
    if t in ("hysteria2", "hy2"):
        pw = str(p.get("password") or p.get("auth") or "")
        if not pw:
            return None
        obfs = str(p.get("obfs") or "")
        node = {"proto": "hysteria2", "host": host, "port": port, "user": pw, "name": name,
                "raw": _build_uri("hysteria2", host, port, pw, name, "tcp", "tls", sni or host, host, "/", "", "", parse_alpn(p.get("alpn")) or ["h3"], fp, "", "", "", "", obfs, str(p.get("obfs-password") or "")),
                "net": "tcp", "security": "tls", "sni": sni or host, "ws_host": sni or host, "ws_path": "/",
                "service_name": "", "flow": "", "alpn": parse_alpn(p.get("alpn")) or ["h3"],
                "fp": "", "pbk": "", "sid": "", "insecure": True,
                "obfs": obfs, "obfs_password": str(p.get("obfs-password") or "")}
        return node
    if t == "tuic":
        uuid = norm_uuid(str(p.get("uuid") or ""))
        pw = str(p.get("password") or "")
        if not uuid or not pw:
            return None
        node = {"proto": "tuic", "host": host, "port": port, "user": uuid, "password": pw, "name": name,
                "raw": _build_uri("tuic", host, port, f"{uuid}:{pw}", name, "tcp", "tls", sni or host, host, "/", "", "", parse_alpn(p.get("alpn")) or ["h3"], fp, "", "", str(p.get("congestion-controller") or "bbr")),
                "net": "tcp", "security": "tls", "sni": sni or host, "ws_host": sni or host, "ws_path": "/",
                "service_name": "", "flow": "", "alpn": parse_alpn(p.get("alpn")) or ["h3"],
                "fp": "", "pbk": "", "sid": "", "insecure": True,
                "congestion": str(p.get("congestion-controller") or "bbr"),
                "disable_sni": bool(p.get("disable-sni"))}
        return node
    if t == "anytls":
        pw = str(p.get("password") or "")
        if not pw:
            return None
        node = {"proto": "anytls", "host": host, "port": port, "user": pw, "name": name,
                "raw": _build_uri("anytls", host, port, pw, name, "tcp", "tls", sni or host, host, "/", "", "", parse_alpn(p.get("alpn")), fp or "chrome", "", ""),
                "net": "tcp", "security": "tls", "sni": sni or host, "ws_host": sni or host, "ws_path": "/",
                "service_name": "", "flow": "", "alpn": parse_alpn(p.get("alpn")),
                "fp": fp or "chrome", "pbk": "", "sid": "", "insecure": True}
        return node
    return None


def _plugin_opts_to_str(opts):
    if isinstance(opts, dict):
        return ";".join(f"{k}={v}" for k, v in opts.items())
    return str(opts or "")


# ------------------------------ URI builders ------------------------------
def _build_uri(proto, host, port, user, name, net, sec, sni, ws_host, ws_path, svc, flow, alpn, fp, pbk, sid, cipher="", congestion="", obfs="", obfs_password=""):
    q = []
    if proto == "vless":
        q.append("encryption=none")
        q.append(f"security={sec}")
        if sni:
            q.append(f"sni={quote(sni)}")
        if net != "tcp":
            q.append(f"type={net}")
        if ws_host:
            q.append(f"host={quote(ws_host)}")
        if ws_path and ws_path != "/":
            q.append(f"path={quote(ws_path)}")
        if svc:
            q.append(f"serviceName={quote(svc)}")
        if flow:
            q.append(f"flow={quote(flow)}")
        if pbk:
            q.append(f"pbk={quote(pbk)}")
        if sid:
            q.append(f"sid={quote(sid)}")
        if fp:
            q.append(f"fp={quote(fp)}")
        if alpn:
            q.append(f"alpn={quote(','.join(alpn))}")
        return f"vless://{quote(user, safe='')}@{host}:{port}?{'&'.join(q)}#{quote(name)}"
    if proto == "trojan":
        q.append(f"security={sec}")
        if sni:
            q.append(f"sni={quote(sni)}")
        if net != "tcp":
            q.append(f"type={net}")
        if ws_host:
            q.append(f"host={quote(ws_host)}")
        if ws_path and ws_path != "/":
            q.append(f"path={quote(ws_path)}")
        if svc:
            q.append(f"serviceName={quote(svc)}")
        if alpn:
            q.append(f"alpn={quote(','.join(alpn))}")
        return f"trojan://{quote(user, safe='')}@{host}:{port}?{'&'.join(q)}#{quote(name)}"
    if proto == "ss":
        userinfo = base64.urlsafe_b64encode(f"{cipher}:{user}".encode()).decode().rstrip("=")
        return f"ss://{userinfo}@{host}:{port}#{quote(name)}"
    if proto == "hysteria2":
        q = [f"sni={quote(sni)}", "insecure=1"]
        if obfs:
            q.append(f"obfs={quote(obfs)}")
            q.append(f"obfs-password={quote(obfs_password)}")
        if alpn:
            q.append(f"alpn={quote(','.join(alpn))}")
        return f"hysteria2://{quote(user, safe='')}@{host}:{port}?{'&'.join(q)}#{quote(name)}"
    if proto == "tuic":
        q = [f"sni={quote(sni)}", "insecure=1", f"congestion_control={congestion or 'bbr'}"]
        if alpn:
            q.append(f"alpn={quote(','.join(alpn))}")
        return f"tuic://{quote(user, safe=':')}@{host}:{port}?{'&'.join(q)}#{quote(name)}"
    if proto == "anytls":
        q = [f"sni={quote(sni)}", "insecure=1"]
        if fp:
            q.append(f"fp={quote(fp)}")
        return f"anytls://{quote(user, safe='')}@{host}:{port}?{'&'.join(q)}#{quote(name)}"
    return ""


def render_uri(node, name):
    """Render a node's share URI with a fresh display name."""
    if node["proto"] == "vmess" and isinstance(node.get("vmess"), dict):
        j = dict(node["vmess"])
        j.update({"v": "2", "ps": name, "add": node["host"], "port": str(node["port"]),
                  "id": node["user"], "aid": str(node.get("vmess_aid", 0)),
                  "scy": node.get("vmess_scy", "auto"),
                  "net": "tcp" if node.get("net") == "tcp" else node.get("net"),
                  "tls": "tls" if node.get("security") == "tls" else "",
                  "sni": node.get("sni", ""), "host": node.get("ws_host", ""),
                  "path": (node.get("service_name", "") if node.get("net") == "grpc"
                           else node.get("ws_path", "/"))})
        return "vmess://" + base64.b64encode(json.dumps(j, ensure_ascii=False).encode()).decode()
    raw = node.get("raw") or ""
    if "://" in raw:
        return raw.split("#", 1)[0] + "#" + quote(name, safe="")
    return _build_uri(node["proto"], node["host"], node["port"], node["user"], name,
                      node.get("net", "tcp"), node.get("security", "none"), node.get("sni", ""),
                      node.get("ws_host", ""), node.get("ws_path", "/"),
                      node.get("service_name", ""), node.get("flow", ""), node.get("alpn", []),
                      node.get("fp", ""), node.get("pbk", ""), node.get("sid", ""),
                      node.get("cipher", ""), node.get("congestion", ""),
                      node.get("obfs", ""), node.get("obfs_password", ""))


# ------------------------------ keys / dedupe ------------------------------
def node_key(n):
    parts = [
        n["proto"], n["host"].lower(), str(n["port"]), n.get("user", ""),
        n.get("net", "tcp"), n.get("security", "none"),
        (n.get("sni") or "").lower(), (n.get("ws_host") or "").lower(),
        n.get("ws_path") or "", n.get("service_name") or "",
        n.get("flow") or "", n.get("pbk") or "",
    ]
    return "|".join(parts)


def state_id(n):
    return hashlib.sha1(node_key(n).encode("utf-8")).hexdigest()[:16]


def backend_key(n):
    return (
        n["proto"],
        (n.get("sni") or n.get("ws_host") or n["host"]).lower(),
        n.get("user", ""),
        n.get("ws_path") or "",
    )


def ingest_text(text, label, nodes, seen, backend_count, max_new=None):
    """Parse links (or Clash YAML) from text and append deduped nodes. Returns kept count."""
    links = extract_links(text)
    parsed = []
    for link in links:
        n = parse_link(link)
        if n:
            parsed.append(n)
    if len(parsed) < 3:
        yml = nodes_from_clash_yaml(text)
        if yml:
            parsed.extend(yml)
    kept = 0
    for n in parsed:
        if max_new is not None and kept >= max_new:
            break
        if not n.get("host") or not n.get("port"):
            continue
        k = node_key(n)
        if k in seen:
            continue
        bk = backend_key(n)
        if backend_count[bk] >= MAX_PER_BACKEND:
            continue
        seen.add(k)
        backend_count[bk] += 1
        n["source"] = label
        n["country"] = country_of(n.get("name", ""))
        nodes.append(n)
        kept += 1
    return kept


# ------------------------------ sing-box outbounds ------------------------------
def singbox_outbound(node, tag):
    proto = node["proto"]
    host = node["host"]
    port = node["port"]
    net = node.get("net", "tcp")
    sec = node.get("security", "none")
    sni = node.get("sni", "")
    ws_host = node.get("ws_host") or sni or host
    ws_path = node.get("ws_path") or "/"
    fp = node.get("fp", "")
    alpn = node.get("alpn") or []
    o = {"tag": tag, "server": host, "server_port": port}

    if proto == "vmess":
        o.update({"type": "vmess", "uuid": node["user"],
                  "security": node.get("vmess_scy", "auto"),
                  "alter_id": int(node.get("vmess_aid", 0))})
    elif proto == "vless":
        o.update({"type": "vless", "uuid": node["user"]})
        if node.get("flow"):
            o["flow"] = node["flow"]
    elif proto == "trojan":
        o.update({"type": "trojan", "password": node["user"]})
    elif proto == "ss":
        o.update({"type": "shadowsocks", "method": node.get("cipher", "aes-256-gcm"),
                  "password": node["user"]})
        if node.get("plugin"):
            o["plugin"] = node["plugin"]
            if node.get("plugin_opts"):
                o["plugin_opts"] = node["plugin_opts"]
    elif proto == "hysteria2":
        o.update({"type": "hysteria2", "password": node["user"]})
        if node.get("obfs"):
            o["obfs"] = {"type": node["obfs"], "password": node.get("obfs_password", "")}
        o["tls"] = {"enabled": True, "server_name": sni or host, "insecure": True,
                    "alpn": alpn or ["h3"]}
        return o
    elif proto == "tuic":
        o.update({"type": "tuic", "uuid": node["user"], "password": node.get("password", "")})
        if node.get("congestion"):
            o["congestion_control"] = node["congestion"]
        tls = {"enabled": True, "server_name": sni or host, "insecure": True,
               "alpn": alpn or ["h3"]}
        if node.get("disable_sni"):
            tls["disable_sni"] = True
        o["tls"] = tls
        return o
    elif proto == "anytls":
        o.update({"type": "anytls", "password": node["user"]})
        o["tls"] = {"enabled": True, "server_name": sni or host, "insecure": True,
                    "utls": {"enabled": True, "fingerprint": fp or "chrome"}}
        if alpn:
            o["tls"]["alpn"] = alpn
        return o
    else:
        return None

    if proto in ("vmess", "vless", "trojan") and sec in ("tls", "reality"):
        tls = {"enabled": True, "insecure": True}
        sn = sni or ws_host
        if sn and not is_ip(sn):
            tls["server_name"] = sn
        if alpn:
            tls["alpn"] = alpn
        if sec == "reality":
            tls["utls"] = {"enabled": True, "fingerprint": fp or "chrome"}
            tls["reality"] = {"enabled": True, "public_key": node.get("pbk", ""),
                              "short_id": node.get("sid", "")}
        elif fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        o["tls"] = tls

    if net == "ws":
        o["transport"] = {"type": "ws", "path": ws_path, "headers": {"Host": ws_host}}
    elif net == "grpc":
        o["transport"] = {"type": "grpc", "service_name": node.get("service_name", "")}
    elif net == "httpupgrade":
        o["transport"] = {"type": "httpupgrade", "host": ws_host, "path": ws_path}
    elif net == "http":
        o["transport"] = {"type": "http", "host": [ws_host] if ws_host else [], "path": ws_path}
    elif net == "quic":
        o["transport"] = {"type": "quic"}
    return o


# ------------------------------ Clash / Mihomo output ------------------------------
def clash_proxy(node, name):
    proto = node["proto"]
    host, port = node["host"], node["port"]
    net = node.get("net", "tcp")
    sec = node.get("security", "none")
    sni = node.get("sni", "")
    ws_host = node.get("ws_host") or sni or host
    ws_path = node.get("ws_path") or "/"
    fp = node.get("fp", "")
    alpn = node.get("alpn") or []

    if proto in ("vmess", "vless", "trojan"):
        if net not in ("tcp", "ws", "grpc", "http", "httpupgrade"):
            return None
        if proto == "vmess":
            d = {"name": name, "type": "vmess", "server": host, "port": port,
                 "uuid": node["user"], "alterId": int(node.get("vmess_aid", 0)),
                 "cipher": node.get("vmess_scy", "auto"), "udp": True,
                 "tls": sec in ("tls", "reality"), "skip-cert-verify": True}
        elif proto == "vless":
            d = {"name": name, "type": "vless", "server": host, "port": port,
                 "uuid": node["user"], "udp": True,
                 "tls": sec in ("tls", "reality"), "skip-cert-verify": True}
            if node.get("flow"):
                d["flow"] = node["flow"]
        else:
            d = {"name": name, "type": "trojan", "server": host, "port": port,
                 "password": node["user"], "udp": True,
                 "sni": sni or ws_host, "skip-cert-verify": True}
        if sec in ("tls", "reality"):
            if sni:
                d["servername" if proto != "trojan" else "sni"] = sni
            if alpn:
                d["alpn"] = alpn
            if sec == "reality":
                d["reality-opts"] = {"public-key": node.get("pbk", ""),
                                     "short-id": node.get("sid", "")}
                d["client-fingerprint"] = fp or "chrome"
            elif fp:
                d["client-fingerprint"] = fp
        if net == "ws":
            d["network"] = "ws"
            d["ws-opts"] = {"path": ws_path, "headers": {"Host": ws_host}}
        elif net == "httpupgrade":
            d["network"] = "ws"
            d["ws-opts"] = {"path": ws_path, "headers": {"Host": ws_host},
                            "v2ray-http-upgrade": True}
        elif net == "grpc":
            d["network"] = "grpc"
            d["grpc-opts"] = {"grpc-service-name": node.get("service_name", "")}
        elif net == "http":
            d["network"] = "http"
            d["http-opts"] = {"method": "GET", "path": [ws_path],
                              "headers": {"Host": [ws_host]}}
        return d

    if proto == "ss":
        d = {"name": name, "type": "ss", "server": host, "port": port,
             "cipher": node.get("cipher", "aes-256-gcm"),
             "password": node["user"], "udp": True}
        if node.get("plugin"):
            d["plugin"] = node["plugin"]
            opts = {}
            for part in (node.get("plugin_opts") or "").split(";"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    opts[k.strip()] = v.strip()
                elif part.strip():
                    opts[part.strip()] = True
            if opts:
                d["plugin-opts"] = opts
        return d

    if proto == "hysteria2":
        d = {"name": name, "type": "hysteria2", "server": host, "port": port,
             "password": node["user"], "sni": sni or host, "skip-cert-verify": True,
             "alpn": alpn or ["h3"]}
        if node.get("obfs"):
            d["obfs"] = node["obfs"]
            d["obfs-password"] = node.get("obfs_password", "")
        return d

    if proto == "tuic":
        d = {"name": name, "type": "tuic", "server": host, "port": port,
             "uuid": node["user"], "password": node.get("password", ""),
             "sni": sni or host, "skip-cert-verify": True,
             "alpn": alpn or ["h3"],
             "congestion-controller": node.get("congestion", "bbr"),
             "udp-relay-mode": "native"}
        if node.get("disable_sni"):
            d["disable-sni"] = True
        return d

    if proto == "anytls":
        return {"name": name, "type": "anytls", "server": host, "port": port,
                "password": node["user"], "sni": sni or host,
                "skip-cert-verify": True, "client-fingerprint": fp or "chrome"}
    return None


# ------------------------------ SOCKS5 / HTTP client (async) ------------------------------
def _parse_status(head):
    m = re.match(rb"HTTP/\d(?:\.\d)?\s+(\d{3})", head or b"")
    return int(m.group(1)) if m else None


async def _socks5_connect(reader, writer, target_host, target_port, timeout):
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    ver = await asyncio.wait_for(reader.readexactly(2), timeout)
    if ver != b"\x05\x00":
        return False
    hb = target_host.encode("idna") if not target_host.isascii() else target_host.encode("ascii")
    writer.write(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", target_port))
    await writer.drain()
    head = await asyncio.wait_for(reader.readexactly(4), timeout)
    if head[0] != 5 or head[1] != 0:
        return False
    atyp = head[3]
    if atyp == 1:
        await asyncio.wait_for(reader.readexactly(6), timeout)
    elif atyp == 3:
        n = (await asyncio.wait_for(reader.readexactly(1), timeout))[0]
        await asyncio.wait_for(reader.readexactly(n + 2), timeout)
    elif atyp == 4:
        await asyncio.wait_for(reader.readexactly(18), timeout)
    else:
        return False
    return True


async def socks5_http(port, target_host, target_path, timeout=8.0, max_body=0):
    """HTTP GET through local SOCKS5. Returns (status|None, ms, body_bytes)."""
    t0 = time.monotonic()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", port), timeout=timeout)
        if not await _socks5_connect(reader, writer, target_host, 80, timeout):
            return None, int((time.monotonic() - t0) * 1000), b""
        req = (f"GET {target_path} HTTP/1.1\r\nHost: {target_host}\r\n"
               f"User-Agent: pony-nodes/3.0\r\nAccept: */*\r\nConnection: close\r\n\r\n").encode("ascii")
        writer.write(req)
        await writer.drain()
        deadline = t0 + timeout
        buf = b""
        while b"\r\n\r\n" not in buf:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            try:
                chunk = await asyncio.wait_for(reader.read(4096), rem)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            buf += chunk
            if len(buf) > 65536:
                break
        if b"\r\n\r\n" not in buf:
            return _parse_status(buf), int((time.monotonic() - t0) * 1000), b""
        head, _, body = buf.partition(b"\r\n\r\n")
        status = _parse_status(head)
        if max_body and status == 200:
            while len(body) < max_body:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                try:
                    chunk = await asyncio.wait_for(reader.read(8192), rem)
                except asyncio.TimeoutError:
                    break
                if not chunk:
                    break
                body += chunk
        return status, int((time.monotonic() - t0) * 1000), body
    except Exception:  # noqa: BLE001
        return None, int((time.monotonic() - t0) * 1000), b""
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass


async def socks5_speed(port, target_host, target_path, timeout=10.0, max_bytes=SPEED_BYTES):
    """Download up to max_bytes through local SOCKS5. Returns (kbps, ms)."""
    t0 = time.monotonic()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", port), timeout=timeout)
        if not await _socks5_connect(reader, writer, target_host, 80, timeout):
            return 0, 0
        req = (f"GET {target_path} HTTP/1.1\r\nHost: {target_host}\r\n"
               f"User-Agent: pony-nodes/3.0\r\nAccept: */*\r\nConnection: close\r\n\r\n").encode("ascii")
        writer.write(req)
        await writer.drain()
        deadline = t0 + timeout
        buf = b""
        while b"\r\n\r\n" not in buf:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return 0, 0
            try:
                chunk = await asyncio.wait_for(reader.read(4096), rem)
            except asyncio.TimeoutError:
                return 0, 0
            if not chunk:
                return 0, 0
            buf += chunk
        head, _, body = buf.partition(b"\r\n\r\n")
        if _parse_status(head) != 200:
            return 0, 0
        total = len(body)
        while total < max_bytes:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            try:
                chunk = await asyncio.wait_for(reader.read(16384), rem)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            total += len(chunk)
        ms = int((time.monotonic() - t0) * 1000)
        if ms <= 0 or total <= 0:
            return 0, ms
        kbps = int(total * 8 / (ms / 1000.0) / 1000.0)
        return kbps, ms
    except Exception:  # noqa: BLE001
        return 0, 0
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass


# ------------------------------ sing-box runner ------------------------------
def _alloc_ports(n):
    """Ask the OS for n currently-free loopback ports (avoids stale-port clashes)."""
    socks, ports = [], []
    try:
        for _ in range(n):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            socks.append(s)
    finally:
        for s in socks:
            try:
                s.close()
            except Exception:  # noqa: BLE001
                pass
    return ports


def find_singbox():
    cands = [os.environ.get("SINGBOX_BIN"), "sing-box",
             os.path.join(ROOT, "bin", "sing-box.exe"), os.path.join(ROOT, "bin", "sing-box")]
    for c in cands:
        if not c:
            continue
        if os.path.isfile(c):
            return c
        w = shutil.which(c)
        if w:
            return w
    return None


def singbox_version(sb):
    try:
        r = subprocess.run([sb, "version"], capture_output=True, text=True, timeout=15)
        m = re.search(r"sing-box version\s+(\S+)", r.stdout + r.stderr)
        return m.group(1) if m else "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


def _build_batch_config(items, base_port):
    inbounds, outbounds, rules = [], [], []
    for i, (node, port) in enumerate(items):
        o = singbox_outbound(node, f"out{i}")
        if not o:
            continue
        inbounds.append({"type": "socks", "tag": f"in{i}", "listen": "127.0.0.1",
                         "listen_port": port})
        outbounds.append(o)
        rules.append({"inbound": [f"in{i}"], "outbound": f"out{i}"})
    cfg = {
        "log": {"level": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds + [{"type": "direct", "tag": "direct"}],
        "route": {"rules": rules, "final": "direct"},
    }
    return cfg


@contextlib.contextmanager
def singbox_session(sb, nodes, workdir, tag="batch"):
    """Start sing-box with one SOCKS inbound per node; yield [(node, port), ...]."""
    valid_nodes = [n for n in nodes if singbox_outbound(n, "probe")]
    if not valid_nodes:
        yield []
        return
    cfg_path = os.path.join(workdir, f"{tag}.json")
    log_path = os.path.join(workdir, f"{tag}.log")
    proc = None
    logf = None
    items = []
    try:
        for attempt in range(3):
            ports = _alloc_ports(len(valid_nodes))
            items = list(zip(valid_nodes, ports))
            for _ in range(30):
                cfg = _build_batch_config(items, 0)
                with open(cfg_path, "w", encoding="utf-8") as f:
                    json.dump(cfg, f, ensure_ascii=False)
                r = subprocess.run([sb, "check", "-c", cfg_path], capture_output=True, text=True, timeout=60)
                if r.returncode == 0:
                    break
                err = (r.stderr or "") + (r.stdout or "")
                m = re.search(r"outbounds?\[(\d+)\]", err)
                if m and int(m.group(1)) < len(items):
                    bad = int(m.group(1))
                    print(f"sing-box check: dropping bad outbound [{bad}] {items[bad][0]['proto']} {items[bad][0]['host']}: {err.strip().splitlines()[-1][:120]}")
                    items.pop(bad)
                    continue
                raise RuntimeError(f"sing-box check failed: {err.strip()[-400:]}")
            else:
                raise RuntimeError("sing-box check failed after dropping outbounds")
            valid_nodes = [n for n, _ in items]
            if not items:
                yield []
                return
            logf = open(log_path, "w", encoding="utf-8", errors="ignore")
            proc = subprocess.Popen([sb, "run", "-c", cfg_path], stdout=logf, stderr=logf)
            first_port = items[0][1]
            ready = False
            deadline = time.time() + 12
            while time.time() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    with socket.create_connection(("127.0.0.1", first_port), timeout=0.3):
                        ready = True
                        break
                except OSError:
                    time.sleep(0.05)
            if ready:
                break
            logf.flush()
            try:
                tail = open(log_path, encoding="utf-8", errors="ignore").read()[-300:]
            except Exception:  # noqa: BLE001
                tail = ""
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except Exception:  # noqa: BLE001
                    pass
            proc = None
            try:
                logf.close()
            except Exception:  # noqa: BLE001
                pass
            logf = None
            if attempt < 2:
                print(f"sing-box session {tag} not ready (attempt {attempt + 1}), retrying with fresh ports: {tail.strip()[-160:]}")
                time.sleep(0.3)
                continue
            raise RuntimeError(f"sing-box not ready after retries: {tail}")
        else:
            raise RuntimeError("sing-box not ready")
        yield items
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
        if logf is not None:
            try:
                logf.close()
            except Exception:  # noqa: BLE001
                pass


def stage_http_204(sb, nodes, workdir, target_host, target_path, timeout=SB_TIMEOUT,
                   concurrency=SB_CONCURRENCY, batch_size=SB_BATCH_SIZE, tag="s1"):
    """Test nodes: expect HTTP 204. Returns {state_id: (ok, latency_ms)}."""
    results = {}
    batches = [nodes[i:i + batch_size] for i in range(0, len(nodes), batch_size)]
    for bi, batch in enumerate(batches):
        try:
            with singbox_session(sb, batch, workdir, tag=f"{tag}_{bi}") as items:
                async def run():
                    sem = asyncio.Semaphore(concurrency)

                    async def one(node, port):
                        async with sem:
                            st, ms, _ = await socks5_http(port, target_host, target_path, timeout)
                            return node, (st == 204), ms
                    return await asyncio.gather(*[one(n, p) for n, p in items])
                for node, ok, ms in asyncio.run(run()):
                    results[state_id(node)] = (ok, ms)
        except Exception as e:  # noqa: BLE001
            print(f"stage {tag} batch {bi} failed: {e}")
            for n in batch:
                results.setdefault(state_id(n), (False, 9999))
        done = sum(1 for b in batches[:bi + 1] for n in b if results.get(state_id(n), (False,))[0])
        print(f"  {tag} batch {bi + 1}/{len(batches)}: {len(batch)} tested, cumulative passed={done}")
    return results


def stage_enrich(sb, nodes, workdir, timeout=9.0):
    """For confirmed nodes: HTTPS 204 check + exit geo (Cloudflare trace) + speed test."""
    out = {}
    if not nodes:
        return out
    try:
        with singbox_session(sb, nodes, workdir, tag="enrich") as items:
            async def run_speed():
                sem = asyncio.Semaphore(20)

                async def one(node, port):
                    async with sem:
                        kbps, _ = await socks5_speed(
                            port, "speed.cloudflare.com",
                            f"/__down?bytes={SPEED_BYTES}", timeout=SPEED_TIMEOUT,
                            max_bytes=SPEED_BYTES)
                        return node, kbps
                return await asyncio.gather(*[one(n, p) for n, p in items])

            speed = {state_id(n): k for n, k in asyncio.run(run_speed())}

            # HTTPS 204 + exit geo via Cloudflare trace, using curl through the
            # same SOCKS inbounds (real TLS end-to-end).
            https_ok = {}
            geo = {}
            curl = shutil.which("curl")
            if curl:
                def one_curl(item):
                    node, port = item
                    sock = f"127.0.0.1:{port}"
                    ok = False
                    g = {}

                    def _https_code():
                        try:
                            r = subprocess.run(
                                [curl, "-s", "-o", os.devnull, "-w", "%{http_code}",
                                 "--max-time", "10", "--socks5-hostname", sock,
                                 "https://www.gstatic.com/generate_204"],
                                capture_output=True, text=True, timeout=14)
                            return r.stdout.strip()
                        except Exception:  # noqa: BLE001
                            return ""

                    ok = _https_code() == "204"
                    if not ok:
                        time.sleep(0.4)
                        ok = _https_code() == "204"
                    try:
                        r = subprocess.run(
                            [curl, "-s", "--max-time", "10", "--socks5-hostname", sock,
                             "https://www.cloudflare.com/cdn-cgi/trace"],
                            capture_output=True, text=True, timeout=14)
                        for line in r.stdout.splitlines():
                            if "=" in line:
                                k, v = line.split("=", 1)
                                g[k.strip()] = v.strip()
                    except Exception:  # noqa: BLE001
                        g = {}
                    return node, ok, g
                with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
                    for node, ok, g in ex.map(one_curl, items):
                        https_ok[state_id(node)] = ok
                        geo[state_id(node)] = g
            else:
                https_ok = {state_id(n): True for n, _ in items}

        for n, _ in items:
            sid = state_id(n)
            g = geo.get(sid) or {}
            out[sid] = {
                "exit_country": str(g.get("loc") or "").upper(),
                "exit_city": str(g.get("colo") or ""),
                "exit_ip": str(g.get("ip") or ""),
                "isp": "",
                "speed_kbps": int(speed.get(sid, 0)),
                "https_ok": bool(https_ok.get(sid, False)),
            }
    except Exception as e:  # noqa: BLE001
        print(f"enrich stage failed: {e}")
        for n in nodes:
            out.setdefault(state_id(n), {"exit_country": "", "exit_city": "", "exit_ip": "",
                                         "isp": "", "speed_kbps": 0, "https_ok": False})
    return out


# ------------------------------ TCP pre-check ------------------------------
def tcp_precheck(nodes, timeout=TCP_TIMEOUT, concurrency=TCP_CONCURRENCY):
    sem = asyncio.Semaphore(concurrency)

    async def one(n):
        async with sem:
            try:
                r, w = await asyncio.wait_for(
                    asyncio.open_connection(n["host"], n["port"]), timeout=timeout)
                w.close()
                try:
                    await w.wait_closed()
                except Exception:  # noqa: BLE001
                    pass
                return state_id(n)
            except Exception:  # noqa: BLE001
                return None

    async def run():
        return await asyncio.gather(*[one(n) for n in nodes])

    alive = set(x for x in asyncio.run(run()) if x)
    return [n for n in nodes if state_id(n) in alive]


# ------------------------------ China reachability (Globalping) ------------------------------
GP_API = "https://api.globalping.io/v1/measurements"
GP_MAX_MEASUREMENTS = int(os.environ.get("GLOBALPING_MAX", "600"))
# Each probe in a measurement counts against the hourly quota (250 anonymous,
# 500 with a free token), so 1 CN probe per target doubles coverage.
GP_PROBES = int(os.environ.get("GLOBALPING_PROBES", "1"))


def _gp_http(method, url, body=None, timeout=20):
    headers = {
        "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
        "Accept": "application/json",
    }
    token = os.environ.get("GLOBALPING_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
        return (json.loads(raw) if raw else {}), dict(r.headers)


def stage_china_reachability(nodes, blocked_cache=None):
    """Check TCP reachability of each node's host:port from mainland China probes.

    Uses the free Globalping API (probes in Beijing/Shanghai/Hangzhou/...).
    Returns (reach_map, info, blocked_now) where reach_map[state_id] is
    True / False / None:
      True  -> at least one CN probe completed a TCP handshake
      False -> probes ran but none could establish TCP (blocked or dead)
      None  -> not checked (UDP protocol, CF anycast IP, quota, error)
    """
    blocked_cache = blocked_cache or {}
    info = {"enabled": True, "checked": 0, "reachable": 0, "blocked": 0,
            "unknown": 0, "skipped_cf": 0, "skipped_udp": 0, "skipped_state": 0,
            "skipped_blocked": 0, "quota_remaining": None}
    reach = {}
    targets = {}
    blocked_now = []
    for n in nodes:
        sid = state_id(n)
        if n.get("china_ok_prior"):
            reach[sid] = True
            info["skipped_state"] += 1
            continue
        tp = f"{n['host']}:{n['port']}"
        if tp in blocked_cache:
            reach[sid] = False
            info["skipped_blocked"] += 1
            continue
        if n["proto"] in ("hysteria2", "tuic"):
            reach[sid] = None
            info["skipped_udp"] += 1
            continue
        if is_cf_host(n["host"]):
            # CF anycast IPs usually accept TCP from China but are often reset at
            # TLS/WS level (measured: only 1 of 27 such nodes actually worked).
            # Do not auto-pass them: leave unknown and rank them behind measured
            # nodes. CF-fronted *domains* are still measured (SNI/DNS matter).
            reach[sid] = None
            info["skipped_cf"] += 1
            continue
        targets.setdefault((n["host"], n["port"]), []).append(sid)

    items = list(targets.items())[:GP_MAX_MEASUREMENTS]
    if not items:
        info["reachable"] = sum(1 for v in reach.values() if v is True)
        info["blocked"] = sum(1 for v in reach.values() if v is False)
        info["unknown"] = sum(1 for v in reach.values() if v is None)
        return reach, info, blocked_now

    def submit(item):
        (host, port), _sids = item
        body = {
            "type": "http", "target": host,
            "locations": [{"country": "CN", "limit": GP_PROBES}],
            # No custom "request" object: default GET / does not require a token.
            "measurementOptions": {"port": port, "protocol": "HTTP"},
        }
        for attempt in range(2):
            try:
                d, hdrs = _gp_http("POST", GP_API, body)
                rem = hdrs.get("X-RateLimit-Remaining") or hdrs.get("x-ratelimit-remaining")
                rem_i = int(rem) if rem is not None and str(rem).isdigit() else None
                return (host, port), d.get("id"), rem_i, None
            except urllib.error.HTTPError as e:
                if e.code == 403 and attempt == 0:
                    time.sleep(1.5)  # Cloudflare/anti-abuse hiccup: retry once
                    continue
                return (host, port), None, None, f"HTTP {e.code}"
            except Exception as e:  # noqa: BLE001
                return (host, port), None, None, str(e)[:80]
        return (host, port), None, None, "HTTP 403"

    pending = {}
    errors = []
    # First submit one measurement to learn the remaining hourly quota, then
    # cap the rest so we don't burn the whole batch on HTTP 429s.
    key0, mid0, rem0, err0 = submit(items[0])
    if rem0 is not None:
        info["quota_remaining"] = rem0
    if mid0:
        pending[mid0] = key0
    else:
        errors.append(f"{key0[0]}:{key0[1]} {err0}")
    rest = items[1:]
    if err0 and "429" in str(err0):
        rest = []
    elif info["quota_remaining"] is not None:
        rest = rest[:max(0, info["quota_remaining"] // max(1, GP_PROBES) - 1)]
    if rest:
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
            for key, mid, rem, err in ex.map(submit, rest):
                if rem is not None:
                    info["quota_remaining"] = min(info["quota_remaining"], rem) if info["quota_remaining"] is not None else rem
                if mid:
                    pending[mid] = key
                else:
                    errors.append(f"{key[0]}:{key[1]} {err}")
    if errors:
        info["errors"] = errors[:5]

    results = {}
    deadline = time.time() + 45
    while pending and time.time() < deadline:
        time.sleep(1.2)

        def poll(mid):
            try:
                d, _ = _gp_http("GET", f"{GP_API}/{mid}", timeout=15)
                return mid, d
            except Exception:  # noqa: BLE001
                return mid, None

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            for mid, d in ex.map(poll, list(pending.keys())):
                if d and d.get("status") in ("finished", "failed"):
                    results[pending.pop(mid)] = d

    for key, d in results.items():
        res_list = d.get("results") or []
        reachable = any(((r.get("result") or {}).get("timings") or {}).get("tcp") is not None
                        for r in res_list)
        blocked = bool(res_list) and not reachable
        for sid in targets.get(key, []):
            reach[sid] = True if reachable else (False if blocked else None)
        if blocked:
            blocked_now.append(f"{key[0]}:{key[1]}")
    for sid in [s for sids in targets.values() for s in sids]:
        reach.setdefault(sid, None)

    info["checked"] = len(results)
    info["reachable"] = sum(1 for v in reach.values() if v is True)
    info["blocked"] = sum(1 for v in reach.values() if v is False)
    info["unknown"] = sum(1 for v in reach.values() if v is None)
    return reach, info, blocked_now


# ------------------------------ state ------------------------------
def load_state():
    try:
        with open(STATE_PATH, encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("nodes"), dict):
            return d
    except Exception:  # noqa: BLE001
        pass
    return {"updated_at": "", "nodes": {}}


def state_nodes_for_retest(state):
    """China-verified nodes first, then the best unverified ones (capped).

    Unverified state nodes were already confirmed alive from the Actions side
    and proved much more likely to be China-reachable than raw fresh source
    nodes, so they are worth re-measuring; targets blocked within the last 12h
    are skipped via the blocked_targets cache.
    """
    out = []
    entries = list((state.get("nodes") or {}).items())
    true_items = [(sid, e) for sid, e in entries if e.get("china_ok") and e.get("raw")]
    unknown_items = [(sid, e) for sid, e in entries if not e.get("china_ok") and e.get("raw")]
    unknown_items.sort(key=lambda kv: (kv[1].get("streak", 0), kv[1].get("speed_kbps", 0),
                                       -kv[1].get("latency_ms", 9999)), reverse=True)
    for sid, entry in true_items + unknown_items[:STATE_MAX_UNKNOWN]:
        n = parse_link(entry["raw"])
        if n:
            n["source"] = "state"
            n["country"] = country_of(n.get("name", ""))
            # Remember that this node was reachable from mainland China in a
            # previous run: saves Globalping quota and keeps ordering stable
            # when the anonymous quota is exhausted.
            n["china_ok_prior"] = bool(entry.get("china_ok"))
            n["china_ok"] = True if entry.get("china_ok") else None
            out.append(n)
    return out


def prune_state(state, keep_sids):
    now = time.time()
    kept = {}
    for sid, entry in (state.get("nodes") or {}).items():
        if sid in keep_sids:
            kept[sid] = entry
            continue
        try:
            ts = datetime.strptime(entry.get("last_seen", ""), "%Y-%m-%d %H:%M:%S").replace(
                tzinfo=timezone(timedelta(hours=8))).timestamp()
        except Exception:  # noqa: BLE001
            ts = 0
        if now - ts < STATE_KEEP_DAYS * 86400:
            kept[sid] = entry
    state["nodes"] = kept
    return state


# ------------------------------ output writers ------------------------------
def _atomic_write(path, content):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(content)
    os.replace(tmp, path)


def write_outputs(selected, stats, state):
    os.makedirs(DIST, exist_ok=True)
    os.makedirs(DOCS, exist_ok=True)
    os.makedirs(DATA, exist_ok=True)

    sub_txt = "\n".join(n["display_uri"] for n in selected) + ("\n" if selected else "")
    _atomic_write(os.path.join(DIST, "sub.txt"), sub_txt)
    _atomic_write(os.path.join(DIST, "sub_base64.txt"),
                  base64.b64encode(sub_txt.encode("utf-8")).decode())

    proxies = []
    for n in selected:
        p = clash_proxy(n, n["display"])
        if p:
            proxies.append(p)
    names = [p["name"] for p in proxies]
    clash = {
        "port": 7890, "socks-port": 7891, "allow-lan": False,
        "mode": "rule", "log-level": "info",
        "proxies": proxies,
        "proxy-groups": [
            {"name": "自动选择", "type": "url-test", "proxies": names or ["DIRECT"],
             "url": "http://www.gstatic.com/generate_204", "interval": 300, "tolerance": 50},
            {"name": "故障转移", "type": "fallback", "proxies": names or ["DIRECT"],
             "url": "http://www.gstatic.com/generate_204", "interval": 300},
            {"name": "手动选择", "type": "select", "proxies": names or ["DIRECT"]},
            {"name": "PROXY", "type": "select", "proxies": ["自动选择", "故障转移", "手动选择"]},
        ],
        "rules": [
            "GEOIP,CN,DIRECT", "DOMAIN-SUFFIX,cn,DIRECT",
            "MATCH,PROXY",
        ],
    }
    if HAVE_YAML:
        clash_txt = yaml.safe_dump(clash, allow_unicode=True, sort_keys=False)
    else:
        clash_txt = json.dumps(clash, ensure_ascii=False, indent=2)
    _atomic_write(os.path.join(DIST, "clash.yaml"), clash_txt)

    outbounds = []
    for n in selected:
        o = singbox_outbound(n, n["display"])
        if o:
            outbounds.append(o)
    sb_tags = [o["tag"] for o in outbounds]
    singbox = {
        "outbounds": [
            {"type": "selector", "tag": "PROXY", "outbounds": ["auto"] + sb_tags},
            {"type": "urltest", "tag": "auto", "outbounds": sb_tags or ["direct"],
             "url": "http://www.gstatic.com/generate_204", "interval": "5m"},
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
        ] + outbounds
    }
    _atomic_write(os.path.join(DIST, "singbox.json"),
                  json.dumps(singbox, ensure_ascii=False, indent=2))

    stats_txt = json.dumps(stats, ensure_ascii=False, indent=2)
    _atomic_write(os.path.join(DIST, "stats.json"), stats_txt)
    _atomic_write(os.path.join(DOCS, "stats.json"), stats_txt)
    _atomic_write(STATE_PATH, json.dumps(state, ensure_ascii=False, indent=2))


# ------------------------------ main pipeline ------------------------------
def run_pipeline(args):
    sb = find_singbox()
    if not sb:
        print("ERROR: sing-box binary not found. Set SINGBOX_BIN or install sing-box.", file=sys.stderr)
        return 2
    sb_ver = singbox_version(sb)
    print(f"sing-box: {sb} ({sb_ver})")

    state = load_state()
    prev_state_nodes = state_nodes_for_retest(state)
    print(f"state: {len(prev_state_nodes)} previously-working nodes to retest")

    workdir = tempfile.mkdtemp(prefix="pony_")
    sources_stat = []
    nodes = []
    seen = set()
    backend_count = Counter()

    if args.verify_file:
        with open(args.verify_file, encoding="utf-8", errors="ignore") as f:
            text = f.read()
        kept = ingest_text(text, "file:" + os.path.basename(args.verify_file), nodes, seen, backend_count)
        sources_stat.append({"url": args.verify_file, "fetched": True, "count": kept})
    else:
        # 1) fetch raw sources in parallel
        all_sources = build_sources()
        fetched = fetch_sources(all_sources)
        source_texts = []
        for url in all_sources:
            text, err = fetched.get(url, (None, "not fetched"))
            if text is None:
                sources_stat.append({"url": url, "fetched": False, "count": 0, "error": err})
                print(f"FAIL {url}: {err}")
            else:
                source_texts.append((url, text))
        # 2) Telegram
        tg = fetch_telegram_channels()
        source_texts.extend(tg)

        # 3) previously working nodes first (retested before new candidates)
        for n in prev_state_nodes:
            k = node_key(n)
            if k in seen:
                continue
            bk = backend_key(n)
            if backend_count[bk] >= MAX_PER_BACKEND:
                continue
            seen.add(k)
            backend_count[bk] += 1
            nodes.append(n)

        # 4) ingest sources: reorder by historical yield (curated order as prior)
        sstats_prev = state.get("source_stats") or {}
        labels_in_order = [label for label, _ in source_texts]
        n_src = max(len(labels_in_order), 1)

        def _src_score(label, idx):
            st = sstats_prev.get(label) or {}
            tested = int(st.get("tested", 0))
            passed = int(st.get("stage1", 0))
            prior = 0.02 * (1.0 - idx / n_src)
            if tested <= 0:
                return prior
            return (passed + 0.5) / (tested + 25.0) + 0.005

        ordered_labels = sorted(range(len(labels_in_order)),
                                key=lambda i: -_src_score(labels_in_order[i], i))
        ordered_labels = [labels_in_order[i] for i in ordered_labels]

        def _src_cap(label):
            st = sstats_prev.get(label) or {}
            tested = int(st.get("tested", 0))
            passed = int(st.get("stage1", 0))
            if tested >= 120:
                rate = passed / tested
                if rate < 0.002:
                    return 250
                if rate < 0.006:
                    return 800
            return MAX_PER_SOURCE

        kept_by_label = {}
        for label in ordered_labels:
            text = dict(source_texts).get(label, "")
            if not text:
                kept_by_label[label] = 0
                continue
            kept = ingest_text(text, label, nodes, seen, backend_count, max_new=_src_cap(label))
            kept_by_label[label] = kept
            print(f"OK {label} -> {kept} new")
        for url in all_sources:
            sources_stat.append({"url": url, "fetched": url in fetched and fetched[url][0] is not None,
                                 "count": kept_by_label.get(url, 0)})
        for label, _text in tg:
            sources_stat.append({"url": label, "fetched": bool(_text), "count": kept_by_label.get(label, 0)})

    print(f"deduped total (after anti-spam): {len(nodes)}")
    if nodes:
        print("  pool by proto: " + ", ".join(f"{k}={v}" for k, v in Counter(n["proto"] for n in nodes).most_common()))
        print(f"  pool CF-hosted: {sum(1 for n in nodes if is_cf_host(n['host']) or is_cf_domain(n['host']))}")
    if not nodes:
        print("ERROR: no parseable nodes", file=sys.stderr)
        return 1

    # 5) TCP pre-check on a prioritized pool: state nodes first, then
    #    round-robin across sources so every source gets a fair share.
    if args.verify_file:
        pool = nodes[:TCP_POOL_LIMIT]
    else:
        state_nodes = [n for n in nodes if n.get("source") == "state"]
        by_src = {}
        for n in nodes:
            if n.get("source") != "state":
                by_src.setdefault(n.get("source"), []).append(n)
        groups = []
        for l in ordered_labels:
            grp = by_src.get(l) or []
            if not grp:
                continue
            # CF-fronted nodes first within each source: far more likely to be
            # reachable from mainland China.
            grp = sorted(grp, key=lambda n: 0 if (is_cf_host(n["host"]) or is_cf_domain(n["host"])) else 1)
            groups.append(grp)
        pool = list(state_nodes[:TCP_POOL_LIMIT])
        idxs = [0] * len(groups)
        while len(pool) < TCP_POOL_LIMIT:
            progressed = False
            for gi, grp in enumerate(groups):
                if idxs[gi] < len(grp) and len(pool) < TCP_POOL_LIMIT:
                    pool.append(grp[idxs[gi]])
                    idxs[gi] += 1
                    progressed = True
            if not progressed:
                break
    t_tcp = time.time()
    tcp_alive = tcp_precheck(pool)
    print(f"TCP pre-check: {len(tcp_alive)}/{len(pool)} alive in {time.time() - t_tcp:.1f}s")
    candidates = tcp_alive[:CANDIDATE_LIMIT]
    if not candidates:
        print("ERROR: no TCP-alive candidates", file=sys.stderr)
        return 1

    # 6) Stage 1: HTTP 204 via Cloudflare
    t0 = time.time()
    print(f"Stage 1: HTTP 204 (cp.cloudflare.com) on {len(candidates)} candidates")
    s1 = stage_http_204(sb, candidates, workdir, "cp.cloudflare.com", "/generate_204", tag="s1")
    passed1 = []
    for n in candidates:
        ok, ms = s1.get(state_id(n), (False, 9999))
        if ok:
            n["latency_ms"] = ms
            passed1.append(n)
    print(f"Stage 1 passed: {len(passed1)}/{len(candidates)} in {time.time() - t0:.1f}s")
    if passed1:
        print("  stage1 by proto: " + ", ".join(f"{k}={v}" for k, v in Counter(n["proto"] for n in passed1).most_common()))
        print("  stage1 by source: " + ", ".join(f"{k}={v}" for k, v in Counter(n.get("source", "?") for n in passed1).most_common(8)))
    if not passed1:
        print("ERROR: 0 nodes passed stage 1; leaving dist/ untouched", file=sys.stderr)
        return 1

    # 7) Stage 2: fresh process, HTTP 204 via Google; retry failures against
    #    Cloudflare in another fresh process (transient failures are common).
    t0 = time.time()
    print(f"Stage 2: HTTP 204 (www.gstatic.com) on {len(passed1)} nodes (fresh process)")
    s2 = stage_http_204(sb, passed1, workdir, "www.gstatic.com", "/generate_204", tag="s2")
    passed2 = [n for n in passed1 if s2.get(state_id(n), (False, 0))[0]]
    failed2 = [n for n in passed1 if state_id(n) not in {state_id(x) for x in passed2}]
    if failed2:
        print(f"Stage 2 retry: {len(failed2)} failed-gstatic nodes -> Cloudflare confirm")
        s2r = stage_http_204(sb, failed2, workdir, "cp.cloudflare.com", "/generate_204", tag="s2r")
        recovered = [n for n in failed2 if s2r.get(state_id(n), (False, 0))[0]]
        passed2.extend(recovered)
    print(f"Stage 2 passed: {len(passed2)}/{len(passed1)} in {time.time() - t0:.1f}s")
    if not passed2:
        print("ERROR: 0 nodes passed stage 2; leaving dist/ untouched", file=sys.stderr)
        return 1

    # 8) Stage 3: exit geo + speed + HTTPS 204
    t0 = time.time()
    print(f"Stage 3: HTTPS 204 + exit geo + speed on {len(passed2)} nodes")
    enrich = stage_enrich(sb, passed2, workdir)
    confirmed = []
    drop_https = drop_cn = 0
    for n in passed2:
        sid = state_id(n)
        e = enrich.get(sid) or {}
        if not e.get("https_ok"):
            drop_https += 1
            continue
        exit_cc = (e.get("exit_country") or "").upper()
        if exit_cc == "CN" or (not exit_cc and country_of(n.get("name", "")) == "CN"):
            drop_cn += 1
            continue  # exiting in mainland China is useless for bypassing the GFW
        n["exit_country"] = exit_cc
        n["exit_city"] = e.get("exit_city", "")
        n["exit_ip"] = e.get("exit_ip", "")
        n["isp"] = e.get("isp", "")
        n["speed_kbps"] = int(e.get("speed_kbps", 0))
        n["country"] = exit_cc or country_of(n.get("name", ""))
        confirmed.append(n)
    print(f"Stage 3 confirmed: {len(confirmed)} in {time.time() - t0:.1f}s (dropped: https={drop_https}, cn_exit={drop_cn})")
    if not confirmed:
        print("ERROR: 0 nodes passed stage 3; leaving dist/ untouched", file=sys.stderr)
        return 1

    # 8b) China reachability filter (Globalping probes inside mainland China).
    china_info = {"enabled": False}
    blocked_cache = {}
    blocked_now = []
    if not args.verify_file:
        for k, ts in (state.get("blocked_targets") or {}).items():
            try:
                t = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").replace(
                    tzinfo=timezone(timedelta(hours=8))).timestamp()
            except Exception:  # noqa: BLE001
                continue
            if time.time() - t < 12 * 3600:
                blocked_cache[k] = ts
    if not args.no_china and confirmed:
        t0 = time.time()
        print(f"Stage 4: China TCP reachability via Globalping on {len(confirmed)} nodes "
              f"(cached-blocked targets={len(blocked_cache)})")
        try:
            reach, china_info, blocked_now = stage_china_reachability(confirmed, blocked_cache)
        except Exception as e:  # noqa: BLE001
            print(f"China stage failed (skipped): {e}")
            reach, china_info, blocked_now = {}, {"enabled": False, "error": str(e)[:120]}, []
        kept_cn = []
        for n in confirmed:
            r = reach.get(state_id(n))
            n["china_ok"] = r
            if r is False:
                continue
            kept_cn.append(n)
        print(f"Stage 4: checked={china_info.get('checked')} reachable={china_info.get('reachable')} "
              f"blocked={china_info.get('blocked')} unknown={china_info.get('unknown')} "
              f"skipped_cf={china_info.get('skipped_cf')} skipped_udp={china_info.get('skipped_udp')} "
              f"skipped_state={china_info.get('skipped_state')} "
              f"skipped_blocked={china_info.get('skipped_blocked')} in {time.time() - t0:.1f}s")
        if kept_cn:
            confirmed = kept_cn
        else:
            print("WARN: China filter blocked every node; ignoring filter this run")

    # 9) rank: China-reachable first, then multi-run stability, then speed, then latency
    def rank_key(n):
        old = state.get("nodes", {}).get(state_id(n), {})
        streak = int(old.get("streak", 0)) if old.get("raw") else 0
        bucket = 0 if streak >= 2 else (1 if streak >= 1 else 2)
        eff_speed = n.get("speed_kbps", 0) or 30
        cn = n.get("china_ok")
        cf_ip = is_cf_host(n["host"])
        if cn is True:
            cn_bucket = 0
        elif cn is None:
            cn_bucket = 2 if cf_ip else 1  # unmeasured CF IPs rank last
        else:
            cn_bucket = 2
        # Trojan has been failing from China far more often than VLESS/VMess/
        # AnyTLS in local re-checks (0/10 vs 21/33), so rank it last.
        proto_bucket = 1 if n["proto"] == "trojan" else 0
        return (cn_bucket, proto_bucket, bucket, -min(eff_speed, 8000), n.get("latency_ms", 9999))

    confirmed.sort(key=rank_key)

    # 10) cap: output limit, per-country, per-backend.
    # Prefer publishing only China-verified nodes; only pad with unverified ones
    # when the verified pool is tiny (e.g. Globalping was rate-limited/403).
    true_confirmed = [n for n in confirmed if n.get("china_ok") is True]
    select_pool = true_confirmed if len(true_confirmed) >= 15 else confirmed
    selected = []
    per_country = Counter()
    per_backend = Counter()
    for n in select_pool:
        if len(selected) >= (args.limit or OUTPUT_LIMIT):
            break
        cc = n.get("country") or "Other"
        if per_country[cc] >= MAX_PER_COUNTRY:
            continue
        bk = backend_key(n)
        if per_backend[bk] >= MAX_PER_BACKEND:
            continue
        per_country[cc] += 1
        per_backend[bk] += 1
        selected.append(n)

    # 11) display names + rendered URIs
    counters = Counter()
    for n in selected:
        cc = n.get("country") or "Other"
        counters[(cc, n["proto"])] += 1
        ms_tag = f"-{n['latency_ms']}ms" if "latency_ms" in n else ""
        n["display"] = f"{cc}-{n['proto']}-{counters[(cc, n['proto'])]:03d}{ms_tag}"
        n["display_uri"] = render_uri(n, n["display"])

    now_str = beijing_now().strftime("%Y-%m-%d %H:%M:%S")
    # 12) update state (only currently confirmed nodes)
    new_nodes = {}
    for n in confirmed:
        sid = state_id(n)
        old = state.get("nodes", {}).get(sid, {})
        streak = int(old.get("streak", 0)) + 1 if old.get("raw") else 1
        new_nodes[sid] = {
            "raw": n["raw"],
            "proto": n["proto"],
            "host": n["host"],
            "port": n["port"],
            "first_seen": old.get("first_seen") or now_str,
            "last_seen": now_str,
            "streak": streak,
            "passes_total": int(old.get("passes_total", 0)) + 1,
            "latency_ms": n.get("latency_ms", 0),
            "speed_kbps": n.get("speed_kbps", 0),
            "exit_country": n.get("exit_country", ""),
            "exit_ip": n.get("exit_ip", ""),
            "china_ok": bool(n.get("china_ok")),
            "source": n.get("source", ""),
        }
    # Keep every China-verified node, but only the best China-unverified ones:
    # retesting 1500+ GFW-blocked nodes would crowd fresh sources out of the pool.
    true_items = [(sid, e) for sid, e in new_nodes.items() if e.get("china_ok")]
    unknown_items = [(sid, e) for sid, e in new_nodes.items() if not e.get("china_ok")]
    unknown_items.sort(key=lambda kv: (kv[1].get("streak", 0), kv[1].get("speed_kbps", 0),
                                       -kv[1].get("latency_ms", 9999)), reverse=True)
    new_nodes = dict(true_items + unknown_items[:STATE_MAX_UNKNOWN])
    src_stats = {}
    for n in candidates:
        s = src_stats.setdefault(n.get("source", "?"), {"tested": 0, "stage1": 0, "confirmed": 0})
        s["tested"] += 1
    for n in passed1:
        src_stats.setdefault(n.get("source", "?"), {"tested": 0, "stage1": 0, "confirmed": 0})["stage1"] += 1
    for n in confirmed:
        src_stats.setdefault(n.get("source", "?"), {"tested": 0, "stage1": 0, "confirmed": 0})["confirmed"] += 1
    blocked_merged = dict(blocked_cache)
    for k in blocked_now:
        blocked_merged[k] = now_str
    new_state = {"updated_at": now_str, "nodes": new_nodes, "source_stats": src_stats,
                 "blocked_targets": blocked_merged}
    new_state = prune_state(new_state, set(new_nodes.keys()))

    # 13) stats
    by_country = dict(Counter(n["country"] for n in selected).most_common())
    by_protocol = dict(Counter(n["proto"] for n in selected).most_common())
    latencies = [n["latency_ms"] for n in selected if "latency_ms" in n]
    speeds = [n["speed_kbps"] for n in selected if n.get("speed_kbps")]
    stats = {
        "updated_at": now_str,
        "updated_at_tz": "Asia/Shanghai",
        "total": len(selected),
        "total_deduped": len(nodes),
        "tested": True,
        "verify_mode": "e2e_proxy",
        "engine": f"sing-box {sb_ver}",
        "e2e_verified": len(confirmed),
        "avg_latency_ms": int(sum(latencies) / len(latencies)) if latencies else 0,
        "avg_speed_kbps": int(sum(speeds) / len(speeds)) if speeds else 0,
        "reason": "",
        "tcp_passed": len(selected),
        "tcp_total": len(candidates),
        "stage1_passed": len(passed1),
        "stage2_passed": len(passed2),
        "https_verified": sum(1 for n in passed2 if (enrich.get(state_id(n)) or {}).get("https_ok")),
        "china_verified_in_output": sum(1 for n in selected if n.get("china_ok") is True),
        "china": china_info,
        "by_country": by_country,
        "by_protocol": by_protocol,
        "sources": sources_stat,
    }

    if args.verify_file:
        print(json.dumps(stats, ensure_ascii=False, indent=2))
        for n in selected:
            print(f"  OK {n['display']} exit={n.get('exit_country')} speed={n.get('speed_kbps')}kbps src={n.get('source')}")
        return 0

    write_outputs(selected, stats, new_state)
    print(json.dumps(stats, ensure_ascii=False, indent=2))
    print(f"published {len(selected)} nodes (confirmed={len(confirmed)})")
    return 0


def main():
    ap = argparse.ArgumentParser(description="pony-nodes v3 aggregator")
    ap.add_argument("--verify-file", help="verify links from a local file instead of fetching sources")
    ap.add_argument("--limit", type=int, default=OUTPUT_LIMIT, help="max nodes to publish")
    ap.add_argument("--no-china", action="store_true", help="skip Globalping China reachability stage")
    args = ap.parse_args()
    try:
        return run_pipeline(args)
    finally:
        pass


if __name__ == "__main__":
    sys.exit(main())
