#!/usr/bin/env python3
"""pony-nodes: aggregate public free proxy nodes, dedupe, real E2E liveness-test, publish.

Sources: public aggregators + wild-hunting aggregators + Telegram web preview.
Phase 1 wild hunt (2026-12-10, no API key needed):
  - New upstream aggregators that themselves hunt Telegram/blogs (nodesradar,
    Au1rxx, 0xRadikal verified, mahdibland sub_merge, Barabama per-site crawls)
  - Telegram web preview t.me/s/<channel> (no login): raw node links + the
    subscription URLs posted in the channel (fetched one level deep).
  - Note: some TG channels post nodes as images (e.g. @jichangcha) - those
    yield 0 text links and are kept in the list for future OCR, not counted on.
No FOFA / Telegram API in Phase 1. Liveness strategy untouched.
Upgrades liveness checking from TCP-only to real protocol verification:
  - Trojan & VLESS (tcp/ws + tls/none): real end-to-end proxy request to cp.cloudflare.com/generate_204
  - VMess (ws/tls): real TLS + WebSocket 101 Upgrade handshake
  - Anti-spam cap: max 3 nodes per (proto, sni/host, user) to prevent dead CF IP floods
Stdlib only, except PyYAML if available (falls back to JSON-compatible YAML).
"""
import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import re
import ssl
import struct
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, unquote, urlparse
import html as html_lib

try:
    import yaml
    HAVE_YAML = True
except Exception:
    HAVE_YAML = False

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")
DOCS = os.path.join(ROOT, "docs")

SOURCES = [
    # --- Phase 1: wild-hunting aggregators first (verified, high live rate) ---
    # nodesradar: tested every 6h, ranked by 28-test pass rate, ~494 links
    "https://radarhub.top/v2ray.txt",
    # Au1rxx: hourly, sing-box HTTP-204 verified, ~1800 links (per-line base64)
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
    # 0xRadikal verified: every 15m, 3-round verified, ~1110 links
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt",
    # --- original 6 aggregators ---
    "https://raw.githubusercontent.com/free18/v2ray/main/v.txt",
    "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/nodes.txt",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/static/sub_en",
    "https://raw.githubusercontent.com/CNT-Cafe/Public-Configs/main/%E2%9C%A7%20Public%20Configs",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    # --- Phase 1 bulk wild sources (large, lower live rate, last) ---
    # mahdibland V2RayAggregator: scrapes TG/blogs/public subs, default branch master
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    # Barabama FreeNodes: per-site crawler, daily 12:00
    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/nodev2ray.txt",
    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/clashnode.txt",
]

# Telegram web preview, no API key / no login. Raw links + posted sub URLs.
# jichangcha / freenodedaily mostly post images -> expect 0 text links there.
TELEGRAM_CHANNELS = [
    "proxygogogo",  # raw links + sub.proxygo.org rotating sub URLs
    "CNTCafe",
    "dns68",        # posts zhuhai.uk/subs/TG-@dns68-*.txt
    "freenodedaily",
    "jichangcha",
]

LINK_RE = re.compile(
    r"(?:vmess|vless|trojan|ss|ssr|hy2|hysteria2|tuic|anytls|wireguard)://[^\s\"'<>`]+"
)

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
CODE_RE = re.compile(
    r"\b(US|JP|SG|HK|TW|KR|GB|DE|FR|CA|NL|AU|BR|IN|TH|VN|ID|MY|PH|RU|TR|IT|ES|PL|SE|CH|AT|NO|FI|DK|IE|PT|MX|AR|CL|ZA|AE|IL|NZ|RO|HU|CZ|UA)\b"
)


def beijing_now():
    return datetime.now(timezone(timedelta(hours=8)))


def b64decode_padded(s):
    s = re.sub(r"\s+", "", s)
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def is_ip(s):
    if not s:
        return False
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        return False


def fetch(url, timeout=25):
    req = urllib.request.Request(url, headers={"User-Agent": "pony-nodes/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="ignore")



SUB_URL_RE = re.compile(
    r'https?://[^\s"\'<>]+(?:v2ray\.php\?key=[A-Za-z0-9]+|/subs/[^\s"\'<>]*\.txt|/sub[^\s"\'<>]*|\.txt|\.yaml|\.yml)'
)

def fetch_telegram_channels(channels=TELEGRAM_CHANNELS):
    """Fetch t.me/s/<channel> pages (no login) and the sub URLs posted there.

    Returns list of (label, text). Raw node links are in the page HTML itself;
    sub URLs are fetched one level deep. Best-effort: any failure -> skip.
    """
    out = []
    seen_sub = set()
    for ch in channels:
        url = f"https://t.me/s/{ch}"
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
            )
            with urllib.request.urlopen(req, timeout=20) as r:
                page = r.read().decode("utf-8", errors="ignore")
        except Exception as e:
            print(f"TG {ch}: FAIL {e}")
            out.append((f"telegram:{ch}", ""))
            continue
        page = html_lib.unescape(page)
        out.append((f"telegram:{ch}", page))
        # sub URLs posted in the channel, e.g. sub.proxygo.org/v2ray.php?key=...,
        # zhuhai.uk/subs/TG-@dns68-*.txt - fetch each once, max 5 per channel
        subs = []
        for m in SUB_URL_RE.findall(page):
            u = m.rstrip(".,)")
            if "t.me" in u or "telegram.org" in u or "telesco.pe" in u or "cdn" in u or "muse.ai" in u or "/files/" in u:
                continue
            if u in seen_sub:
                continue
            seen_sub.add(u)
            subs.append(u)
        for u in subs[:5]:
            try:
                req = urllib.request.Request(
                    u, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
                )
                with urllib.request.urlopen(req, timeout=20) as r:
                    txt = r.read().decode("utf-8", errors="ignore")
                out.append((f"telegram-sub:{ch}:{u[:60]}", txt))
                print(f"TG {ch} sub {u[:60]} -> {len(txt)}B")
            except Exception as e:
                print(f"TG {ch} sub {u[:60]}: FAIL {e}")
        time.sleep(1)
    return out

def extract_links(text):
    links = LINK_RE.findall(text)
    if len(links) >= 5:
        return links
    try:
        decoded = b64decode_padded(text.strip()).decode("utf-8", errors="ignore")
        links2 = LINK_RE.findall(decoded)
        if links2:
            return links2
    except Exception:
        pass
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
    """Return normalized dict(proto, host, port, user, name, sni, ws_host, ws_path, net, security, ...) or None."""
    try:
        if "..." in link or "\u2026" in link:
            return None
        m = re.match(r"^([a-z0-9]+)://(.*)$", link, re.I)
        if not m:
            return None
        proto = m.group(1).lower()
        rest = m.group(2)
        if "#" in rest:
            rest, frag = rest.split("#", 1)
            name = unquote(frag)
        else:
            name = ""

        if proto == "vmess":
            try:
                j = json.loads(b64decode_padded(rest).decode("utf-8", errors="ignore"))
                host = str(j.get("add") or j.get("host") or "").strip()
                port = int(j.get("port") or 0)
                user = str(j.get("id") or "").strip()
                if not host or not (1 <= port <= 65535) or not user:
                    return None
                name = name or str(j.get("ps") or "")
                net = str(j.get("net") or "tcp").lower()
                tls_val = str(j.get("tls") or "").lower()
                security = "tls" if tls_val in ("tls", "1", "true") else "none"
                sni = str(j.get("sni") or j.get("host") or "").strip()
                ws_host = str(j.get("host") or sni or host).strip()
                ws_path = str(j.get("path") or "/").strip() or "/"
                return {
                    "proto": proto, "host": host, "port": port, "user": user,
                    "name": name, "raw": link, "vmess": j,
                    "net": net, "security": security,
                    "sni": sni or ("" if is_ip(host) else host),
                    "ws_host": ws_host, "ws_path": ws_path,
                }
            except Exception:
                return None

        if proto in ("vless", "trojan"):
            p = urlparse(link)
            host = (p.hostname or "").strip()
            port = p.port or 0
            user = unquote(p.username or "").strip()
            if not host or not (1 <= port <= 65535) or not user:
                return None
            q = parse_qs(p.query)
            net = (q.get("type", ["tcp"])[0] or "tcp").lower()
            if net not in ("tcp", "ws", "grpc", "http", "h2", "xhttp", "splithttp"):
                return None
            default_sec = "tls" if proto == "trojan" else "none"
            security = (q.get("security", [default_sec])[0] or default_sec).lower()
            sni = (q.get("sni", [""])[0] or q.get("peer", [""])[0] or "").strip()
            ws_host = (q.get("host", [""])[0] or sni or host).strip()
            ws_path = unquote(q.get("path", ["/"])[0] or "/")
            if not ws_path.startswith("/"):
                ws_path = "/" + ws_path
            return {
                "proto": proto, "host": host, "port": port, "user": user,
                "name": name, "raw": link, "parsed": p, "query": q,
                "net": net, "security": security,
                "sni": sni or ("" if is_ip(host) else host),
                "ws_host": ws_host, "ws_path": ws_path,
            }

        if proto in ("tuic", "hy2", "hysteria2", "anytls", "wireguard"):
            p = urlparse(link)
            host = (p.hostname or "").strip()
            port = p.port or 0
            user = unquote(p.username or "").strip()
            if not host or not (1 <= port <= 65535):
                return None
            q = parse_qs(p.query)
            sni = (q.get("sni", [""])[0] or ("" if is_ip(host) else host)).strip()
            return {
                "proto": proto, "host": host, "port": port, "user": user,
                "name": name, "raw": link, "parsed": p, "query": q,
                "net": "tcp", "security": "tls",
                "sni": sni, "ws_host": sni or host, "ws_path": "/",
            }

        if proto == "ss":
            try:
                cipher = "aes-256-gcm"
                if "@" in rest:
                    info_b64, hostport = rest.rsplit("@", 1)
                    hostport = hostport.split("?", 1)[0].split("/", 1)[0]
                    info = b64decode_padded(info_b64).decode("utf-8", errors="ignore")
                    if ":" in info:
                        cipher, user = info.split(":", 1)
                    else:
                        user = info
                    hp = hostport.rsplit(":", 1)
                    host = hp[0].strip("[]")
                    port = int(hp[1]) if len(hp) > 1 else 0
                else:
                    d = b64decode_padded(rest).decode("utf-8", errors="ignore")
                    if "@" not in d:
                        return None
                    info, hostport = d.rsplit("@", 1)
                    hostport = hostport.split("?", 1)[0].split("/", 1)[0]
                    cipher, user = info.split(":", 1) if ":" in info else ("aes-256-gcm", info)
                    hp = hostport.rsplit(":", 1)
                    host = hp[0].strip("[]")
                    port = int(hp[1]) if len(hp) > 1 else 0
                if not host or not (1 <= port <= 65535) or not user:
                    return None
                return {
                    "proto": proto, "host": host, "port": port, "user": user,
                    "cipher": cipher, "name": name, "raw": link,
                    "net": "tcp", "security": "none",
                    "sni": "", "ws_host": host, "ws_path": "/",
                }
            except Exception:
                return None
        return None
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


# ---------------- Async Real Protocol & E2E Proxy Tester ----------------

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


def _build_trojan_payload(password, target_host="cp.cloudflare.com", target_port=80):
    pw_hash = hashlib.sha224(password.encode("utf-8")).hexdigest().encode("ascii")
    h_bytes = target_host.encode("ascii")
    http_req = (
        f"GET /generate_204 HTTP/1.1\r\n"
        f"Host: {target_host}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    return (
        pw_hash
        + b"\r\n\x01\x03"
        + bytes([len(h_bytes)])
        + h_bytes
        + struct.pack("!H", target_port)
        + b"\r\n"
        + http_req
    )


def _build_vless_payload(uuid_str, target_host="cp.cloudflare.com", target_port=80):
    hex_str = uuid_str.replace("-", "")
    if len(hex_str) != 32:
        return None
    try:
        uuid_bytes = bytes.fromhex(hex_str)
    except ValueError:
        return None
    h_bytes = target_host.encode("ascii")
    http_req = (
        f"GET /generate_204 HTTP/1.1\r\n"
        f"Host: {target_host}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    return (
        b"\x00"
        + uuid_bytes
        + b"\x00\x01"
        + struct.pack("!H", target_port)
        + b"\x02"
        + bytes([len(h_bytes)])
        + h_bytes
        + http_req
    )


def _build_ws_frame(payload):
    mask = os.urandom(4)
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    n = len(payload)
    if n < 126:
        header = bytes([0x82, 0x80 | n])
    elif n < 65536:
        header = bytes([0x82, 0x80 | 126]) + struct.pack("!H", n)
    else:
        return None
    return header + mask + masked


async def _open_conn(host, port, use_tls, sni, timeout):
    if use_tls:
        server_hostname = sni if (sni and not is_ip(sni)) else ("" if is_ip(host) else host)
        return await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=SSL_CTX, server_hostname=server_hostname or None),
            timeout=timeout,
        )
    return await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)


async def verify_node(node, sem, timeout=4.5):
    """Returns (ok: bool, latency_ms: int, mode: str)."""
    proto = node["proto"]
    host = node["host"]
    port = node["port"]
    net = node.get("net", "tcp")
    sec = node.get("security", "none")
    use_tls = sec == "tls"
    sni = node.get("sni", "")

    # Skip protocols/transports we can't verify reliably (e.g. reality/grpc/udp-only)
    if sec == "reality" or net not in ("tcp", "ws"):
        return (False, 9999, "skip")

    async with sem:
        t0 = time.monotonic()
        writer = None
        try:
            # 1) Trojan / VLESS: Full end-to-end proxy test to cp.cloudflare.com/generate_204
            if proto in ("trojan", "vless"):
                payload = (
                    _build_trojan_payload(node["user"])
                    if proto == "trojan"
                    else _build_vless_payload(node["user"])
                )
                if not payload:
                    return (False, 9999, "bad_user")

                reader, writer = await _open_conn(host, port, use_tls, sni, timeout)

                if net == "ws":
                    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
                    ws_host = node.get("ws_host") or sni or host
                    ws_path = node.get("ws_path") or "/"
                    req = (
                        f"GET {ws_path} HTTP/1.1\r\n"
                        f"Host: {ws_host}\r\n"
                        f"Upgrade: websocket\r\n"
                        f"Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {ws_key}\r\n"
                        f"Sec-WebSocket-Version: 13\r\n\r\n"
                    ).encode("ascii", errors="ignore")
                    writer.write(req)
                    await writer.drain()
                    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
                    if not head.startswith(b"HTTP/1.1 101"):
                        return (False, 9999, "ws_reject")
                    frame = _build_ws_frame(payload)
                    writer.write(frame)
                    await writer.drain()
                else:
                    writer.write(payload)
                    await writer.drain()

                # Read multiple chunks/frames (VLESS often sends 2-byte header in frame 1 and HTTP 204 in frame 2)
                buf = b""
                deadline = time.monotonic() + timeout
                while len(buf) < 2048:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    chunk = await asyncio.wait_for(reader.read(512), timeout=rem)
                    if not chunk:
                        break
                    buf += chunk
                    if (
                        b"HTTP/1.1 204" in buf
                        or b"HTTP/1.0 204" in buf
                        or b"HTTP/1.1 200" in buf
                        or b"HTTP/1.1 301" in buf
                        or b"HTTP/1.1 302" in buf
                    ):
                        ms = int((time.monotonic() - t0) * 1000)
                        return (True, ms, "e2e")
                return (False, 9999, "no_204")

            # 2) VMess WS/TLS: Verify TLS + WebSocket 101 Upgrade
            if proto == "vmess" and net == "ws":
                reader, writer = await _open_conn(host, port, use_tls, sni, timeout)
                ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
                ws_host = node.get("ws_host") or sni or host
                ws_path = node.get("ws_path") or "/"
                req = (
                    f"GET {ws_path} HTTP/1.1\r\n"
                    f"Host: {ws_host}\r\n"
                    f"Upgrade: websocket\r\n"
                    f"Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {ws_key}\r\n"
                    f"Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii", errors="ignore")
                writer.write(req)
                await writer.drain()
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
                if head.startswith(b"HTTP/1.1 101"):
                    ms = int((time.monotonic() - t0) * 1000)
                    return (True, ms, "ws_101")
                return (False, 9999, "ws_reject")

            return (False, 9999, "unsupported")
        except Exception:
            return (False, 9999, "err")
        finally:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass


async def run_verification(nodes, concurrency=80, timeout=4.5):
    sem = asyncio.Semaphore(concurrency)
    tasks = [verify_node(n, sem, timeout=timeout) for n in nodes]
    return await asyncio.gather(*tasks)


# ---------------- Subscription Generators (Fixed TLS + WS) ----------------

def clash_proxy(node, new_name):
    proto, host, port = node["proto"], node["host"], node["port"]
    net = node.get("net", "tcp")
    sec = node.get("security", "none")
    sni = node.get("sni", "")
    ws_host = node.get("ws_host") or sni or host
    ws_path = node.get("ws_path") or "/"

    if proto == "vmess":
        j = node.get("vmess", {})
        d = {
            "name": new_name, "type": "vmess", "server": host, "port": port,
            "uuid": j.get("id", ""), "alterId": int(j.get("aid") or 0),
            "cipher": j.get("scy") or "auto", "tls": sec == "tls",
            "skip-cert-verify": True,
        }
        if sni:
            d["servername"] = sni
        if net == "ws":
            d["network"] = "ws"
            d["ws-opts"] = {"path": ws_path, "headers": {"Host": ws_host}}
        return d

    if proto == "vless":
        q = node.get("query", {})
        d = {
            "name": new_name, "type": "vless", "server": host, "port": port,
            "uuid": node["user"], "tls": sec in ("tls", "reality"),
            "skip-cert-verify": True,
        }
        if sni:
            d["servername"] = sni
        if q.get("flow"):
            d["flow"] = q["flow"][0]
        if net == "ws":
            d["network"] = "ws"
            d["ws-opts"] = {"path": ws_path, "headers": {"Host": ws_host}}
        return d

    if proto == "trojan":
        d = {
            "name": new_name, "type": "trojan", "server": host, "port": port,
            "password": node["user"], "sni": sni or host,
            "skip-cert-verify": True,
        }
        if net == "ws":
            d["network"] = "ws"
            d["ws-opts"] = {"path": ws_path, "headers": {"Host": ws_host}}
        return d

    if proto == "ss":
        return {
            "name": new_name, "type": "ss", "server": host, "port": port,
            "cipher": node.get("cipher", "aes-256-gcm"),
            "password": node["user"], "udp": True,
        }
    return None


def singbox_outbound(node, new_name):
    proto, host, port = node["proto"], node["host"], node["port"]
    net = node.get("net", "tcp")
    sec = node.get("security", "none")
    sni = node.get("sni", "")
    ws_host = node.get("ws_host") or sni or host
    ws_path = node.get("ws_path") or "/"

    base = {"tag": new_name, "server": host, "server_port": port}
    if proto == "vmess":
        j = node.get("vmess", {})
        o = {
            **base, "type": "vmess", "uuid": j.get("id", ""),
            "security": j.get("scy") or "auto", "alter_id": int(j.get("aid") or 0),
        }
    elif proto == "vless":
        q = node.get("query", {})
        o = {**base, "type": "vless", "uuid": node["user"]}
        if q.get("flow") and q["flow"][0]:
            o["flow"] = q["flow"][0]
    elif proto == "trojan":
        o = {**base, "type": "trojan", "password": node["user"]}
    elif proto == "ss":
        return {
            **base, "type": "shadowsocks",
            "method": node.get("cipher", "aes-256-gcm"),
            "password": node["user"],
        }
    else:
        return None

    if sec == "tls":
        tls_obj = {"enabled": True, "insecure": True}
        if sni:
            tls_obj["server_name"] = sni
        o["tls"] = tls_obj

    if net == "ws":
        o["transport"] = {
            "type": "ws",
            "path": ws_path,
            "headers": {"Host": ws_host},
        }
    return o


def main():
    os.makedirs(DIST, exist_ok=True)
    os.makedirs(DOCS, exist_ok=True)
    sources_stat = []
    seen = set()
    domain_user_count = Counter()
    nodes = []

    for url in SOURCES:
        try:
            text = fetch(url)
            links = extract_links(text)
            kept = 0
            for link in links:
                parsed = parse_link(link)
                if not parsed or not parsed["host"] or not parsed["port"]:
                    continue
                key = (parsed["proto"], parsed["host"], parsed["port"], parsed["user"])
                if key in seen:
                    continue
                # Anti-spam: cap max 3 IPs per identical (proto, sni/ws_host, user) backend
                backend_key = (parsed["proto"], (parsed.get("sni") or parsed.get("ws_host") or parsed["host"]).lower(), parsed["user"])
                if domain_user_count[backend_key] >= 3:
                    continue
                seen.add(key)
                domain_user_count[backend_key] += 1
                parsed["country"] = country_of(parsed["name"])
                nodes.append(parsed)
                kept += 1
            sources_stat.append({"url": url, "fetched": True, "count": kept})
            print(f"OK {url} -> {kept} new")
        except Exception as e:
            sources_stat.append({"url": url, "fetched": False, "count": 0, "error": str(e)[:120]})
            print(f"FAIL {url}: {e}")

    # --- Phase 1 wild hunt: Telegram web preview (no API key) ---
    for label, text in fetch_telegram_channels():
        if not text:
            sources_stat.append({"url": label, "fetched": False, "count": 0})
            continue
        links = extract_links(text)
        kept = 0
        for link in links:
            parsed = parse_link(link)
            if not parsed or not parsed["host"] or not parsed["port"]:
                continue
            key = (parsed["proto"], parsed["host"], parsed["port"], parsed["user"])
            if key in seen:
                continue
            backend_key = (parsed["proto"], (parsed.get("sni") or parsed.get("ws_host") or parsed["host"]).lower(), parsed["user"])
            if domain_user_count[backend_key] >= 3:
                continue
            seen.add(key)
            domain_user_count[backend_key] += 1
            parsed["country"] = country_of(parsed["name"])
            nodes.append(parsed)
            kept += 1
        sources_stat.append({"url": label, "fetched": True, "count": kept})
        print(f"OK {label} -> {kept} new (raw links in page: {len(links)})")

    # Freshest first: Telegram nodes were appended last, move them to the
    # front so they are inside the 3500-candidate test cap (source order only,
    # liveness test itself unchanged).
    _tg_start = len(nodes) - sum(s["count"] for s in sources_stat if str(s["url"]).startswith("telegram"))
    if _tg_start < len(nodes):
        nodes = nodes[_tg_start:] + nodes[:_tg_start]

    print(f"deduped total (after anti-spam): {len(nodes)}")

    tested = True
    reason = ""
    passed = 0
    alive = nodes

    if nodes:
        # Prioritize directly E2E-testable nodes (Trojan/VLESS tcp/ws, VMess ws) before capping pool
        def _testable_priority(n):
            p, net, sec = n["proto"], n.get("net", "tcp"), n.get("security", "none")
            if p in ("trojan", "vless") and sec != "reality" and net in ("tcp", "ws"):
                return 0
            if p == "vmess" and net == "ws":
                return 1
            return 2

        testable_nodes = [n for n in nodes if _testable_priority(n) < 2]
        candidates = testable_nodes[:3500]
        results = asyncio.run(run_verification(candidates, concurrency=100, timeout=4.5))
        verified = []
        mode_counts = Counter()
        for n, (ok, ms, mode) in zip(candidates, results):
            mode_counts[mode] += 1
            if ok:
                n["latency_ms"] = ms
                n["verify_mode"] = mode
                verified.append(n)

        passed = len(verified)
        print(f"real E2E verify: {passed}/{len(candidates)} | breakdown={dict(mode_counts)}")
        if passed == 0:
            tested = False
            reason = "env_blocked"
            alive = candidates[:500]
            print("0 nodes passed -> env egress blocked, keeping fallback nodes, tested=false")
        else:
            # Prefer real E2E 204-verified nodes first, then WS-101, sorted by fastest latency
            verified.sort(key=lambda x: (0 if x.get("verify_mode") == "e2e" else 1, x.get("latency_ms", 9999)))
            alive = verified

    capped = alive[:500]

    counters = Counter()
    for n in capped:
        counters[(n["country"], n["proto"])] += 1
        ms_tag = f"-{n['latency_ms']}ms" if "latency_ms" in n else ""
        n["display"] = f"{n['country']}-{n['proto']}-{counters[(n['country'], n['proto'])]:03d}{ms_tag}"

    # sub.txt / sub_base64.txt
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
            {"name": "自动选择", "type": "url-test", "proxies": names or ["DIRECT"],
             "url": "http://www.gstatic.com/generate_204", "interval": 300},
            {"name": "手动选择", "type": "select", "proxies": names or ["DIRECT"]},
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
    sb_tags = [o["tag"] for o in outbounds]
    singbox = {
        "outbounds": [
            {"type": "selector", "tag": "PROXY", "outbounds": ["auto"] + sb_tags},
            {"type": "urltest", "tag": "auto", "outbounds": sb_tags or ["direct"], "url": "http://www.gstatic.com/generate_204", "interval": "5m"},
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
        ] + outbounds
    }
    with open(os.path.join(DIST, "singbox.json"), "w", encoding="utf-8") as f:
        json.dump(singbox, f, ensure_ascii=False, indent=2)

    by_country = dict(Counter(n["country"] for n in capped).most_common())
    by_protocol = dict(Counter(n["proto"] for n in capped).most_common())
    e2e_count = sum(1 for n in capped if n.get("verify_mode") == "e2e")
    latencies = [n["latency_ms"] for n in capped if "latency_ms" in n]
    avg_latency = int(sum(latencies) / len(latencies)) if latencies else 0

    stats = {
        "updated_at": beijing_now().strftime("%Y-%m-%d %H:%M:%S"),
        "updated_at_tz": "Asia/Shanghai",
        "total": len(capped),
        "total_deduped": len(nodes),
        "tested": tested,
        "verify_mode": "e2e_proxy",
        "e2e_verified": e2e_count,
        "avg_latency_ms": avg_latency,
        "reason": reason,
        "tcp_passed": passed,
        "tcp_total": len(candidates) if nodes else 0,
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
