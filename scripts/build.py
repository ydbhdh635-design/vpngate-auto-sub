#!/usr/bin/env python3
"""Fetch VPNGate public OpenVPN relays and build a Mihomo (Clash Meta) subscription.

Sources (in order):
  1. Official VPNGate CSV API
  2. Public hourly mirror of the same CSV (fallback)

Output:
  vpngate.yaml           full Mihomo profile (import this as a subscription)
  vpngate-provider.yaml  proxies-only file (for proxy-providers)

Only TCP/tun nodes with a Mihomo-supported cipher are kept, and each candidate
must accept a TCP connection from the machine running this script. That proves
the relay is up; it does not prove reachability from any particular network.
If too few nodes survive, the script exits non-zero and leaves the previous
files untouched, so a bad fetch never replaces a working subscription.
"""
import base64
import concurrent.futures
import json
import re
import socket
import sys
import urllib.request

SOURCES = [
    "https://www.vpngate.net/api/iphone/",
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
]
SUPPORTED_CIPHER = {
    "AES-128-GCM", "AES-256-GCM", "AES-128-CBC", "AES-256-CBC", "CHACHA20-POLY1305",
}
# country -> max nodes kept
PREF = {"JP": 10, "KR": 5, "US": 3, "TW": 2, "HK": 2, "SG": 2, "TH": 2, "VN": 2, "MY": 1}
MAX_NODES = 24
MIN_NODES = 5


def fetch():
    errors = []
    for url in SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read().decode("utf-8", "ignore")
            if len(data) > 10000 and "OpenVPN_ConfigData_Base64" in data:
                print(f"source ok: {url} ({len(data)} bytes)")
                return data
            errors.append(f"{url}: unexpected body ({len(data)} bytes)")
        except Exception as exc:  # noqa: BLE001 - report and try the mirror
            errors.append(f"{url}: {exc}")
    raise SystemExit("all sources failed: " + "; ".join(errors))


def parse(data):
    servers = []
    for line in data.splitlines():
        if not line or line[0] in "*#":
            continue
        rest, _, b64 = line.rpartition(",")
        parts = rest.split(",", 12)
        if len(parts) < 13:
            continue
        host, ip, score, ping, speed, country, cc, sess = parts[:8]
        try:
            score, ping, speed, sess = int(score), int(ping), int(speed), int(sess)
            ovpn = base64.b64decode(b64).decode("utf-8", "ignore")
        except Exception:  # noqa: BLE001
            continue

        def field(name):
            m = re.search(rf"^{name}\s+(.+)$", ovpn, re.M)
            return m.group(1).strip() if m else None

        def block(tag):
            m = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", ovpn, re.S)
            return m.group(1).strip() if m else None

        remote = (field("remote") or "").split()
        if len(remote) < 2:
            continue
        proto = "tcp" if "tcp" in (field("proto") or "udp").lower() else "udp"
        servers.append({
            "host": host, "ip": ip, "score": score, "ping": ping, "speed": speed,
            "country": country, "cc": cc, "sess": sess,
            "rhost": remote[0], "rport": int(remote[1]), "proto": proto,
            "cipher": (field("cipher") or "").split(":")[0].upper(),
            "auth": (field("auth") or "SHA1").upper(),
            "dev": (field("dev") or "tun").lower(),
            "ca": block("ca"), "cert": block("cert"), "key": block("key"),
            "tls_auth": block("tls-auth"), "tls_crypt": block("tls-crypt"),
            "comp": bool(re.search(r"^(comp-lzo|compress)\b", ovpn, re.M)),
        })
    return servers


def tcp_ok(server):
    try:
        with socket.create_connection((server["rhost"], server["rport"]), timeout=4):
            return True
    except Exception:  # noqa: BLE001
        return False


def select(servers):
    cand = [s for s in servers
            if s["proto"] == "tcp" and s["dev"] == "tun"
            and s["cipher"] in SUPPORTED_CIPHER
            and s["ca"] and s["cert"] and s["key"]
            and s["ping"] > 0 and s["speed"] >= 5_000_000]
    cand.sort(key=lambda s: s["score"], reverse=True)
    cand = cand[:140]
    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as pool:
        for server, ok in zip(cand, pool.map(tcp_ok, cand)):
            server["tcp_ok"] = ok
    alive = [s for s in cand if s["tcp_ok"]]
    print(f"candidates {len(cand)}, tcp reachable {len(alive)}")

    selected = []
    for cc, limit in PREF.items():
        selected += [s for s in alive if s["cc"] == cc][:limit]
    if len(selected) < MAX_NODES:
        rest = [s for s in alive if s not in selected]
        selected += rest[:MAX_NODES - len(selected)]
    return selected[:MAX_NODES]


def block_yaml(key, text, indent):
    lines = [f"{indent}{key}: |"]
    lines += [indent + "  " + ln.rstrip() for ln in text.strip().splitlines()]
    return lines


def proxies_yaml(selected):
    out, names, counters = [], [], {}
    for s in selected:
        counters[s["cc"]] = counters.get(s["cc"], 0) + 1
        name = f"{s['cc']}-{counters[s['cc']]:02d} {s['host']}"
        names.append(name)
        out.append(f"  - name: {json.dumps(name)}")
        out.append("    type: openvpn")
        out.append(f"    server: {s['rhost']}")
        out.append(f"    port: {s['rport']}")
        out.append(f"    proto: {s['proto']}")
        out.append("    dev: tun")
        out.append(f"    cipher: {s['cipher']}")
        out.append(f"    auth: {s['auth']}")
        if s["comp"]:
            out.append("    comp-lzo: true")
        out += block_yaml("ca", s["ca"], "    ")
        out += block_yaml("cert", s["cert"], "    ")
        out += block_yaml("key", s["key"], "    ")
        if s["tls_crypt"]:
            out += block_yaml("tls-crypt", s["tls_crypt"], "    ")
        elif s["tls_auth"]:
            out += block_yaml("tls-auth", s["tls_auth"], "    ")
        out.append("    udp: true")
    return out, names


def main():
    selected = select(parse(fetch()))
    for s in selected:
        print(s["cc"], s["host"], s["rhost"], s["rport"], s["proto"],
              "ping", s["ping"], "speedMbps", round(s["speed"] / 1e6), "sess", s["sess"])
    if len(selected) < MIN_NODES:
        print(f"only {len(selected)} usable nodes, keeping previous files", file=sys.stderr)
        return 1

    proxy_lines, names = proxies_yaml(selected)
    provider = ["# VPNGate public OpenVPN relays, auto-generated. Do not edit by hand.",
                "proxies:"] + proxy_lines + [""]

    full = [
        "# VPNGate public OpenVPN relays, auto-generated. Do not edit by hand.",
        "# Volunteer relays: crowded, unstable, not for sensitive accounts.",
        "mixed-port: 7890", "allow-lan: false", "mode: rule", "log-level: info",
        "ipv6: false", "unified-delay: true", "tcp-concurrent: true", "",
        "dns:", "  enable: true", "  ipv6: false", "  enhanced-mode: fake-ip",
        "  fake-ip-range: 198.18.0.1/16",
        "  default-nameserver: [223.5.5.5, 119.29.29.29]",
        "  nameserver: [https://dns.alidns.com/dns-query, https://doh.pub/dns-query]", "",
        "proxies:",
    ] + proxy_lines + [
        "", "proxy-groups:",
        "  - name: VPNGate", "    type: select", "    proxies:",
    ] + [f"      - {json.dumps(n)}" for n in names] + [
        "  - name: VPNGate-Auto", "    type: url-test",
        "    url: https://www.gstatic.com/generate_204",
        "    interval: 600", "    tolerance: 100", "    lazy: true", "    proxies:",
    ] + [f"      - {json.dumps(n)}" for n in names] + [
        "", "rules:", "  - MATCH,VPNGate", "",
    ]

    with open("vpngate.yaml", "w", encoding="utf-8") as fh:
        fh.write("\n".join(full))
    with open("vpngate-provider.yaml", "w", encoding="utf-8") as fh:
        fh.write("\n".join(provider))
    print(f"wrote vpngate.yaml / vpngate-provider.yaml with {len(selected)} nodes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
