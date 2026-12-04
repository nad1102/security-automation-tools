#!/usr/bin/env python3
"""Enrich IPs via ip-api.com (free, no key). Reserved/private ranges are flagged."""
import argparse
import ipaddress
import json
import urllib.request

FIELDS = "status,message,country,isp,proxy,hosting,query"


def classify(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if addr.is_loopback:
        return "loopback - no geolocation"
    for net in (ipaddress.ip_network("203.0.113.0/24"),
                ipaddress.ip_network("198.51.100.0/24"),
                ipaddress.ip_network("192.0.2.0/24")):
        if addr in net:
            return "RFC5737 TEST-NET - geo not meaningful"
    if addr.is_private:
        return "private IP - no geolocation"
    return ""


def enrich(ips):
    payload = json.dumps([{"query": ip} for ip in ips]).encode()
    req = urllib.request.Request(
        f"http://ip-api.com/batch?fields={FIELDS}",
        data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ips", nargs="+")
    ap.add_argument("--format", default="md", choices=["md", "csv"])
    args = ap.parse_args()
    ips = list(dict.fromkeys(args.ips))
    rows = enrich(ips)
    print(f"# Enrichment - {len(rows)} IPs")
    if args.format == "md":
        print("\n| ip | country | isp | proxy | hosting | status | note |")
        print("|---|---|---|---|---|---|---|")
        for r in rows:
            print("| {q} | {c} | {i} | {p} | {h} | {s} | {n} |".format(
                q=r.get("query"), c=r.get("country", ""),
                i=r.get("isp", r.get("message", "")), p=r.get("proxy", ""),
                h=r.get("hosting", ""), s="ok" if r.get("status") == "success" else "fail",
                n=classify(r.get("query", ""))))
    else:
        print("ip,country,isp,proxy,hosting,status,note")
        for r in rows:
            print("{q},{c},{i},{p},{h},{s},{n}".format(
                q=r.get("query"), c=r.get("country", ""),
                i=r.get("isp", r.get("message", "")), p=r.get("proxy", ""),
                h=r.get("hosting", ""), s="ok" if r.get("status") == "success" else "fail",
                n=classify(r.get("query", ""))))


if __name__ == "__main__":
    main()
