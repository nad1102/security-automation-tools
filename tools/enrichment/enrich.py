#!/usr/bin/env python3
"""Enrich public IPs via ip-api.com (free, no key). Non-routable/private IPs are filtered locally."""
import argparse
import csv
import io
import ipaddress
import json
import urllib.request

FIELDS = "status,message,country,isp,proxy,hosting,query"
BATCH_SIZE = 100
TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def classify(ip):
    """Return a non-empty reason when an IP must not be queried externally."""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return "invalid IP - skipped"
    if addr.is_loopback:
        return "loopback - no geolocation"
    if addr.is_link_local:
        return "link-local - no geolocation"
    for net in TEST_NETS:
        if addr in net:
            return "RFC5737 TEST-NET - geo not meaningful"
    if addr.is_private:
        return "private IP - no geolocation"
    if addr.is_reserved or addr.is_multicast or addr.is_unspecified or not addr.is_global:
        return "reserved/non-global IP - no geolocation"
    return ""


def _post_batch(batch):
    """Send up to 100 public IPs to ip-api.com/batch and return decoded JSON list."""
    payload = json.dumps([{"query": ip} for ip in batch]).encode("utf-8")
    req = urllib.request.Request(
        f"http://ip-api.com/batch?fields={FIELDS}",
        data=payload,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def chunked(items, size=BATCH_SIZE):
    """Yield successive slices of at most `size` items."""
    for idx in range(0, len(items), size):
        yield items[idx:idx + size]


def enrich(ips, requester=None):
    """Enrich unique IPs, filtering private/reserved ranges before any HTTP call."""
    unique_ips = list(dict.fromkeys(ip.strip() for ip in ips if ip and ip.strip()))
    notes = {ip: classify(ip) for ip in unique_ips}
    public_ips = [ip for ip in unique_ips if not notes[ip]]

    remote_by_ip = {}
    if public_ips:
        req_fn = requester or _post_batch
        for batch in chunked(public_ips, BATCH_SIZE):
            for row in req_fn(batch):
                query = row.get("query")
                if query:
                    remote_by_ip[query] = row

    results = []
    for ip in unique_ips:
        note = notes[ip]
        if note:
            results.append(
                {
                    "query": ip,
                    "country": "",
                    "isp": "",
                    "proxy": "",
                    "hosting": "",
                    "status": "skipped",
                    "note": note,
                }
            )
            continue
        r = remote_by_ip.get(ip, {})
        ok = r.get("status") == "success"
        results.append(
            {
                "query": r.get("query", ip),
                "country": r.get("country", "") if ok else "",
                "isp": r.get("isp", "") if ok else r.get("message", ""),
                "proxy": r.get("proxy", "") if ok else "",
                "hosting": r.get("hosting", "") if ok else "",
                "status": "ok" if ok else "fail",
                "note": "",
            }
        )
    return results


def format_output(rows, fmt="md"):
    """Format enrichment rows as Markdown table or RFC-4180 quoted CSV."""
    if fmt == "md":
        lines = [
            f"# Enrichment - {len(rows)} IPs",
            "",
            "| ip | country | isp | proxy | hosting | status | note |",
            "|---|---|---|---|---|---|---|",
        ]
        for r in rows:
            cells = [
                str(r.get("query", "")).replace("|", "\\|"),
                str(r.get("country", "")).replace("|", "\\|"),
                str(r.get("isp", "")).replace("|", "\\|"),
                str(r.get("proxy", "")).replace("|", "\\|"),
                str(r.get("hosting", "")).replace("|", "\\|"),
                str(r.get("status", "")).replace("|", "\\|"),
                str(r.get("note", "")).replace("|", "\\|"),
            ]
            lines.append("| " + " | ".join(cells) + " |")
        return "\n".join(lines)

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["ip", "country", "isp", "proxy", "hosting", "status", "note"])
    for r in rows:
        writer.writerow(
            [
                r.get("query", ""),
                r.get("country", ""),
                r.get("isp", ""),
                r.get("proxy", ""),
                r.get("hosting", ""),
                r.get("status", ""),
                r.get("note", ""),
            ]
        )
    return buf.getvalue().rstrip("\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ips", nargs="+")
    ap.add_argument("--format", default="md", choices=["md", "csv"])
    ap.add_argument("--out")
    args = ap.parse_args()
    rows = enrich(args.ips)
    output = format_output(rows, fmt=args.format)
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(output + "\n")
    print(output)


if __name__ == "__main__":
    main()
