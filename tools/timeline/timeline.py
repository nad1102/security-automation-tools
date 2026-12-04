#!/usr/bin/env python3
"""Timeline a CSV of events: trigger context, span, and gaps >= --gap."""
import argparse
import csv
import datetime as dt
import sys


def parse_ts(s):
    s = s.strip().replace("Z", "+00:00")
    return dt.datetime.fromisoformat(s).astimezone(dt.timezone.utc)


def load(path):
    events = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            raw = row.get("@timestamp") or row.get("TimeGenerated")
            if not raw:
                continue
            try:
                row["_ts"] = parse_ts(raw)
            except ValueError:
                continue
            events.append(row)
    events.sort(key=lambda r: r["_ts"])
    return events


def row_text(e):
    return "{ts} | id={eid} | user={u} | ip={ip} | img={img}".format(
        ts=e["_ts"].isoformat(),
        eid=e.get("winlog.event_id") or e.get("event.code") or "",
        u=e.get("winlog.event_data.TargetUserName") or e.get("user.name") or "",
        ip=e.get("winlog.event_data.IpAddress") or e.get("source.ip") or "",
        img=e.get("winlog.event_data.Image") or "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--gap", type=int, default=60)
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--rule", default="")
    ap.add_argument("--alertid", default="")
    args = ap.parse_args()
    ev = load(args.csv)
    if not ev:
        sys.exit("no events")
    trigger = ev[0]
    if args.rule in ("R1", "R3"):
        for e in ev:
            if (e.get("event.code") or e.get("winlog.event_id")) == "4625":
                trigger = e
                break
    idx = ev.index(trigger)
    lines = [f"alert: {args.alertid} ({args.rule})",
             f"trigger: {row_text(trigger)}",
             "3 events before:"]
    lines += ["  - " + row_text(e) for e in ev[max(0, idx - 3):idx]]
    lines += ["2 events after:"]
    lines += ["  - " + row_text(e) for e in ev[idx + 1:idx + 3]]
    lines.append(f"ket luan: {len(ev)} event trong cua so")
    if args.stats:
        span = (ev[-1]["_ts"] - ev[0]["_ts"]).total_seconds()
        lines.append(f"stats: events={len(ev)} first={ev[0]['_ts'].isoformat()} "
                     f"last={ev[-1]['_ts'].isoformat()} span={span}s gap={args.gap}s")
        gaps = []
        for a, b in zip(ev, ev[1:]):
            delta = (b["_ts"] - a["_ts"]).total_seconds()
            if delta >= args.gap:
                gaps.append(f"GAP delta={delta}s between {a['_ts'].isoformat()} "
                            f"and {b['_ts'].isoformat()}")
        lines.append(f"gaps >= {args.gap}s: {len(gaps)}")
        lines += gaps[:10] if gaps else [f"GAP none (all deltas < {args.gap}s)"]
    text = "\n".join(lines)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
