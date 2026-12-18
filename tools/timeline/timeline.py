#!/usr/bin/env python3
"""Timeline a CSV of events: rule-aware trigger context, span, and gaps >= --gap."""
import argparse
import csv
import datetime as dt
import re
import sys

PS_INDICATOR_RE = re.compile(
    r"(iex|invoke-expression|downloadstring|frombase64string|amsiinitfailed|"
    r"net\.webclient|bitstransfer|invoke-webrequest)",
    re.IGNORECASE,
)
OFFICE_PARENTS = (
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
)
R6B_INDICATORS = (
    "powershell",
    "cmd.exe",
    "mshta",
    "wscript",
    "cscript",
    "\\appdata\\",
    "\\temp\\",
    "\\users\\public\\",
)

RULE_NOTES = {
    "R1": "Brute-force threshold (4625): verify source IP, target accounts, and any subsequent 4624 logon.",
    "R1B": "Password spray threshold (4625): verify distinct target usernames from the same source IP.",
    "R2": "PowerShell ScriptBlock burst (4104): inspect ScriptBlockText across blocks for download or execution cradles.",
    "R2A": "PowerShell cradle or AMSI tamper (4104): inspect ScriptBlockText and parent process.",
    "R3": "Brute-force followed by success (4625 -> 4624 LogonType 3/10): confirm logon outcome and post-logon actions.",
    "R4": "Anomalous cloud sign-in: verify user, source IP, ISP, and country against expected baseline.",
    "R5": "Office child process: inspect parent-child execution chain and command line.",
    "R6": "Scheduled task created via schtasks (EID 1/4688): inspect command line, trigger, and run-as account.",
    "R6B": "Scheduled task registered (Security 4698): inspect TaskContent XML for script hosts or staging paths.",
    "R7": "LSASS process access (Sysmon EID 10): inspect SourceImage, GrantedAccess mask, and CallTrace.",
}


def parse_ts(s):
    """Parse an ISO-8601 timestamp into UTC datetime."""
    s = s.strip().replace("Z", "+00:00")
    return dt.datetime.fromisoformat(s).astimezone(dt.timezone.utc)


def load(path):
    """Load and chronologically sort CSV events with valid timestamps."""
    events = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            raw = row.get("@timestamp") or row.get("TimeGenerated") or row.get("TimeCreated")
            if not raw:
                continue
            try:
                row["_ts"] = parse_ts(raw)
            except ValueError:
                continue
            events.append(row)
    events.sort(key=lambda r: r["_ts"])
    return events


def event_id(row):
    """Return normalized Windows/Sysmon event ID string."""
    return str(row.get("winlog.event_id") or row.get("event.code") or "").strip()


def find_trigger(events, rule):
    """Select the most representative trigger event for the given detection rule."""
    if not events:
        return None
    r = (rule or "").strip().upper()
    if r in ("R1", "R1B", "R3"):
        for e in events:
            if event_id(e) == "4625":
                return e
    elif r in ("R2", "R2A"):
        fallback = None
        for e in events:
            if event_id(e) == "4104":
                if fallback is None:
                    fallback = e
                if PS_INDICATOR_RE.search(e.get("message") or ""):
                    return e
        if fallback is not None:
            return fallback
    elif r == "R4":
        for e in events:
            if e.get("UserPrincipalName") or e.get("ResultType") or e.get("Location.countryOrRegion"):
                return e
    elif r == "R5":
        for e in events:
            if event_id(e) in ("1", "4688"):
                parent = (e.get("winlog.event_data.ParentImage") or "").lower()
                if any(p in parent for p in OFFICE_PARENTS):
                    return e
    elif r == "R6":
        for e in events:
            if event_id(e) in ("1", "4688"):
                blob = ((e.get("winlog.event_data.Image") or "") + " " + (e.get("message") or "")).lower()
                if "schtasks" in blob:
                    return e
    elif r == "R6B":
        fallback = None
        for e in events:
            if event_id(e) == "4698":
                if fallback is None:
                    fallback = e
                msg = (e.get("message") or "").lower()
                if any(k in msg for k in R6B_INDICATORS):
                    return e
        if fallback is not None:
            return fallback
    elif r == "R7":
        fallback = None
        for e in events:
            if event_id(e) == "10":
                if fallback is None:
                    fallback = e
                target = ((e.get("winlog.event_data.TargetImage") or "") + " " + (e.get("message") or "")).lower()
                if "lsass.exe" in target:
                    return e
        if fallback is not None:
            return fallback
    return events[0]


def row_text(e):
    """Format a single event row for timeline output."""
    return "{ts} | id={eid} | user={u} | ip={ip} | img={img}".format(
        ts=e["_ts"].isoformat(),
        eid=event_id(e),
        u=e.get("winlog.event_data.TargetUserName") or e.get("user.name") or e.get("UserPrincipalName") or "",
        ip=e.get("winlog.event_data.IpAddress") or e.get("source.ip") or "",
        img=e.get("winlog.event_data.Image") or e.get("winlog.event_data.SourceImage") or "",
    )


def build_timeline(events, rule="", alert_id="", gap=60, stats=False):
    """Build the full English timeline and gap analysis text."""
    trigger = find_trigger(events, rule)
    idx = events.index(trigger)
    before = events[max(0, idx - 3):idx]
    after = events[idx + 1:idx + 3]

    rule_label = rule.strip() if rule and rule.strip() else "unspecified"
    alert_label = alert_id.strip() if alert_id and alert_id.strip() else "none"
    note = RULE_NOTES.get(
        rule_label.upper(),
        "Review trigger event and surrounding telemetry for confirmation.",
    )

    lines = [
        f"alert: {alert_label} ({rule_label})",
        f"trigger: {row_text(trigger)}",
        "3 events before:",
    ]
    lines += ["  - " + row_text(e) for e in before] if before else ["  - (none)"]
    lines += ["2 events after:"]
    lines += ["  - " + row_text(e) for e in after] if after else ["  - (none)"]
    lines.append(
        f"summary: {len(events)} events in window; trigger at index {idx} "
        f"({len(before)} before, {len(after)} after shown)"
    )
    lines.append(f"triage note: {note}")

    if stats:
        span = round((events[-1]["_ts"] - events[0]["_ts"]).total_seconds(), 3)
        lines.append(
            f"stats: events={len(events)} first={events[0]['_ts'].isoformat()} "
            f"last={events[-1]['_ts'].isoformat()} span={span}s gap={gap}s"
        )
        gaps = []
        for a, b in zip(events, events[1:]):
            delta = round((b["_ts"] - a["_ts"]).total_seconds(), 3)
            if delta >= gap:
                gaps.append(
                    f"GAP delta={delta}s between {a['_ts'].isoformat()} "
                    f"and {b['_ts'].isoformat()}"
                )
        lines.append(f"gaps >= {gap}s: {len(gaps)}")
        lines += gaps[:10] if gaps else [f"GAP none (all deltas < {gap}s)"]

    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--gap", type=int, default=60)
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--rule", default="")
    ap.add_argument("--alert-id", "--alertid", dest="alert_id", default="")
    args = ap.parse_args()
    ev = load(args.csv)
    if not ev:
        sys.exit("no events")
    text = build_timeline(ev, rule=args.rule, alert_id=args.alert_id, gap=args.gap, stats=args.stats)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
