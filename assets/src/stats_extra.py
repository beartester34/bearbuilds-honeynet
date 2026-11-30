#!/usr/bin/env python3
"""Read-only counts for the README charts.
Run from the folder holding the downloaded data:  python3 stats_extra.py <data_dir> <out_dir>
(<data_dir> has data/events/*.jsonl.gz and ai-traps/<trap>/requests.jsonl.gz)
Outputs: per-trap per-day counts (from ai-traps/<trap>/requests.jsonl.gz),
hour-of-week UTC counts over all monthly events, and per-file totals to cross-check
against stats/summary.json. Saves one JSON line per file as it goes; skips done files."""
import gzip, json, os, re, sys
from collections import Counter
from datetime import datetime
from multiprocessing import Pool

V1 = sys.argv[1] if len(sys.argv) > 1 else "."
OUT = sys.argv[2] if len(sys.argv) > 2 else "."
PARTS = os.path.join(OUT, "stats-extra.parts.jsonl")
TS = re.compile(rb'"timestamp":"(\d{4}-\d\d-\d\dT\d\d)')

def job(args):
    kind, name, path = args
    days, how, n = Counter(), Counter(), 0
    with gzip.open(path, "rb") as f:
        for line in f:
            m = TS.search(line)
            if not m:
                continue
            n += 1
            s = m.group(1).decode()
            d = s[:10]
            if kind == "trap":
                days[d] += 1
            else:
                dt = datetime.strptime(s, "%Y-%m-%dT%H")
                how[f"{dt.weekday()}-{dt.hour}"] += 1
    return {"kind": kind, "name": name, "total": n, "days": dict(days), "how": dict(how)}

def main():
    done = set()
    if os.path.exists(PARTS):
        for l in open(PARTS):
            r = json.loads(l); done.add((r["kind"], r["name"]))
    jobs = []
    for t in sorted(os.listdir(f"{V1}/ai-traps")):
        jobs.append(("trap", t, f"{V1}/ai-traps/{t}/requests.jsonl.gz"))
    for m in sorted(os.listdir(f"{V1}/data/events")):
        jobs.append(("month", m.split(".")[0], f"{V1}/data/events/{m}"))
    jobs = [j for j in jobs if (j[0], j[1]) not in done]
    with Pool(6) as p, open(PARTS, "a") as out:
        for r in p.imap_unordered(job, jobs):
            out.write(json.dumps(r) + "\n"); out.flush()
            print("done", r["kind"], r["name"], r["total"], flush=True)
    # merge
    parts = [json.loads(l) for l in open(PARTS)]
    trap_days = {r["name"]: r["days"] for r in parts if r["kind"] == "trap"}
    how = Counter()
    for r in parts:
        if r["kind"] == "month":
            how.update(r["how"])
    res = {
        "source": "stats_extra.py over the 24 event files",
        "trap_totals": {r["name"]: r["total"] for r in parts if r["kind"] == "trap"},
        "month_totals": {r["name"]: r["total"] for r in parts if r["kind"] == "month"},
        "trap_events_by_day": trap_days,
        "hour_of_week_utc": dict(how),  # key "weekday-hour", weekday 0=Mon
    }
    json.dump(res, open(os.path.join(OUT, "stats-extra.json"), "w"), indent=1, sort_keys=True)
    print("ALL DONE", flush=True)

if __name__ == "__main__":
    main()
