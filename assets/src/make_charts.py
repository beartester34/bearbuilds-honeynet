#!/usr/bin/env python3
"""Build README SVGs (light + dark) for Bear Builds Honeynet.
Run from the repo root:  python3 assets/src/make_charts.py
Inputs: stats/summary.json, wordlists/pairs.csv, assets/src/stats-extra.json (from stats_extra.py).
Output: assets/*.svg and assets/src/exposure.md"""
import csv, json, os
from collections import Counter
from datetime import date, timedelta
from xml.sax.saxutils import escape as esc

REPO = os.environ.get("HN_REPO", ".")
OUT = os.environ.get("HN_OUT", os.path.join(REPO, "assets"))
EXTRA = os.environ.get("HN_EXTRA", os.path.join(OUT, "src", "stats-extra.json"))
os.makedirs(os.path.join(OUT, "src"), exist_ok=True)
S = json.load(open(f"{REPO}/stats/summary.json"))
X = json.load(open(EXTRA))

THEMES = {
    "light": dict(fg="#17212B", mute="#57606A", grid="#D8DEE4", bar="#0072B2", mark="#E69F00", box="#F6F8FA", heat=("#FFFFFF", "#0072B2")),
    "dark": dict(fg="#E6EDF3", mute="#8B949E", grid="#30363D", bar="#4AA8E0", mark="#E69F00", box="#161B22", heat=("#0D1117", "#4AA8E0")),
}
FONT = "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;font-variant-numeric:tabular-nums"

def fmt(n): return f"{n:,}"

def svg(w, h, body, title, desc):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" '
            f'aria-labelledby="t d" style="{FONT}"><title id="t">{esc(title)}</title><desc id="d">{esc(desc)}</desc>{body}</svg>')

def text(x, y, s, size=13, fill="#000", anchor="start", weight="normal"):
    return f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" text-anchor="{anchor}" font-weight="{weight}">{esc(s)}</text>'

def nice_max(v):
    for e in range(0, 9):
        for m in (1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8):
            c = m * 10 ** e
            if c >= v: return int(c)
    return v

# ---------- hero: daily requests, 4 emulated services ----------
def hero(t):
    c = THEMES[t]
    traps = [("ollama", "Ollama API"), ("k8s", "Kubernetes API"), ("dockerapi", "Docker Engine API"), ("mcp", "MCP server")]
    start, end = date(2026, 10, 31), date(2026, 11, 28)
    days = [(start + timedelta(i)).isoformat() for i in range((end - start).days + 1)]
    W, H = 920, 470
    pw, ph, top, left, gx, gy = 400, 120, 112, 56, 50, 62
    b = [text(20, 30, "Requests per day to four emulated AI/dev services on one VPS", 18, c["fg"], weight="bold"),
         text(20, 52, "31 Oct – 28 Nov 2026, UTC. First requests were recorded on 31 Oct or 1 Nov 2026. Each panel has its own scale, starting at zero.", 12, c["mute"]),
         text(20, 70, "Requests TO emulated AI tools. The logs do not show whether a person, a script or a model sent them.", 12, c["mute"])]
    for i, (k, name) in enumerate(traps):
        px = left + (i % 2) * (pw + gx); py = top + (i // 2) * (ph + gy)
        dd = X["trap_events_by_day"][k]; vals = [dd.get(d, 0) for d in days]
        ymax = nice_max(max(vals)); total = X["trap_totals"][k]
        assert total == S["ai_trap_events_by_group"][k], k
        b.append(text(px, py - 10, f"{name}", 14, c["fg"], weight="bold"))
        b.append(text(px + pw, py - 10, f"{fmt(total)} requests", 12, c["mute"], "end"))
        for frac in (0, 0.5, 1):
            yy = py + ph - ph * frac
            b.append(f'<line x1="{px}" x2="{px+pw}" y1="{yy:.1f}" y2="{yy:.1f}" stroke="{c["grid"]}" stroke-width="1"/>')
            b.append(text(px - 6, yy + 4, fmt(int(ymax * frac)), 10, c["mute"], "end"))
        bw = pw / len(days)
        first = min(d for d in dd)
        for j, v in enumerate(vals):
            hh = ph * v / ymax
            b.append(f'<rect x="{px + j*bw + 1:.1f}" y="{py + ph - hh:.1f}" width="{bw - 2:.1f}" height="{hh:.1f}" fill="{c["bar"]}"><title>{days[j]}: {fmt(v)}</title></rect>')
        fj = days.index(first)
        mx = px + fj * bw + bw / 2
        b.append(f'<path d="M{mx-5:.1f},{py+ph+12} L{mx+5:.1f},{py+ph+12} L{mx:.1f},{py+ph+4} Z" fill="{c["mark"]}"/>')
        b.append(text(px, py + ph + 26, "31 Oct", 10, c["mute"]))
        b.append(text(px + pw / 2, py + ph + 26, "14 Nov", 10, c["mute"], "middle"))
        b.append(text(px + pw, py + ph + 26, "28 Nov", 10, c["mute"], "end"))
    b.append(f'<path d="M{left},{H-14} L{left+10},{H-14} L{left+5},{H-22} Z" fill="{c["mark"]}"/>')
    b.append(text(left + 16, H - 13, "first request observed by that trap", 11, c["mute"]))
    return svg(W, H, "".join(b), "Requests per day to four emulated AI/dev services, 31 Oct to 28 Nov 2026",
               "Daily bar charts for Ollama, Kubernetes API, Docker Engine API and MCP server traps, 31 Oct to 28 Nov 2026. Independent y-axes from zero.")

# ---------- 7x24 clock ----------
def lerp(a, b, f):
    a = [int(a[i:i+2], 16) for i in (1, 3, 5)]; b = [int(b[i:i+2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x + (y - x) * f):02x}" for x, y in zip(a, b))

def clock(t):
    c = THEMES[t]; h = X["hour_of_week_utc"]
    assert sum(h.values()) == S["attacker_events"]
    W, H = 920, 360; left, top, cw, ch = 70, 92, 34, 28
    vmax = max(h.values())
    hrs = [sum(h.get(f"{w}-{x}", 0) for w in range(7)) for x in range(24)]
    b = [text(20, 30, "Events by UTC hour and weekday, all 372 days", 18, c["fg"], weight="bold"),
         text(20, 52, f"Cells range {fmt(min(h.values()))}–{fmt(vmax)}; colour runs from zero to the busiest cell. Summed across weekdays, each hour gets {fmt(min(hrs))}–{fmt(max(hrs))}.", 12, c["mute"]),
         text(20, 70, "No strong daily rhythm. This does not show anyone's time zone or working hours.", 12, c["mute"])]
    names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    for w in range(7):
        b.append(text(left - 10, top + w * ch + ch / 2 + 4, names[w], 11, c["mute"], "end"))
        for x in range(24):
            v = h.get(f"{w}-{x}", 0)
            b.append(f'<rect x="{left + x*cw}" y="{top + w*ch}" width="{cw-2}" height="{ch-2}" fill="{lerp(*c["heat"], v / vmax)}" stroke="{c["grid"]}" stroke-width="0.5"><title>{names[w]} {x:02d}:00 UTC: {fmt(v)}</title></rect>')
    for x in range(0, 24, 3):
        b.append(text(left + x * cw + cw / 2, top + 7 * ch + 16, f"{x:02d}", 11, c["mute"], "middle"))
    b.append(text(left + 12 * cw, top + 7 * ch + 34, "hour of day (UTC)", 11, c["mute"], "middle"))
    lx, ly = W - 230, H - 26
    for i in range(10):
        b.append(f'<rect x="{lx + i*16}" y="{ly}" width="16" height="10" fill="{lerp(*c["heat"], i/9)}" stroke="{c["grid"]}" stroke-width="0.5"/>')
    b.append(text(lx - 6, ly + 9, "0", 10, c["mute"], "end"))
    b.append(text(lx + 166, ly + 9, fmt(vmax), 10, c["mute"]))
    return svg(W, H, "".join(b), "Events by UTC hour and weekday", "7 by 24 heatmap of all 9,793,688 events by UTC weekday and hour.")

# ---------- top 10 passwords ----------
def passwords(t):
    c = THEMES[t]; cnt = Counter()
    for r in csv.DictReader(open(f"{REPO}/wordlists/pairs.csv")):
        cnt[r["password"]] += int(r["count"])
    assert sum(cnt.values()) == S["login_extraction"]["paired_login_attempts"]
    top = cnt.most_common(10); vmax = nice_max(top[0][1])
    W, H = 920, 420; left, top_y, bh, gap, pw = 170, 86, 24, 6, 640
    b = [text(20, 30, "The ten passwords tried most often", 18, c["fg"], weight="bold"),
         text(20, 52, f"Counted over the {fmt(S['login_extraction']['paired_login_attempts'])} login attempts where both username and password were captured", 12, c["mute"]),
         text(20, 70, f"(of {fmt(S['login_extraction']['login_attempts'])} login events). Axis starts at zero.", 12, c["mute"])]
    for frac in (0, 0.25, 0.5, 0.75, 1):
        xx = left + pw * frac
        b.append(f'<line x1="{xx:.1f}" x2="{xx:.1f}" y1="{top_y-4}" y2="{top_y + 10*(bh+gap)}" stroke="{c["grid"]}"/>')
        b.append(text(xx, top_y + 10 * (bh + gap) + 16, fmt(int(vmax * frac)), 10, c["mute"], "middle"))
    for i, (p, v) in enumerate(top):
        y = top_y + i * (bh + gap); label = p if p else "(empty)"
        b.append(f'<text x="{left-10}" y="{y + bh/2 + 5}" font-size="13" fill="{c["fg"]}" text-anchor="end" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{esc(label)}</text>')
        b.append(f'<rect x="{left}" y="{y}" width="{pw * v / vmax:.1f}" height="{bh}" fill="{c["bar"]}"/>')
        b.append(text(left + pw * v / vmax + 6, y + bh / 2 + 5, fmt(v), 12, c["fg"]))
    return svg(W, H, "".join(b), "Top 10 passwords tried", "Horizontal bars, top 10 passwords by paired login attempts.")

# ---------- architecture ----------
def arch(t):
    c = THEMES[t]; W, H = 920, 300
    def box(x, y, w, h, title, lines):
        o = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{c["box"]}" stroke="{c["grid"]}" stroke-width="1.5"/>',
             text(x + 14, y + 24, title, 14, c["fg"], weight="bold")]
        for i, s in enumerate(lines): o.append(text(x + 14, y + 46 + i * 18, s, 12, c["mute"]))
        return "".join(o)
    def arrow(x1, y, x2):
        return (f'<line x1="{x1}" y1="{y}" x2="{x2-8}" y2="{y}" stroke="{c["mute"]}" stroke-width="2"/>'
                f'<path d="M{x2-10},{y-6} L{x2},{y} L{x2-10},{y+6} Z" fill="{c["mute"]}"/>')
    b = [text(20, 30, "How the data was made", 18, c["fg"], weight="bold"),
         box(20, 60, 190, 200, "Internet", ["Uninvited traffic", "to one public IP", "", "Scanners, bots,", "compromised hosts,", "researchers"]),
         arrow(212, 160, 250),
         box(250, 60, 200, 200, "One VPS, decoys only", ["SSH, MySQL", "VPN logins (FortiGate,", "  GlobalProtect, Ivanti)", "Web panels, CI, Grafana", "AI/dev tools: Ollama,", "  Open WebUI, n8n, MCP,", "  Docker API, k8s ..."]),
         arrow(452, 160, 490),
         box(490, 60, 200, 200, "Export (offline)", ["JSON logs, 372 days", "Deduplicate per request", "Drop known own tests", "Raw bytes -> sha256 + len", "Binaries, keys -> hash", "  tokens", "Leak scans before release"]),
         arrow(692, 160, 730),
         box(730, 60, 170, 95, "This repo", ["Blocklists, wordlists,", "stats, IOC hashes"]),
         box(730, 165, 170, 95, "Full event files", ["24 JSONL.gz files", "HF + Zenodo (planned)"])]
    return svg(W, H, "".join(b), "Data pipeline", "Internet traffic hits decoy services on one VPS; logs are deduplicated and scrubbed offline; small files go to GitHub, full events to Hugging Face and Zenodo.")

# ---------- exposure table ----------
def exposure():
    names = {"ollama": "Ollama", "k8s": "Kubernetes API", "elasticsearch": "Elasticsearch", "dockerapi": "Docker Engine API",
             "openwebui": "Open WebUI", "jenkins": "Jenkins", "grafana": "Grafana", "gitlab": "GitLab", "n8n": "n8n",
             "flowise": "Flowise", "mcp": "MCP server"}
    end = date(2026, 11, 28)
    rows = ["| Emulated service | First request (UTC) | Live days | Requests | Per live day |", "|---|---|---:|---:|---:|"]
    for k, tot in sorted(X["trap_totals"].items(), key=lambda kv: -kv[1]):
        first = date.fromisoformat(min(X["trap_events_by_day"][k])); live = (end - first).days + 1
        rows.append(f"| {names[k]} | {first.isoformat()} | {live} | {fmt(tot)} | {tot/live:,.0f} |")
    open(os.path.join(OUT, "src", "exposure.md"), "w").write("\n".join(rows) + "\n")

for t in THEMES:
    for name, fn in (("hero-ai-traps", hero), ("clock-utc", clock), ("top-passwords", passwords), ("architecture", arch)):
        open(os.path.join(OUT, f"{name}-{t}.svg"), "w").write(fn(t))
exposure()
print("ok", sorted(os.listdir(OUT)))
