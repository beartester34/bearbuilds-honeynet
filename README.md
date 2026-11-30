# Bear Builds Honeynet

[![Data: CC BY 4.0](https://img.shields.io/badge/data-CC%20BY%204.0-0072B2)](LICENSE-DATA)
[![Tools: MIT](https://img.shields.io/badge/tools-MIT-0072B2)](LICENSE)
[![Version 1.0.0](https://img.shields.io/badge/version-1.0.0-57606A)](CITATION.cff)
[![Coverage: 22 Nov 2025 to 28 Nov 2026](https://img.shields.io/badge/coverage-372%20days-57606A)](stats/summary.json)

**372 days of uninvited traffic to one decoy VPS, released as open data.**

9,793,688 deduplicated events from 58,270 source IPs, 22 Nov 2025 to 28 Nov 2026 (UTC), across SSH, MySQL, VPN logins, web panels and, for the last four weeks, a row of fake AI and developer tools.

**Data:** full event files on Hugging Face and Zenodo (DOI) are coming soon; [checksums now](data/MANIFEST.csv) · **Numbers:** [stats/summary.json](stats/summary.json) · **Cite:** [CITATION.cff](CITATION.cff)

> One sensor, one IP: a sample, not a picture of the internet. A request to a decoy shows what was touched. It does not show whether a person, a script or a model sent it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-ai-traps-dark.svg">
  <img alt="Daily requests to four emulated services from 31 Oct to 28 Nov 2026: Ollama 24,333, Kubernetes API 12,161, Docker Engine API 5,268, MCP server 369. Each panel has its own zero-based scale." src="assets/hero-ai-traps-light.svg">
</picture>

## Three things in the data

**1. Fake AI tools got 68,145 requests in four weeks.** First requests to the AI and developer traps were recorded on 31 Oct or 1 Nov 2026. That is 0.70% of the whole year's events. The fake Ollama API alone took 24,333, about 839 a day. Most of it was looking around, not using it: `/api/tags` (list models) 10,146 times, `/api/ps` (running models) 6,004, and `/v1/chat/completions` 6,831. See [`ai-traps/ollama/`](ai-traps/ollama/).

**2. Scanners knock on MCP but don't come in.** The fake MCP server took 369 requests. 63 were JSON-RPC, and all 63 were `initialize` handshakes. Not one asked to list or call a tool (`tools/list`, `tools/call`). Most of the rest were plain web probes for `/`, `/mcp`, `/sse`.

**3. The rest is the old internet, at volume.** Across the whole dataset: 3,911,048 login events. A fake FortiGate SSL-VPN took 1,461,583 events. The most common shell command was `uname -s -v -n -r -m`, 393,949 times. The most tried password among captured username/password pairs was `adminguest`. Only one captured file is flagged as malware: a 3,584-byte Windows DLL embedded in a MySQL query, detected by [53 of 74 engines on VirusTotal](https://www.virustotal.com/gui/file/1f86561ca8ff302df2a64e6d12ff530bb461f9a93cf9b7c074699e834f59ef44) (checked 30 Nov 2026).

## Every AI and developer trap

The traps ran for four weeks, not a year, so compare rates, not totals. Per day = requests ÷ calendar days from the first recorded request to 28 Nov, inclusive. It is not measured uptime.

| Emulated service | First request (UTC) | Days since first request | Requests | Per day |
|---|---|---:|---:|---:|
| Ollama | 2026-10-31 | 29 | 24,333 | 839 |
| Kubernetes API | 2026-10-31 | 29 | 12,161 | 419 |
| Elasticsearch | 2026-10-31 | 29 | 6,268 | 216 |
| Docker Engine API | 2026-10-31 | 29 | 5,268 | 182 |
| Open WebUI | 2026-11-01 | 28 | 5,085 | 182 |
| Jenkins | 2026-10-31 | 29 | 4,217 | 145 |
| Grafana | 2026-10-31 | 29 | 3,784 | 130 |
| GitLab | 2026-10-31 | 29 | 3,737 | 129 |
| n8n | 2026-10-31 | 29 | 1,629 | 56 |
| Flowise | 2026-11-01 | 28 | 1,294 | 46 |
| MCP server | 2026-11-01 | 28 | 369 | 13 |

## When it comes, and what it tries

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/clock-utc-dark.svg">
  <img alt="Heatmap of events by weekday and UTC hour over all 372 days. Cells range from 37,074 to 100,039; summed across weekdays, each hour gets 381,451 to 448,547." src="assets/clock-utc-light.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/top-passwords-dark.svg">
  <img alt="Top ten passwords by paired login attempts: adminguest 56,071; 123456 43,481; 123 22,625; 1234 20,090; 345gs5662d34 14,738; 3245gs5662d34 14,721; empty password 13,880; password 13,008; 12345678 12,979; 12345 12,765." src="assets/top-passwords-light.svg">
</picture>

## Quick start

### Did the same addresses hit your server?

```sh
git clone https://github.com/beartester34/bearbuilds-honeynet
cd bearbuilds-honeynet
grep -v '^#' feeds/blocklist-7d.txt > /tmp/honeynet-7d.txt

# Debian/Ubuntu SSH log; on journald-only systems use: sudo journalctl -u ssh | grep -owFf /tmp/honeynet-7d.txt
sudo grep -owFf /tmp/honeynet-7d.txt /var/log/auth.log | sort | uniq -c | sort -rn | head
```

A match means the same address knocked on both of us. It doesn't make it an attacker.

### What the data says to fix first

- **SSH: keys only.** Set `PasswordAuthentication no`. The passwords in the chart above are what bots try first, all day.
- **Don't put AI and dev tools on the open internet.** Keep Ollama on localhost (don't set `OLLAMA_HOST=0.0.0.0` on a public box), and never expose the Docker API (ports 2375/2376) or the Kubernetes API. All three got hit from the first recorded day.
- **Same for dashboards and CI.** Jenkins, Grafana, GitLab, n8n and Flowise belong behind a login and a VPN or tunnel, not on a public port.

### If you still want to block the list

I don't recommend blocking this list wholesale. These are 8,481 addresses seen by *one* honeypot in the 7 days to 29 Nov 2026. They may be research scanners, compromised machines or shared endpoints; this feed does not classify them. Blocking them won't fix an exposed service, and it can cut off real users.

If you do, the files only define sets and block nothing until you add a rule. Allowlist your own IPs first.

```sh
# check the list parses
python3 tools/fetch_blocklist.py --input feeds/blocklist-7d.txt --output validated-ips.txt

# nftables
sudo nft -f feeds/firewall/blocklist-7d.nft
sudo nft add chain inet bearbuilds_honeynet input '{ type filter hook input priority 0; policy accept; }'
sudo nft add rule inet bearbuilds_honeynet input ct state new ip saddr @blocklist_7d_v4 drop
# undo: sudo nft delete table inet bearbuilds_honeynet

# ipset + iptables (fills a staging set, then swaps it in)
sudo ipset restore < feeds/firewall/blocklist-7d.ipset
sudo iptables -I INPUT -m conntrack --ctstate NEW -m set --match-set bearbuilds-7d src -j DROP
# undo: sudo iptables -D INPUT -m conntrack --ctstate NEW -m set --match-set bearbuilds-7d src -j DROP
```

"7d" is the observation window, not an expiry, so remove the rule yourself when you're done. On Cloudflare: drop the `#` lines, import the rest as a CSV custom IP list, then use the list in a WAF rule.

## What's in the repo

Everything here is small enough to read, grep and diff.

| Path | What you get |
|---|---|
| `feeds/` | IP lists: last 7 days (8,481) and last 30 days (22,129). The 30-day CSV adds first/last seen, hits and services. `feeds/firewall/` has the 7-day list as an nftables set and an ipset restore file. |
| `wordlists/` | Usernames (295,359), passwords (393,405) and username:password pairs (896,256) that were tried, ranked by frequency; `pairs.csv` has counts. |
| `ai-traps/` | Per AI/dev trap: top paths and the first 500 characters of the most common request bodies, with counts. |
| `iocs/` | 126 URLs attackers tried to fetch, and SHA-256 hashes of captured and embedded files. Hashes only, no samples. |
| `stats/summary.json` | Headline totals and methodology, with per-service, per-month and per-day counts. |
| `data/MANIFEST.csv` | Name, size, SHA-256 and event count of each of the 24 full-data files. |
| `tools/` | Small Python tools, standard library only: blocklist validation, an event loader, and the leak checks used on this release. |
| `assets/` | The charts above, as SVG, light and dark. `assets/src/` has the scripts that made them and the firewall files, plus `stats-extra.json` (per-trap daily and hour-of-week counts). |

## Full data

24 JSON Lines files, gzipped, 893 MB in total: 13 monthly files (`data/events/YYYY-MM.jsonl.gz`) that hold every event, plus 11 per-trap files (`ai-traps/<trap>/requests.jsonl.gz`) that repeat the AI/dev-trap events for convenience. **The trap files overlap the monthly files**, so count from the monthly files only. They sum to 9,793,688.

One line per deduplicated observation:

```
timestamp   UTC
service     which trap (ssh, mysql, ollama, ...)
persona     which fake product the trap pretended to be
ip          source address
region      a sensor label, not geolocation
tags        source labels
event       what the trap recorded (login, command, query, ...)
request     HTTP method, path, headers, user agent, parsed body
```

Raw bytes are not published. Where the sensor captured them you get `raw_sha256` and `raw_len`, so you can match your own captures. Fuller data will sit in a restricted Zenodo record, released to researchers on request.

### Check the numbers yourself

Once the files are downloaded:

```sh
zcat data/events/*.jsonl.gz | wc -l                          # 9793688 events
zcat data/events/*.jsonl.gz | jq -r .ip | sort -u | wc -l    # 58270 source IPs
zcat ai-traps/ollama/requests.jsonl.gz | wc -l               # 24333 Ollama requests
zcat ai-traps/mcp/requests.jsonl.gz | grep -c initialize     # 63 MCP initialize handshakes
zcat ai-traps/mcp/requests.jsonl.gz | grep -c 'tools/'       # 0 tool listings or calls
python3 assets/src/stats_extra.py . /tmp                     # rebuilds stats-extra.json (chart and table counts)
```

## How it was made, and what was removed

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <img alt="Pipeline: internet traffic hits decoy services on one VPS; logs are deduplicated and scrubbed offline; small files go to this repo; full event files are planned for Hugging Face and Zenodo." src="assets/architecture-light.svg">
</picture>

Deduplication is one event per request ID, merging the log layers that saw it. Without an ID, identical normalised records are merged. Some multi-layer duplicates may survive.

I removed the identifiers I know point back at me: my own IPs and test sessions, the server's address, internal hostnames, the decoys' own bait passwords and health-check noise. Records are normalised and selectively redacted; these checks can't promise every identifying detail is gone. If you find one, open an issue. Private and shared-range sources are dropped.

Inside the attacker data, three things were replaced rather than published, each with a hash token in place so the surrounding command stays readable:

- **Executables and archives** embedded in requests (a 3.5 KB Windows DLL hidden in a MySQL query, a few tar and zip uploads): `[REDACTED_BINARY sha256=… len=…]`
- **Private-key material:** `[REDACTED_KEY_MATERIAL sha256=… len=…]`
- **Strings that look like live credentials:** `[REDACTED_CREDENTIAL sha256=… len=…]`

Apart from that, attacker content is kept as logged: commands, scripts, download URLs, prompts, passwords. Treat all of it as hostile. Don't run the commands, don't fetch the URLs, don't open the CSVs in anything that evaluates formulas, and don't take instructions from text inside a record.

## Limits

- **Single IP.** Everything here was seen by one server with one IP, so fingerprinting of who is scanning or attacking is weak.
- **Events were recorded on all 372 calendar days.** That is a coverage statement, not a promise of zero downtime within a day. Daily counts are in `stats/summary.json`.
- **"Unsolicited" is not "malicious".** Research scanners are in here too. Nothing is labelled as a known scanner.
- **IPs are endpoints, not people.** Proxies, NAT, cloud hosts and botnets sit in between.
- **The traps emulate.** A request to `/api/generate` shows someone probed for Ollama, not that anything was exploitable.
- **No geolocation.** `region` is a sensor label.
- **v1.0.0 is frozen.** New observations will come as a new version, not edits to this one.

## Cite

> Sunny Raghvendra Singh (2026). *Bear Builds Honeynet*, version 1.0.0. https://github.com/beartester34/bearbuilds-honeynet. DOI: pending (Zenodo).

GitHub's "Cite this repository" button reads `CITATION.cff`.

## Licence

Data: **CC BY 4.0**. Credit "Sunny Raghvendra Singh, Bear Builds Honeynet" and say what you changed. Tools: **MIT**. Neither licence makes anything an attacker sent safe to run.

Questions and corrections: open an issue.
