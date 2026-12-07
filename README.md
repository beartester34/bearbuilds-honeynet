# Bear Builds Honeynet

[![Data: CC BY 4.0](https://img.shields.io/badge/data-CC%20BY%204.0-0072B2)](LICENSE-DATA)
[![Tools: MIT](https://img.shields.io/badge/tools-MIT-0072B2)](LICENSE)
[![Version 1.0.0](https://img.shields.io/badge/version-1.0.0-57606A)](CITATION.cff)
[![Coverage: 22 Nov 2025 to 28 Nov 2026](https://img.shields.io/badge/coverage-372%20days-57606A)](stats/summary.json)
[![DOI: 10.5281/zenodo.24705488](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.24705488-0072B2)](https://doi.org/10.5281/zenodo.24705488)

**372 days of uninvited traffic to my decoy VPS, released as open data.**

From 22 Nov 2025 to 28 Nov 2026 (UTC), I recorded 9,793,688 deduplicated events from 58,270 source IPs. The traps covered SSH, MySQL, VPN logins and web panels. For the last four weeks, I also ran fake AI and developer tools.

**Use it to** check your own logs against the IPs that hit me, test your passwords against what bots actually tried, and see what scanners do with exposed AI and dev tools.

**Data:** full event files on [Hugging Face](https://huggingface.co/datasets/firstlightdog/bearbuilds-honeynet) (also as Parquet) and [Zenodo](https://doi.org/10.5281/zenodo.24705488); [checksums](data/MANIFEST.csv) · **Numbers:** [stats/summary.json](stats/summary.json) · **Cite:** [CITATION.cff](CITATION.cff)

> I ran one server with one IP. This shows what reached my box. It can't tell me who was scanning, or whether a person, a script or an AI sent the requests.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-ai-traps-dark.svg">
  <img alt="Daily requests to four emulated services from 31 Oct to 28 Nov 2026: Ollama 24,333, Kubernetes API 12,161, Docker Engine API 5,268, MCP server 369. Each panel has its own zero-based scale." src="assets/hero-ai-traps-light.svg">
</picture>

## Three things in the data

**1. My fake AI and developer tools got 68,145 requests in four weeks.** That's 0.70% of the whole year's events. I recorded the first requests to these traps on 31 Oct or 1 Nov 2026. The fake Ollama API alone got 24,333, about 839 a day. Most of it was looking around, not using it: `/api/tags` (list models) 10,146 times, `/api/ps` (running models) 6,004, and `/v1/chat/completions` 6,831. See [`ai-traps/ollama/`](ai-traps/ollama/). A scanner has also been spraying Flowise's `x-request-from: internal` bypass header without the login it needs: read the [Flowise write-up](docs/articles/flowise-x-request-from.md).

**2. All 63 parsed MCP messages were initialization requests.** The MCP extract has 369 retained records. It contains 63 JSON-RPC `initialize` requests and no parsed `tools/list` or `tools/call` requests. One logged body is not valid JSON, so zero applies to the parsed messages. [Reproduce the count](examples/mcp-parquet/) or read the walkthrough [in this repo](docs/articles/mcp-parquet.md) / [on DEV](https://dev.to/beartester34/reading-mcp-honeypot-traffic-with-python-63-initialize-requests-no-tool-calls-2m11). For the five-week picture (who did the handshakes, and the Vite exploits that hit the same port) read the [MCP write-up](docs/articles/mcp-traffic.md).

**3. The rest is the old internet, at volume.** I logged 3,911,048 login events across the whole dataset. My fake FortiGate SSL-VPN got 1,461,583 events. The most common shell command was `uname -s -v -n -r -m`, 393,949 times. The most tried password among captured username/password pairs was `adminguest`. I checked six captured payload hashes on VirusTotal on 30 Nov 2026. One was flagged: a 3,584-byte Windows DLL hidden in a MySQL query, detected by [53 of 74 engines](https://www.virustotal.com/gui/file/1f86561ca8ff302df2a64e6d12ff530bb461f9a93cf9b7c074699e834f59ef44). Three came back 0 of 72, and VirusTotal didn't return results for the other two. Five more embedded files I found later (four Java classes and a Windows executable) haven't been checked yet. Hashes for all of them are in [`iocs/captured-files.csv`](iocs/captured-files.csv).

## Every AI and developer trap

I ran these traps for four weeks, not a year. Compare rates rather than totals. Per day = requests ÷ days since the first request.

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

# Debian/Ubuntu SSH log. On journald-only systems, replace `sudo grep ... /var/log/auth.log`
# with `sudo journalctl -u ssh --no-pager | grep -E 'sshd(-session)?\['`
sudo grep -E 'sshd(-session)?\[' /var/log/auth.log \
  | sed -nE 's/.* from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+) port [0-9]+.*/\1/p' \
  | sort | uniq -c > /tmp/my-ssh-sources.txt
awk 'NR==FNR{bad[$1]; next} ($2 in bad)' /tmp/honeynet-7d.txt /tmp/my-ssh-sources.txt | sort -rn | head
```

This takes the IPv4 address each sshd message says the connection came from, so an IP typed as a username won't count. The counts are log messages, not connections. A match means the same address knocked on both of us.

### What I'd fix first

- **SSH: keys only.** Set `PasswordAuthentication no`. The chart above is what bots tried on mine.
- **Don't put AI and dev tools on the open internet.** Keep Ollama on localhost (don't set `OLLAMA_HOST=0.0.0.0` on a public box), and never expose the Docker API (ports 2375/2376) or the Kubernetes API. All three got hit on their first recorded day.
- **Same for dashboards and CI.** I'd keep Jenkins, Grafana, GitLab, n8n and Flowise behind a login and a VPN or tunnel.

### If you still want to block the list

I wouldn't block the whole list. These 8,481 IPs hit one honeypot in the 7 days to 29 Nov 2026. Some are research scanners, some are hacked boxes, some are shared IPs. Blocking them won't fix an exposed service.

If you choose to use it, the files only define sets. They block nothing until you add a rule. Allowlist your own IPs first.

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
| `iocs/` | 126 URL strings pulled from download-style commands (some still carry shell syntax), and SHA-256 hashes of captured and embedded files. Hashes only, no samples. |
| `stats/summary.json` | Headline totals and methodology, with per-service, per-month and per-day counts. |
| `data/MANIFEST.csv` | Name, size, SHA-256 and event count of each of the 24 full-data files. |
| `tools/` | Small Python tools, standard library only: blocklist validation, an event loader, and the leak checks used on this release. |
| [`examples/mcp-parquet/`](examples/mcp-parquet/) | Reproducible Python/DuckDB analysis of the MCP extract, semantic tests, daily counts, a chart and an offline article preview. |
| `assets/` | The charts above, as SVG, light and dark. `assets/src/` has the scripts that made them and the firewall files, plus `stats-extra.json` (per-trap daily and hour-of-week counts). |

## Full data

The full dataset has 24 JSON Lines files, gzipped, about 894 MB in total. There are 13 monthly files (`data/events/YYYY-MM.jsonl.gz`) that hold every event, plus 11 per-trap files (`ai-traps/<trap>/requests.jsonl.gz`) that repeat the AI/dev-trap events for convenience. **The trap files overlap the monthly files**, so count from the monthly files only. They sum to 9,793,688.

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

I haven't published raw bytes. Where the sensor captured them, `raw_sha256` and `raw_len` describe the bytes **after** my scrubbing. They'll match your own capture of the same request only if I didn't have to remove anything from it. Some payloads were cut short when they were captured, so their hashes cover only part of the payload. The hashes in `iocs/` cover the captured or decoded bytes I had, which were sometimes transformed or incomplete. I plan to put fuller data in a restricted Zenodo record for researchers to request.

### Check the numbers yourself

Once the files are downloaded:

```sh
zcat data/events/*.jsonl.gz | wc -l                          # 9793688 events
zcat data/events/*.jsonl.gz | jq -r .ip | sort -u | wc -l    # 58270 source IPs
zcat ai-traps/ollama/requests.jsonl.gz | wc -l               # 24333 Ollama requests
python3 assets/src/stats_extra.py . /tmp                     # rebuilds stats-extra.json (chart and table counts)
```

### Reproduce the MCP findings from Parquet

The [MCP walkthrough](docs/articles/mcp-parquet.md) explains the difference between an HTTP method and a JSON-RPC method. The example verifies a pinned 21,644-byte public file and counts the parsed fields, including records it cannot parse.

From this repository's root, with Python 3.10 or later:

```sh
python3 -m venv .venv-mcp
.venv-mcp/bin/python -m pip install -r examples/mcp-parquet/requirements.txt
.venv-mcp/bin/python examples/mcp-parquet/build_preview.py
```

Open `examples/mcp-parquet/preview/index.html` for the article and chart. Counts and figures are written to `examples/mcp-parquet/results/`.

## How I made it, and what I removed

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <img alt="Pipeline: internet traffic hits decoy services on one VPS; logs are deduplicated and scrubbed offline; small files go to this repo; full event files are on Hugging Face and Zenodo." src="assets/architecture-light.svg">
</picture>

I counted one event per request ID and merged the log layers that saw it. A few duplicates still slip through.

I removed my own IPs and test sessions, the server's address, internal hostnames, the decoys' own bait passwords and health-check noise. I also dropped private-range sources. If you spot something I missed, open an issue.

It took eight rounds of checks, and each one caught something the last one missed: my home IPs in test sessions, the sensor's IP hidden in hex, a DLL hidden in SQL, five executables behind offsets or nested encodings, and around 2,000 more credential-like strings at the end. The full list of what I ran, what it found and what's still open is in [docs/SANITISATION.md](docs/SANITISATION.md).

While preparing the release I didn't run anything attackers sent, open their URLs or try their credentials anywhere. The secret scans ran offline, with credential verification turned off. For malware, I checked payload hashes on VirusTotal and uploaded three archives it had no results for.

Within the attacker data, I replaced three kinds of content with hash tokens. This keeps the surrounding command readable:

- **Executables and archives** embedded in requests (a 3.5 KiB Windows DLL hidden in a MySQL query, a few tar and zip uploads): `[REDACTED_BINARY sha256=… len=…]`
- **Private-key material:** `[REDACTED_KEY_MATERIAL sha256=… len=…]`
- **Strings that look like live credentials** (around 2,000 values that secret scanners flagged as API keys or tokens): `[REDACTED_CREDENTIAL sha256=… len=…]`

Where my own details showed up inside attacker traffic, I swapped them for plain placeholders: `HONEYPOT_IP`, `ADMIN_PORT` and `OPERATOR_SECRET`. That swap was deliberately blunt, so it also hit a few unrelated strings that happened to contain the same characters, like a hex value with `ADMIN_PORT` in the middle.

The first scrub was blunter still. It masked credential-like strings that scanners flagged, emails, and fields that held password digests or request IDs. Beyond that, I kept the attacker text: commands, scripts, download URLs, prompts, passwords. Treat it as hostile data. Don't run it or open the URLs. Don't open the CSVs in a spreadsheet. Don't feed the prompts to an AI agent that can act on them.

## Limits

- **Single IP.** Everything here was seen by one server with one IP, so fingerprinting of who is scanning or attacking is weak.
- **372 days, events on every one.** Daily counts are in `stats/summary.json`.
- **Not everything is an attack.** Some requests came from research scanners.
- **IPs aren't people.** Proxies, VPNs and botnets sit in between.
- **The traps are fake.** A hit on `/api/generate` means someone looked for Ollama, nothing more.
- **No geolocation.** `region` is a sensor label.
- **v1.0.0 won't change.** I'll publish new data as a new version.

## Cite

> Sunny Raghvendra Singh (2026). *Bear Builds Honeynet*, version 1.0.0. https://doi.org/10.5281/zenodo.24705488

GitHub's "Cite this repository" button reads `CITATION.cff`.

## Licence

Data: **CC BY 4.0**. Credit "Sunny Raghvendra Singh, Bear Builds Honeynet" and say what you changed. Tools: **MIT**. The licences don't make anything an attacker sent safe to run.

Questions and corrections: open an issue.
