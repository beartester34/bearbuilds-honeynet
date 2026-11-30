#!/usr/bin/env python3
"""Turn feeds/blocklist-7d.txt into an nftables set file and an ipset restore file.
Run from the repo root:  python3 assets/src/make_firewall.py   (writes feeds/firewall/)
Neither file blocks anything by itself: they only define sets. You add the drop rule."""
import ipaddress, os, sys

REPO = os.environ.get("HN_REPO", ".")
OUT = os.environ.get("HN_FW_OUT", os.path.join(REPO, "feeds", "firewall"))
os.makedirs(OUT, exist_ok=True)
src = f"{REPO}/feeds/blocklist-7d.txt"
head, v4, v6 = [], [], []
for line in open(src):
    s = line.strip()
    if not s:
        continue
    if s.startswith("#"):
        head.append(s); continue
    ip = ipaddress.ip_address(s)  # raises on anything odd
    (v4 if ip.version == 4 else v6).append(str(ip))
count = [h for h in head if h.startswith("# count:")][0].split(":")[1].strip()
assert int(count) == len(v4) + len(v6), (count, len(v4), len(v6))
note = ["# Derived from feeds/blocklist-7d.txt (assets/src/make_firewall.py).",
        "# Addresses seen by ONE honeypot in a 7-day window. They may be research scanners,",
        "# compromised machines or shared endpoints; this feed does not classify them.",
        "# \"7d\" is the observation window, not an expiry. This file defines a set only;",
        "# it blocks nothing until you add a rule. Allowlist your own IPs first."] + head

nft = note + ["", "table inet bearbuilds_honeynet {",
              "  set blocklist_7d_v4 {", "    type ipv4_addr", "    flags interval", "    auto-merge",
              "    elements = {"]
nft += [f"      {ip}," for ip in v4]
nft[-1] = nft[-1].rstrip(",")
nft += ["    }", "  }"]
if v6:
    nft += ["  set blocklist_7d_v6 {", "    type ipv6_addr", "    flags interval", "    auto-merge", "    elements = {"]
    nft += [f"      {ip}," for ip in v6]; nft[-1] = nft[-1].rstrip(",")
    nft += ["    }", "  }"]
nft += ["}", ""]
open(f"{OUT}/blocklist-7d.nft", "w").write("\n".join(nft))

mx = max(65536, 2 * len(v4))
# fill a staging set, then swap it in, so the live set is never empty or half-filled
ips = note + [f"create bearbuilds-7d hash:ip family inet maxelem {mx} -exist",
              f"create bearbuilds-7d-new hash:ip family inet maxelem {mx} -exist", "flush bearbuilds-7d-new"]
ips += [f"add bearbuilds-7d-new {ip} -exist" for ip in v4]
ips += ["swap bearbuilds-7d-new bearbuilds-7d", "destroy bearbuilds-7d-new"]
if v6:
    m6 = max(65536, 2 * len(v6))
    ips += [f"create bearbuilds-7d-v6 hash:ip family inet6 maxelem {m6} -exist",
            f"create bearbuilds-7d-v6-new hash:ip family inet6 maxelem {m6} -exist", "flush bearbuilds-7d-v6-new"]
    ips += [f"add bearbuilds-7d-v6-new {ip} -exist" for ip in v6]
    ips += ["swap bearbuilds-7d-v6-new bearbuilds-7d-v6", "destroy bearbuilds-7d-v6-new"]
open(f"{OUT}/blocklist-7d.ipset", "w").write("\n".join(ips) + "\n")
print("v4", len(v4), "v6", len(v6))
