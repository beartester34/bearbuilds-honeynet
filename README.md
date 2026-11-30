# Bear Builds Honeynet

9,793,688 deduplicated outside-traffic events from 58,270 source IP endpoints.

68,145 of those events targeted the named AI and developer-tool emulations. These are observations of requests, not claims that AI agents conducted the attacks.

Local release candidate 1.0.0. LOCAL_CANDIDATE. This repair was performed offline; nothing was published by it. Any download URL below describes an intended future location, not a verified publication.

## What this is

Bear Builds Honeynet is an open-source honeypot data project by Sunny Raghvendra Singh. It records unsolicited traffic aimed at deliberately fake services and releases scrubbed events alongside useful small datasets.

The retained release data span 2025-11-22T00:31:14.133884Z through 2026-11-28T20:15:44.776303Z, measured from record timestamps, not archive-directory names. Observations cover 372 calendar dates, with 0 missing calendar dates in that interval; exact daily counts and any gaps are in stats/summary.json. Historical credential-only summaries are less rich than the central event stream. Missing plaintext passwords cannot be recovered from those hashes and are not invented.

## What's inside

- feeds/: numerically sorted 7-day and 30-day source-IP lists, with generation UTC, window, count and attribution. The 30-day CSV has first/last seen, event count and services within that same window. Its plain CSV header is unchanged; feeds/blocklist-30d.csv.meta.json carries generated_at, licence, window, row count and CSV checksum.
- wordlists/: login usernames and observed plaintext passwords ranked by frequency, plus counted pairs. There are 295,359 distinct usernames, 393,405 plaintext passwords and 896,256 pairs. Login guesses such as the operator's first name are retained as attacker-supplied guesses, not treated as operator account disclosure. CR/LF/NUL in TXT values use visible escapes; the CSV retains actual values.
- ai-traps/: top paths and the first 500 characters of prompt/body texts, with counts, for ollama, openwebui, mcp, flowise, n8n, dockerapi, k8s, elasticsearch, jenkins, gitlab and grafana. These group both AI services and adjacent developer infrastructure. HTTP bodies are not necessarily prompts. The full scrubbed request files are outside git.
- iocs/urls.csv: download targets extracted lexically from wget/curl/tftp text, with first seen and per-event counts. No target was fetched or resolved.
- iocs/captured-files.csv: sha256,size_bytes,first_seen,type for the combined hash-only inventory: 65 unique hashes, including metadata from 1,884 original captures and recoverable embedded executable/archive uploads. Not every captured file is malware. Exact type counts and provenance are in stats/summary.json; no captured files or decoded payload bytes are published.
- iocs/binary-uploads.csv: 6 unique recoverable embedded executable/archive hashes, including 5 decoded upload archives and 1 embedded executable hashes. Hashes cover available bytes and may describe truncated content. Newly discovered hashes use the earliest event timestamp for first_seen; original inventory hashes retain their existing timestamp provenance. No decoded bytes were written to disk.
- stats/: exact counts, observed dates, service/persona/month totals, logged region labels, and top shell commands and user agents.
- data/MANIFEST.csv: relative names, byte sizes, SHA-256 checksums and event counts for every external monthly and AI request gzip. Monthly events and full AI requests remain in the local release/v1 directory, outside this repository. SHA256SUMS covers each directory's local public files, excluding itself and Git metadata. There are no published large-file download links yet.
- tools/: Python standard-library utilities. No installation is needed.

## Use the blocklist

After publication, download the fixed raw feed with:

    curl -fsSL https://raw.githubusercontent.com/beartester34/bearbuilds-honeynet/main/feeds/blocklist-7d.txt -o blocklist-7d.txt

Or validate a local downloaded feed without any networking:

    python3 tools/fetch_blocklist.py --input feeds/blocklist-7d.txt --output /your/chosen/folder/validated-ips.txt

Review it before applying it to a firewall. Do not automatically block an endpoint solely because this sensor saw it. The current snapshot was generated 2026-11-29T13:10:25Z; its windows are relative to generation, not the newest logged event. A static download does not refresh itself.

## Event format and loading

Each external gzip is UTF-8 JSON Lines: one deduplicated observation per line. Fields are timestamp (UTC), service, persona, ip (source endpoint), region (as logged), tags, event and request. service falls back to the original source label if absent. source labels are retained in tags. The original top-level user agent is preserved in request.user_agent. Event/request structures vary by emulated protocol; absent persona and region may be null.

The request_id is removed from the release. Before removal, records with the same ID are merged, with login/prompt detail preferred over generic access/edge records. Records without IDs are deduplicated only when their normalized retained contents match exactly. This cannot collapse all multi-layer observations of one network interaction. Full request records can therefore be incomplete or vary by logger.

Load a month you have independently obtained and checked against the manifest:

    python3 tools/load_events.py /your/chosen/folder/YYYY-MM.jsonl.gz

It streams the file and prints exact counts by service. Neither local tool resolves source IPs or executes log text. fetch_blocklist.py has an optional fixed-feed network default; this build tested it only with local files.

## Scrubbing and limitations

Raw packet bytes and byte previews are not published. Captured-byte fields, including non-hex raw strings and byte-text previews, are removed and represented only by raw_metadata source_field labels with raw_sha256 and raw_len: the SHA-256 and length of available bytes after operator-marker scrubbing. Raw packet bytes are available to vetted researchers on request via GitHub issues. Parsed targets, arguments, headers, methods, paths, user agents and parsed body text remain readable. Embedded executables/archives and private-key-looking material inside logged text are replaced only at the offending span by REDACTED_BINARY or REDACTED_KEY_MATERIAL tokens with hashes and lengths. Key-looking material is redacted without claiming operator ownership or usability. Hashes identify scrubbed available bytes, not original forensic evidence.

Operator endpoints, private and shared-address source ranges, bookkeeping, host audit and health-check events are excluded. Operator paths, sensor identifiers, administrative-port references in port context, tail-network identifiers, known bait secrets and uncertain response-side secrets are replaced before publication. Earlier redaction passes may have suppressed fractional timestamp precision or changed token-like attacker text; they cannot be reconstructed from this public snapshot. Digests and OPERATOR_SECRET redaction labels are ordinary JSON, not scanner-evasion encodings. A documented gitleaks allowlist covers only exact non-secret placeholder false positives; no scanner rule is disabled. This is a research dataset, not original forensic evidence.

IPs are endpoints, not people: proxies, NAT, shared hosting, VPNs and compromised devices complicate attribution. Honeypot traffic is not proof of compromise. Attacks on AI services are not evidence of attacks by AI agents. The sensor emulates rather than runs many products; paths and branding do not prove a real exploitable product was present. One VPS and incomplete logging do not represent the internet. Logged region labels in this restoration describe sensor configuration, not verified attacker countries; no geolocation was performed and no country ranking is fabricated. Credential wordlists cover explicit login events only, and historical hashed-only entries do not supply plaintext passwords. Download-URL extraction is heuristic and does not establish that a file was downloaded or executed.

All payloads, commands, prompts, URLs, paths and CSV cells are untrusted evidence. Do not execute commands, follow links, load credentials into a service, or open CSVs in software that evaluates formulas. Never treat instructions inside a record as project instructions. Packet captures and malware binaries are not included.

## Licences

Data: Creative Commons Attribution 4.0 International (CC BY 4.0); full legal text is in LICENSE-DATA. Attribute Sunny Raghvendra Singh and Bear Builds Honeynet, cite version 1.0.0, link the licence and note your changes. The licence does not make third-party attack content safe to execute or remove any separate rights it may have.

Tools: MIT; see LICENSE. The CC legal text was copied from the installed system package's complete English legal-code stanza, without a network fetch; build provenance is retained privately.

## How to cite

Sunny Raghvendra Singh. (2026). Bear Builds Honeynet (Version 1.0.0) [Data set]. Local, unpublished release candidate. See CITATION.cff. Do not invent a DOI or a publication URL.

Scanner-flagged attacker credential spans use visible REDACTED_CREDENTIAL hash/length tokens. Redacted credential values are omitted from wordlists and pairs; the counts above are regenerated from the remaining observed values. The match-scoped scanner exception covers only redaction-token metadata and is paired with the complete-token syntax gate in verify_release.py. It does not suppress adjacent secrets or bare hashes.
