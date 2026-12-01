# How I cleaned this data

A year of honeypot logs is full of two kinds of dangerous material: my own details (where the server is, how I logged in to it) and attacker payloads (malware, keys, stolen-looking credentials). This page lists every check I ran before publishing, what each one found, and what I did about it. I'm publishing the misses too, because each round caught something the round before it didn't.

Nothing here contains the values that were removed. Where I mention a finding, I give counts, not contents.

## The rules I worked under

- I ran the scrubbing and scanning on one laptop, in sandboxed workers with no network access. The only outside lookups were the VirusTotal checks near the end.
- I didn't run anything attackers sent, open their URLs, or try their credentials anywhere. Secret scanners ran with credential verification turned off.
- Decoded payload bytes were only ever held in memory, never written to disk.
- I kept attacker text (commands, URLs, usernames, passwords) where it was safe to keep, subject to the filtering and scrubbing described here.
- I removed the operator details and the embedded executables and archives the checks found. Attacker scripts remain as text.

## What gets replaced, and with what

| What | Becomes |
|---|---|
| Executables and archives inside requests | `[REDACTED_BINARY sha256=… len=… magic=…]` |
| Private-key material | `[REDACTED_KEY_MATERIAL sha256=… len=…]` |
| Strings that secret scanners flag as API keys or tokens (later rounds) | `[REDACTED_CREDENTIAL sha256=… len=…]` |
| Keys and tokens caught by the first scrub | plain placeholders such as `REDACTED_TOKEN`, `REDACTED_KEY`, `REDACTED_PRIVATE_KEY` |
| My own details inside attacker traffic | `HONEYPOT_IP`, `ADMIN_PORT`, `OPERATOR_SECRET`, and placeholders for private network names and addresses |
| Raw packet bytes | dropped; only `raw_sha256` and `raw_len` of the scrubbed bytes remain |

The SHA-256 in each bracketed token is of the removed value, so you can tell whether two tokens hide the same thing without seeing it.

## Every round, in order

### Round 1: build and first scrub (29 Nov 2026)

- Exported a year of events and kept attacker traffic only. The honeypot's own processes and health checks were dropped.
- Removed my own IPs, the server's address, private and VPN network addresses, canary tokens and private keys.
- Masked credential-like strings that scanners flagged, conservatively: over 336,000 distinct flagged values were removed rather than published. Removed fields that held password or credential digests, and request-ID fields. Where my port sweep hit a timestamp, I dropped the fraction of a second and kept a valid UTC time.
- Masked email addresses that appeared inside attacker traffic.
- Checks: gitleaks on the repo, plus a grep gate for known markers.

### Round 2: first blind review (not ready)

A separate checker that hadn't seen the build reviewed it from scratch. It found:

- Malware bodies hidden as base64 inside requests (tar archives and Linux ELF binaries).
- The decoy's own bait FTP password in the published wordlists.
- My home IP addresses in sessions where I'd tested the decoys. All 228 events from those addresses were removed.
- My name and email in the git history. Every commit now uses a GitHub no-reply address.
- A wrong claim about a gap in March, and junk files (`__pycache__`, `.bak`).

### Round 3: second review and fix (not ready)

- The sensor's own IP was hiding, often in hex, inside raw packet data: 5,581 records across seven months.
- Fix: raw byte fields were dropped from the public data entirely. Each affected field keeps only a hash and length of the scrubbed bytes.

### Round 4: third review and fix (not ready)

- A Windows DLL was hidden as hex inside SQL queries sent to the MySQL decoy.
- Byte previews (the first bytes of payloads, as text) were still present in thousands of records.
- A fragment of a private-key header was found.
- Fix: I replaced detected executable, archive and key spans with hash tokens, and removed byte previews while keeping scrubbed hashes and lengths. Those checks then reported zero.

### Round 5: gitleaks on everything

- gitleaks across the repo, its git history and every decompressed export flagged 89 matches inside my own tokens, plus five alerts on four attacker values.
- Fix: I redacted those four values, and one more found later, to `REDACTED_CREDENTIAL` tokens.
- gitleaks also flagged hashes in my replacement tokens. A narrow exception for the exact token shape, paired with a separate check that every token is complete, brought findings to zero. A real secret sitting next to a token is still caught.
- Checks after this round: gitleaks 0, grep gate 0, decoded-content gate 0, 239 tests passing, every checksum verified.

### Round 6: independent final scan

A second, separate scanner was built from scratch and tested on 91 planted canaries: my markers, executables and keys hidden in every encoding it should catch. It caught all 91.

- It found five more executables the earlier rounds missed: four Java class files and one Windows program, hidden behind offsets or nested encodings in November request bodies.
- Fix: I replaced all five with binary tokens. The 24-file rescan then found no executable, archive or known-marker hits, and caught all 91 canaries.

### Round 7: standard tools

To check the custom scanners against tools other people use, I ran:

- **Decoding:** every string field of 32 characters or more, through every encoding in [base64dump](https://github.com/DidierStevens/DidierStevensSuite), three layers deep. That gave about 12 million distinct decoded fragments.
- **[YARA-X](https://github.com/VirusTotal/yara-x)** with the [YARA-Forge](https://github.com/YARAHQ/yara-forge) core and [signature-base](https://github.com/Neo23x0/signature-base) rules, about 10,400 rules in all: **0 hits** on decoded binary content.
- **[Magika](https://github.com/google/magika)** file-type detection flagged 2,982 tiny decoded fragments (all 60 bytes or less) as gzip, wasm, COFF, SWF or PE. I re-decoded each one and checked it for that format's real file structure. **None passed.** They were random bytes from decoding ordinary text.
- **My own details**, raw and after decoding: **0 hits**.
- **[gitleaks](https://github.com/gitleaks/gitleaks)** with the committed config: **0**.
- **[trufflehog](https://github.com/trufflesecurity/trufflehog)**, with verification off: 1,919 credential-like strings inside attacker traffic.

### Round 8: credential-like strings

- All 1,919 were replaced by `REDACTED_CREDENTIAL` tokens across the five monthly files they appeared in, about 11,000 occurrences in total.
- Some of them appeared a second way: an ID on one line and its secret on the next, which trufflehog joins into one value. Two more targeted passes replaced those halves.
- Final rescan of the changed files: **0 of the original values left**, gitleaks **0**, my own details **0**, every row still valid JSON, row counts unchanged, checksums verified.

### Malware lookups

I checked six captured payload hashes on VirusTotal on 30 Nov 2026, and uploaded three archives it had no results for:

- One was flagged: a 3,584-byte Windows DLL from a MySQL query, 53 of 74 engines.
- Three came back 0 of 72, and VirusTotal didn't return results for the other two.
- The five files found in round 6 haven't been looked up yet.

Hashes of every captured file are in [`../iocs/captured-files.csv`](../iocs/captured-files.csv). No samples are published.

## Known open items (for v1.1)

- Two new unverified trufflehog strings, in the September and October files, that weren't in the original findings.
- gitleaks with deep decoding (5 layers) reports hits inside attacker strings that the standard config doesn't. They haven't been reviewed one by one.
- The five files from round 6 still need a VirusTotal lookup.
- Some decoding limits remain. A value hidden under more layers or stranger encodings than these checks try could still be in there.
- The `ADMIN_PORT` swap was deliberately blunt, so a few unrelated strings (like hex values) contain it.
- Some payloads were cut short at capture, so their hashes cover only part of the payload.

If you find something I missed, please open an issue. Don't paste the value itself; give the file and line.

## Run the checks yourself

Some of the leak-checking helpers are in [`../tools/`](../tools/). They're standard-library Python, and they read the data without changing it.
