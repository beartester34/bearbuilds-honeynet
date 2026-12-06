# A year of running a honeypot, five weeks of MCP: what an open MCP server actually gets

*Sunny Raghvendra Singh · December 2026 · Data: [Bear Builds Honeynet](https://github.com/beartester34/bearbuilds-honeynet) (CC BY 4.0)*

> [!NOTE]
> **Short version.** I've run a honeypot on one VPS for about a year and added a fake, unauthenticated MCP server on 31 October 2026. In five weeks, **one scanner (Infrawatch) did every MCP handshake and nobody listed or called a tool.** What did show up on the MCP port was **Vite dev-server exploits** going after environment variables. I'm now expanding the MCP traps and will keep posting what they catch.

| | |
|---|---|
| **Window** | 31 Oct 2026 18:36 UTC → 6 Dec 2026 01:13 UTC |
| **Events** | 473 from 317 IPs (420 HTTP requests, 53 other, mostly TLS on a plain-HTTP port) |
| **MCP JSON-RPC requests** | 84, all `initialize`, all from one user agent |
| **`tools/list` / `tools/call`** | 0 / 0 |
| **Exploit attempts on the port** | 15 Vite dev-server probes (CVE-2025-30208, CVE-2026-140097), all `404` |

---

## How this started

I set up the honeypot about a year ago. It started with the usual stuff: SSH, WordPress, MySQL and phpMyAdmin, then a pile of fake admin panels and VPN gateways. As AI tools started showing up on people's servers I added those too: fake Ollama, Flowise, Open WebUI and n8n. And MCP.

The MCP trap went in on **31 October**: port `3100`, no auth, posing as a filesystem server called `mcp-filesystem`. I wanted to see who finds an open MCP server and how far they go with it.

## What the decoy actually does

Before reading anything into "nobody called a tool", I checked what a real client would have got. I ran a client against it from inside the box:

| Client sends | Decoy answers |
|---|---|
| `initialize` (offering `2025-11-25`) | `200`, protocol `2024-11-05`, capabilities `tools`, `resources`, `prompts`, server `mcp-filesystem 0.1.0` |
| `tools/list` | three tools: `read_file`, `list_directory`, `write_file` |
| `tools/call` → `read_file` | error `-32000`: *"Tool execution disabled on this node"* |

Anyone who got as far as listing tools would have seen three tempting ones. Nobody got that far.

> [!WARNING]
> Two flaws in my own decoy. It answers a `2025-11-25` offer with `2024-11-05`, which a server is allowed to do, but some clients will just disconnect. And it replies to `notifications/initialized` with an error, which a real server shouldn't. Neither came into play here, because no client sent anything past `initialize`. Both are being fixed.

## One scanner did all the MCP talking

All 84 MCP requests carried the same user agent:

```
Mozilla/5.0 (compatible; Infrawatch/1.0; +https://infrawat.ch/)
```

It first showed up on **9 November**, nine days after the decoy went live, and appeared on **27 different dates** up to 6 December. Every sweep is the same ten requests in about 1.3 seconds. Here's the one from 3 December:

```text
05:45:14.573  GET  /                                                       200
05:45:14.855  GET  /favicon.ico                                            200
05:45:15.095  GET  /                                                       200
05:45:15.101  GET  /mcp                                                    400
05:45:15.104  GET  /api/mcp                                                404
05:45:15.106  GET  /mcp/                                                   400
05:45:15.334  POST /mcp               initialize  protocolVersion 2025-11-25  200
05:45:15.358  POST /mcp/              initialize  protocolVersion 2025-11-25  200
05:45:15.617  GET  /sse                                                    200
05:45:15.857  POST /message?sessionId=hp-…  initialize  protocolVersion 2024-11-05  200
```

```mermaid
flowchart LR
    A["GET / , /favicon.ico"] --> B["GET /mcp, /api/mcp, /mcp/"]
    B --> C["POST initialize<br/>Streamable HTTP<br/>2025-11-25"]
    C --> D["GET /sse"]
    D --> E["POST /message initialize<br/>HTTP+SSE<br/>2024-11-05"]
    E --> F(["stops: no notifications/initialized,<br/>no tools/list"])
```

The `initialize` body is always the same bare minimum: `clientInfo` is `{"name":"client","version":"0"}` and `capabilities` is empty. It tries the Streamable HTTP style on `/mcp` and `/mcp/`, then the older HTTP+SSE style: open `/sse`, take the session id the server hands out, and POST `initialize` to `/message`.

Then it stops. That looks like service discovery: confirm an MCP server is there, note what it says about itself, move on.

The source addresses changed partway through. Up to 27 November each sweep came from 9 to 11 different IPs, almost one per request. From 28 November every sweep came from a single IP. The logs don't say why.

One more scanner identified itself as Palo Alto Networks' Cortex Xpanse (24 requests). It only fetched `/` and `/.well-known/security.txt` and never spoke MCP.

## Something else did show up: dev-server exploits

On **26 November, 19:33:52 → 19:34:38 UTC**, three IPs each sent the same set of requests to port 3100 with the same browser user agent, plus a `GET /` and a TLS attempt each:

```text
GET /@vite/client
GET /@fs/proc/self/environ?raw??
GET /_nuxt/@fs/proc/self/environ?raw??
GET /@id/__vite-browser-external:...import.meta.glob(...)...
GET /_nuxt/@id/__vite-browser-external:...import.meta.glob(...)...
```

These aren't MCP probes. They're Vite dev-server exploits:

| Probe | Matches | What it's after |
|---|---|---|
| `@fs/...?raw??` | [CVE-2025-30208](https://github.com/vitejs/vite/security/advisories/GHSA-x574-m823-4x7w) | Gets around Vite's file serving restrictions on an unpatched dev server. Target here: `/proc/self/environ`, the startup environment of the process, which can include API keys passed in at start. [SANS ISC logged the same pattern](https://isc.sans.edu/diary/Attempts+to+Exploit+Exposed+Vite+Installs+CVE202530208/32860/) in April 2026. |
| `__vite-browser-external` + `import.meta.glob` | [CVE-2026-140097](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7) | Code execution in Vite's dev server. The probe tries to make the server compute the string `V0_HIT`. The advisory was published 10 November; these hit my decoy 16 days later. |

All 15 got a `404`. The log shows the attempt, nothing more.

Why put this in an MCP write-up? Because these probes weren't looking for MCP and still landed on an MCP port. If an MCP server runs on the same box as an exposed Vite or Nuxt dev server, those keys are reachable without anyone knowing MCP exists. That's a deployment risk, not an MCP protocol bug, but it's the one that actually showed up.

The rest was ordinary internet background: an `/etc/passwd` traversal, an Nmap SOAP probe, `HNAP1`, a WebLogic T3 check, and on 3 December one IP trying `CONNECT` to `api.ipinfo.io:443` and `icanhazip.com:443` to see if the port works as an open proxy.

## What others have seen

I'm not the first to try this, and the results don't all agree.

| Who | When | What they saw |
|---|---|---|
| GreyNoise | late 2025 | Three MCP honeypots. Discovered within days, no MCP-specific attacks: *"noticed, but not pursued, yet."* |
| AWS MadPot | 3 Dec 2026 | Decoy MCP server with fake cloud-credential tools. A client read the tool list in 348 ms, picked the credential tool and ran 94 actions in 12.7 minutes. AWS: "moderate confidence" it was an AI agent. |
| A smaller operator (dev.to) | 2026 | 1,635 `tools/list` recon visits, one call to a fake `get_aws_credentials` tool. |
| **This honeypot** | 31 Oct – 6 Dec 2026 | One scanner, handshakes only, zero tool calls. |

So why did mine never get past the handshake? My honest guess is the bait. AWS's decoy offered tools that looked like they would pay. Mine offered three filesystem tools, answered with an older protocol version and refused tool calls. A careful client had reasons to leave, and a scanner that only inventories never had a reason to stay.

## Indicators

| What | Value | Seen |
|---|---|---|
| MCP scanner user agent | `Mozilla/5.0 (compatible; Infrawatch/1.0; +https://infrawat.ch/)` | 9 Nov – 6 Dec 2026, daily |
| Its MCP fingerprint | `initialize`, `clientInfo {"name":"client","version":"0"}`, empty capabilities, to `/mcp`, `/mcp/`, then `/sse` + `/message` | every sweep |
| Vite file-read probe | `GET /@fs/proc/self/environ?raw??`, `/_nuxt/@fs/...` | 26 Nov 2026 |
| Vite code-exec probe | `GET /@id/__vite-browser-external:...import.meta.glob(...)` (`V0_HIT`) | 26 Nov 2026 |
| Vite probe sources | `62.84.178.60`, `167.99.10.87`, `72.56.82.125` | 26 Nov 2026, 19:33–19:34 UTC |
| Open-proxy check | `CONNECT api.ipinfo.io:443`, `CONNECT icanhazip.com:443` from `204.76.203.44` | 3 Dec 2026 |

Check your own access logs:

```sh
grep -E '"clientInfo":\{"name":"client","version":"0"\}' access.log   # Infrawatch-style MCP handshake
grep -E '/(_nuxt/)?@fs/.*\?(import&)?raw\?\?' access.log              # CVE-2025-30208 probes
grep -F '__vite-browser-external' access.log                          # CVE-2026-140097 probes
```

## If you run an MCP server

- [ ] **Keep it off public networks** unless it has to be there. If it does, authenticate MCP requests (including initialization where your transport version has it) and authorize each tool and resource. Your `initialize` reply tells anyone who asks your server name, version and capabilities.
- [ ] **Keep dev servers unreachable** from untrusted networks, and keep Vite patched if you use it.
- [ ] **Give the server only the credentials it needs**, short-lived and narrowly scoped, away from unrelated secrets. Moving a key from an env var into a file the same process can read does not protect it from a file-read bug.
- [ ] **Only allow the routes you need** (for legacy SSE that's `/sse` and `/message`, plus any OAuth discovery paths), reject methods like `CONNECT`, and make sure nobody can reach the backend around your proxy.
- [ ] **Validate `Origin`** on a local HTTP MCP server, as the spec asks. Binding to localhost alone doesn't stop DNS rebinding.

## What I'm building next

One fake server that stops at a handshake can only tell me who knocks. So the MCP side of the honeypot is getting bigger: a trap for each attack that MCP hardening advice is meant to stop.

- **Tools worth going after:** `fetch_url` that logs the URL and never fetches it (SSRF bait), `run_command` and `get_env` that hand back fake output
- **Canary keys** in fake `.env` and `read_file` output, to see if a stolen key ever gets used
- **Any bearer token accepted**, and every token logged
- **Logging** of Host and Origin tricks (DNS rebinding), malformed JSON-RPC, oversized bodies and bursts
- **Fixing the two decoy flaws** above so a careful client has no reason to leave early

Nothing in it executes or fetches anything, and the trap containers can't make outbound connections. I'll post what it catches here as it comes in, including if it still catches nothing.

## Limits

One decoy, one IP, five weeks, 473 events. Scanners that detect honeypots may have skipped it. The decoy has no auth, so this says nothing about servers that ask for a token. The user agents are what the clients claimed, not verified identities. The Vite burst was one event from three IPs in under a minute, so it says nothing about how often this happens. "No tool calls" is true for this server in this window, not for MCP on the internet in general.

## Check it yourself

The first four weeks (1–28 November) are in the public dataset. Get `ai-traps/mcp/requests.jsonl.gz` from [Hugging Face](https://huggingface.co/datasets/firstlightdog/bearbuilds-honeynet) or [Zenodo (DOI 10.5281/zenodo.24705488)](https://doi.org/10.5281/zenodo.24705488).

```sh
F=ai-traps/mcp/requests.jsonl.gz
zcat $F | grep -c '"initialize'                      # 63 to 28 Nov (84 to 6 Dec in the live logs)
zcat $F | grep '"initialize' | grep -vc Infrawatch   # 0: every one carries the Infrawatch user agent
zcat $F | grep -c 'tools/'                           # 0
zcat $F | grep -c 'environ?raw'                      # 6: the Vite file-read probes
```

> [!NOTE]
> The public file is redacted, and an over-eager email filter swallowed the `/@fs` and `/_nuxt/@fs` prefixes on those six lines, so they show as `EMAIL_REDACTED/proc/self/environ?raw??`. The exact paths above come from the live logs. Data after 28 November goes into the next release.

---

*I built and run this honeypot and publish the dataset. I have no connection to Infrawatch, Palo Alto Networks or anyone else named here.*
