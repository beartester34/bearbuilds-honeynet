# Someone is spraying Flowise's `x-request-from: internal` trick without the login it needs

*Sunny Raghvendra Singh · December 2026 · Data: [Bear Builds Honeynet](https://github.com/beartester34/bearbuilds-honeynet) (CC BY 4.0)*

> [!NOTE]
> **Short version.** Since 23 November 2026 my fake Flowise has received **387 requests from 146 IPs** carrying `x-request-from: internal`, the header behind Flowise's authorization bypass, CVE-2026-30820. Every one was a `GET` for stored credentials, variables or API keys. **None carried a cookie or an `Authorization` header.** The documented bypass needs a logged-in session, so against a Flowise with login turned on these requests fail, patched or not. The requests look like they share one implementation, probably a Node.js script. It's still running: exactly 54 requests a day on 4, 5 and 6 December.

| | |
|---|---|
| **Window** | 23 Nov 2026 00:32 UTC → 7 Dec 2026 08:08 UTC (live trap logs) |
| **Requests with the header** | 387 on the fake Flowise, from 146 IPs; 20 more on the fake Grafana |
| **What they asked for** | `/api/v1/credentials` 153 · `/api/v1/variables` 118 · `/api/v1/apikey` 116 |
| **Methods** | `GET` only, no query strings, no bodies |
| **Cookie / `Authorization` header** | 0 of 387 / 0 of 387 |
| **Trap's answer** | `401` (all 96 in the released 23–28 Nov data) |

---

## The bug they're reaching for

Flowise's server trusted any request that said it came from Flowise's own UI. The [advisory](https://github.com/advisories/GHSA-wvhq-wp8g-c7vq) (GHSA-wvhq-wp8g-c7vq, CVE-2026-30820) puts it plainly: a client that sends `x-request-from: internal` skips the API-key check on `/api/v1/**`. It affects every version up to 3.0.12 and is fixed in **3.0.13**.

There's a catch. The header doesn't switch authentication off; it swaps the API-key check for a session-token check. So the bypass only works for someone who is **already logged in** with a valid session cookie. A request with the header and nothing else gets the same `401` as any other stranger, on a vulnerable version too, as long as login is turned on.

The header itself isn't suspicious. Flowise's shared UI API client adds it to its requests:

```js
// packages/ui/src/api/client.js (FlowiseAI/Flowise)
const apiClient = axios.create({
    baseURL: `${baseURL}/api/v1`,
    headers: {
        'Content-type': 'application/json',
        'x-request-from': 'internal'
    },
    withCredentials: true
})
```

So you can't simply strip or block it at your proxy without breaking the UI. More on what to do instead below.

## What arrived

A representative request (the latest one, host redacted):

```http
GET /api/v1/variables HTTP/1.1
host: <honeypot>
connection: keep-alive
User-Agent: Mozilla/5.0
x-request-from: internal
accept: */*
accept-language: *
sec-fetch-mode: cors
accept-encoding: gzip, deflate
```

A few things stand out:

- **The user agent is just `Mozilla/5.0`.** That isn't what a normal stock browser sends. All 387 requests use it.
- **`accept: */*`, `accept-language: *`, `sec-fetch-mode: cors` and `accept-encoding: gzip, deflate`** match the defaults of Node.js's built-in `fetch` (undici) over plain HTTP, which is what my trap port speaks. A real browser would send a real language list. My guess is a Node.js script with `User-Agent` swapped to `Mozilla/5.0`, though anything can copy those headers.
- **The header order barely varies.** Two orders cover 375 of the 387 requests (203 and 172); they differ only in whether `x-request-from` comes before or after `User-Agent`. Nine more drop `sec-fetch-mode`, and three follow a fourth pattern. That's consistent with one shared implementation.
- **[JA4H](https://github.com/FoxIO-LLC/ja4) prefixes** in the released data (23–28 Nov) fall into three values, led by `ge11nn08*000_b6bf1e5d7dc1` (61 of 96) and `ge11nn08*000_6c6a88ddf8e3` (32).

## How it runs

Most IPs come, ask for all three endpoints in a burst, and leave. **101 of the 146 IPs made exactly three requests.** Within a burst the requests are a median of **0.13 seconds** apart. The order shuffles between bursts, but `credentials`, then `variables`, then `apikey` is the most common (74 bursts).

The daily count bounced around, then rose in early December and held:

```mermaid
xychart-beta
    title "Requests with x-request-from: internal, per day (UTC)"
    x-axis ["23 Nov", "24", "25", "26", "27", "28", "29", "30", "1 Dec", "2", "3", "4", "5", "6"]
    y-axis "requests" 0 --> 60
    bar [16, 1, 6, 27, 27, 20, 16, 18, 13, 27, 42, 54, 54, 54]
```

*7 December is left out because the day wasn't over when I pulled the logs.*

Exactly 54 requests on each of 4, 5 and 6 December, from 17, 18 and 17 IPs. Over the whole window, requests arrived in every hour of the day. That's consistent with automated, scheduled scanning.

It isn't only aimed at Flowise. The same header hit my **fake Grafana** 20 times (`GET /api/v1/credentials`, on 23 and 24 November), and 11 of those 20 IPs also hit the Flowise trap. The same addresses show up elsewhere too: in my current logs, 75 of the 146 IPs also reached my fake n8n and 81 a fake LiteSpeed server. I haven't checked what they sent there.

## How this compares to what others have seen

- **Wiz Research** [described an agent-driven Flowise intrusion](https://www.wiz.io/blog/the-rise-of-agentic-attacks) (Attack A) where initial access was an unauthenticated `POST /api/v1/node-custom-function` with an auth bypass, followed by mass exploitation of other Flowise instances. Nothing in my Flowise logs went to `node-custom-function` in this window, with or without the header.
- **Sekoia** [watched an attacker on an unauthenticated Flowise honeypot](https://www.sekoia.com/blog/a-honeypots-tale-deconstructing-an-attack-on-genai-infrastructure) list chatflows and pull stored credentials. That overlaps with the credential requests here. Their honeypot had no login, and their write-up doesn't mention the header.

My reading: someone added the header from the public advisory to a credential scanner, without the session it depends on. It could also be aimed at Flowise servers with no login at all, where the header doesn't matter. Both are guesses from the request shape, not proof.

## If you run Flowise

1. **Upgrade to 3.0.13 or later**, which fixes CVE-2026-30820. Flowise itself has been [sunset and its repository archived](https://www.techtarget.com/news/greeter-exploit-framework-hides-cloud-theft-on-ai-servers/873828/), so plan a move off it if you can.
2. **Don't expose it to the internet.** Use a private VPN, or an authenticated tunnel or identity-aware proxy, and block direct access to the origin. A public tunnel with no login in front is still exposed.
3. **Turn authentication on.** An open Flowise doesn't need a bypass at all.
4. **Flag cookieless probes instead of stripping the header.** The UI sends it, so blocking it breaks Flowise. A request with `x-request-from: internal` and no cookie at all, hitting `/api/v1/credentials`, `/variables` or `/apikey`, is worth a look. A first visit or an expired session can produce the same thing, so treat it as a heuristic, not proof. A bare `User-Agent: Mozilla/5.0` with `accept-language: *` makes it stronger. It won't catch a real exploit, which carries a valid session cookie.

A minimal nginx example. The `map` goes in the `http {}` block; add the extra `access_log` next to your normal one in the Flowise `server` or `location`, because a more specific `access_log` replaces inherited ones:

```nginx
# http {} block
map "$http_x_request_from:$http_cookie" $xrf_no_cookie {
    default         0;
    "~^internal:$"  1;
}

# inside the Flowise server {} or location {}
access_log /var/log/nginx/access.log combined;
access_log /var/log/nginx/flowise-xrf-no-cookie.log combined if=$xrf_no_cookie;
```

This only logs. It blocks nothing and changes nothing for real users.

## Caveats

- **My trap isn't a real Flowise.** It answers these paths with `401` and serves nothing else, so I can't see what the tool would do after a success.
- **One VPS, one IP.** This is what reached me, not a census.
- **Mostly live logs.** The released [v1.0.0](https://doi.org/10.5281/zenodo.24705488) contains 96 of these requests, dated 23–28 November, under `ai-traps/flowise/`. My live logs have 97 for those days; the release was cut on 28 November, which likely explains the one extra. The rest will be in the next release.
- **The Node.js reading is an inference** from default headers. A script in another language could copy them.

## Reproduce it

From the v1.0.0 release (download `ai-traps/flowise/requests.jsonl.gz` from [Zenodo](https://doi.org/10.5281/zenodo.24705488)):

```python
import gzip, json, collections

paths, ips = collections.Counter(), set()
for line in gzip.open("requests.jsonl.gz", "rt"):
    d = json.loads(line)
    headers = {k.lower(): v for k, v in (d["request"].get("headers") or {}).items()}
    if headers.get("x-request-from") == "internal":
        paths[d["request"]["path"]] += 1
        ips.add(d["ip"])
print(sum(paths.values()), "requests from", len(ips), "IPs", dict(paths))
```

That gives 96 requests from 55 IPs.

If you've seen this traffic elsewhere, or know what tool it comes from, I'd like to hear about it: open an issue on the [repo](https://github.com/beartester34/bearbuilds-honeynet).
