# FreeBurp

**A free, open-source web application security testing proxy — written in Rust.**

FreeBurp is an independent, from-scratch implementation of the core workflow that
tools like Burp Suite popularised: an intercepting HTTPS proxy with a request
history, a repeater, a fuzzer (intruder), a passive/active scanner, and encoding
utilities — all driven from a browser-based control panel. It is built on a fast,
memory-safe async Rust core (`tokio` + `hyper` + `rustls`) and ships as a single
binary with **no paid tiers and no feature gates**.

> ⚠️ **Authorised use only.** FreeBurp is a man-in-the-middle interception tool.
> Only use it against systems you own or have **explicit written authorisation**
> to test. Intercepting other people's traffic is illegal in most jurisdictions.
> You are responsible for how you use this software.

---

## Features

| Capability | What it does |
|---|---|
| **Intercepting proxy** | Transparent HTTP + HTTPS proxy. Captures every request/response to a searchable history. |
| **TLS MITM** | Generates a root CA and mints a per-host leaf certificate on the fly, so HTTPS traffic can be decrypted, inspected and modified. |
| **Interception** | Pause requests in flight, edit the raw bytes, then forward or drop them. |
| **Match & Replace** | Regex rules applied automatically to request/response headers or bodies. |
| **Repeater** | Manually resend and tweak any request; see the full raw response. |
| **Intruder** | Automated payload fuzzing with all four attack types: sniper, battering ram, pitchfork, cluster bomb. |
| **Scanner** | Passive checks (security headers, cookie flags, CORS, info disclosure, cleartext Basic auth, reflected input) and active checks (reflected XSS, error-based SQLi). |
| **Decoder** | Base64 / URL / HTML / Hex encode & decode. |
| **Comparer** | Line-level diff of two responses. |
| **Scope** | Restrict scanning/interception to hosts you care about. |

## Architecture

```
                 ┌────────────────────────────────────────────┐
  Browser ──────▶│  Proxy engine  (127.0.0.1:8080)            │──────▶ Target
   (HTTP/HTTPS)  │  tokio · hyper · rustls · rcgen            │        server
                 │  • CONNECT → TLS MITM w/ minted certs       │
                 │  • records every transaction                │
                 └───────────────────┬────────────────────────┘
                                     │ shared state
                 ┌───────────────────┴────────────────────────┐
   You ─────────▶│  Web control panel (127.0.0.1:8081)        │
   (browser UI)  │  REST + polling · serves the SPA           │
                 └────────────────────────────────────────────┘
```

The engine and the UI share one in-process state. The **proxy** may bind to a
routable interface (`--proxy-host 0.0.0.0`) so you can proxy a phone or another
device; the **control panel is always bound to localhost** because it is
unauthenticated.

### How the HTTPS interception works

TLS is designed to stop a middleman from reading traffic, so FreeBurp actively
re-terminates it — exactly like Burp:

1. Your browser sends `CONNECT host:443` to the proxy.
2. FreeBurp answers `200`, then **mints a certificate for `host` signed by its
   own root CA** (cached per host) and completes the TLS handshake with the browser.
3. In parallel it opens its own TLS connection to the real server.
4. It now sits between two TLS tunnels, decrypting on one side and re-encrypting
   on the other.

Your browser only trusts step 2 if you have **installed FreeBurp's CA** into your
trust store. That is the deliberate, one-time setup step below — and it is TLS
working as designed, not a bypass.

## Build

Requires a recent Rust toolchain (2021 edition, tested on Rust 1.94).

```bash
cargo build --release
# binary at target/release/freeburp
```

## Run

```bash
./target/release/freeburp                 # proxy :8080, control panel :8081
./target/release/freeburp -p 9090 -w 9091 # custom ports
./target/release/freeburp --proxy-host 0.0.0.0   # allow other devices to proxy
```

```
OPTIONS:
    --proxy-host <HOST>   Interface for the proxy (default 127.0.0.1)
    -p, --proxy-port <N>  Proxy port (default 8080)
    -w, --web-port <N>    Control panel port, localhost only (default 8081)
    --ca-dir <DIR>        Where to store the CA cert/key (default ./.freeburp)
    -h, --help
```

## Setup (one time)

1. **Point your browser/system HTTP & HTTPS proxy** at `127.0.0.1:8080`
   (or use a proxy-switcher extension like FoxyProxy).
2. **Install the CA certificate** so HTTPS interception is seamless:
   - Download it from `http://127.0.0.1:8081/freeburp-ca.pem`
     (or browse to `http://freeburp` through the proxy).
   - **Firefox:** Settings → Privacy & Security → Certificates → View Certificates
     → Authorities → Import → enable "Trust this CA to identify websites".
   - **Chrome / Edge / OS (Linux):** import into the system trust store, e.g.
     `sudo cp freeburp-ca.pem /usr/local/share/ca-certificates/freeburp.crt && sudo update-ca-certificates`.
   - **macOS:** Keychain Access → System → import → set to "Always Trust".
3. **Open the control panel** at `http://127.0.0.1:8081` and start testing.

> Certificate **pinning** (some mobile/native apps) defeats interception by design —
> the app rejects FreeBurp's cert. That is expected behaviour.

## Using it

- **Proxy** — browse your target; requests stream into the history. Click a row to
  see the raw request/response. Toggle **Intercept** to hold requests and edit them
  before they go out. Send anything to Repeater or Intruder, or run an active scan.
- **Repeater** — set host/port/HTTPS, edit the raw request, hit **Send**.
- **Intruder** — paste a request template, wrap payload positions in `§…§`
  (use **Add § marker** on a selection), pick an attack type, add payload lists,
  and **Start**. Sort results by length/status to spot anomalies.
- **Scanner** — passive findings appear automatically; active scans are launched
  from the Proxy tab on a selected request.
- **Decoder / Comparer** — self-explanatory encoding and diff tools.
- **Options** — regex Match & Replace rules and target scope.

## REST API (control panel)

All under `http://127.0.0.1:8081`:

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/status` | ports, intercept state, counts |
| GET | `/api/history?since=N` | new transaction summaries |
| GET | `/api/history/:id` | full transaction (raw req/resp, base64) |
| DELETE | `/api/history` | clear history |
| GET/POST | `/api/intercept`, `/api/intercept/toggle` | interception state |
| POST | `/api/intercept/:id/forward` · `/drop` | resolve a held request |
| GET/PUT | `/api/rules`, `/api/scope` | match/replace rules & scope |
| GET/DELETE | `/api/findings` | scanner findings |
| POST | `/api/scanner/active` | active scan a transaction |
| POST | `/api/repeater/send` | send a raw request |
| POST | `/api/intruder/run` | run an intruder attack |
| POST | `/api/decoder` · `/api/comparer` | encode/decode & diff |

## Limitations

FreeBurp implements the **core** of a web-testing proxy, not the entirety of a
mature commercial suite. Known gaps: HTTP/2 & HTTP/3 upstream (requests are made
over HTTP/1.1), WebSocket interception, response interception (rules handle
automated response edits), out-of-band (Collaborator-style) detection, session
handling rules, and an extension API. Bodies are fully buffered (not streamed),
which is fine for testing but not for very large downloads. Enabling a
Match & Replace rule text-normalises the affected message, so binary responses
should be tested with response-body rules disabled.

## Legal & non-affiliation

FreeBurp is an independent open-source project. It is **not affiliated with,
endorsed by, or derived from** PortSwigger or Burp Suite; "Burp Suite" is a
trademark of PortSwigger Ltd and is referenced only for comparison.

Licensed under the [MIT License](LICENSE).
