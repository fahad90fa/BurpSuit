# FreeBurp

**A free, open-source web application security testing proxy — native desktop app, written in Rust.**

FreeBurp is an independent, from-scratch implementation of the core workflow that
tools like Burp Suite popularised: an intercepting HTTPS proxy with a request
history, a repeater, a fuzzer (intruder), a passive/active scanner, and encoding
utilities. It runs as a **native desktop window** (egui) on Linux, macOS and
Windows, built on a fast, memory-safe async Rust core (`tokio` + `hyper` +
`rustls`), and ships as a single binary with **no paid tiers and no feature gates**.

> ⚠️ **Authorised use only.** FreeBurp is a man-in-the-middle interception tool.
> Only use it against systems you own or have **explicit written authorisation**
> to test. Intercepting other people's traffic is illegal in most jurisdictions.
> You are responsible for how you use this software.

---

## Features

| Capability | What it does |
|---|---|
| **Native desktop GUI** | A real egui window (not a web page): tabbed UI for every tool. `--headless` falls back to a browser panel for servers with no display. |
| **Intercepting proxy** | Transparent HTTP + HTTPS proxy. Captures every request/response to a searchable history. |
| **TLS MITM** | Generates a root CA and mints a per-host leaf certificate on the fly, so HTTPS traffic can be decrypted, inspected and modified. |
| **Interception** | Pause requests in flight, edit the raw bytes, then forward or drop them. |
| **Match & Replace** | Regex rules applied automatically to request/response headers or bodies (binary bodies are preserved). |
| **Repeater** | Manually resend and tweak any request; see the full raw response. |
| **Intruder** | Automated payload fuzzing with all four attack types: sniper, battering ram, pitchfork, cluster bomb. |
| **Scanner** | Passive checks (security headers, cookie flags, CORS, info disclosure, cleartext Basic auth, reflected input) and active checks (reflected XSS, error-based SQLi). |
| **Decoder / Comparer** | Base64 / URL / HTML / Hex encode & decode, and a line-level response diff. |
| **Upstream proxy** | Chain outbound traffic through another proxy — for corporate/locked-down networks or to stack with other tools. |
| **Scope** | Restrict scanning/interception to hosts you care about. |

## Architecture

```
                 ┌────────────────────────────────────────────┐
  Browser ──────▶│  Proxy engine  (127.0.0.1:8080)            │──────▶ Target
   (HTTP/HTTPS)  │  tokio · hyper · rustls · rcgen            │        server
                 │  • CONNECT → TLS MITM w/ minted certs       │
                 │  • records every transaction                │
                 └───────────────────┬────────────────────────┘
                                     │ shared in-process state
                 ┌───────────────────┴────────────────────────┐
   You ─────────▶│  Native desktop GUI (egui)                 │
                 │  or  --headless web panel (127.0.0.1:8081) │
                 └────────────────────────────────────────────┘
```

The engine and the UI share one in-process state. By default a native window
opens and drives the engine directly. The **proxy** may bind to a routable
interface (`--proxy-host 0.0.0.0`) so you can proxy a phone or another device;
when it does, it refuses to relay to loopback so it can't expose local services.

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
trust store (the one-time setup below). This is TLS working as designed, not a bypass.

## Build

Requires a recent Rust toolchain (2021 edition, tested on Rust 1.94). On Linux the
GUI needs the usual desktop libraries (X11/Wayland + OpenGL), which are present on
any normal desktop install.

```bash
cargo build --release
# binary at target/release/freeburp
```

## Run

```bash
./target/release/freeburp                 # opens the native desktop window
./target/release/freeburp --headless      # no display? serve the web panel on :8081
./target/release/freeburp -p 9090         # custom proxy port
./target/release/freeburp --proxy-host 0.0.0.0        # let other devices proxy through you
./target/release/freeburp --upstream 10.0.0.1:3128    # chain through another proxy
```

```
OPTIONS:
    --proxy-host <HOST>     Interface for the proxy (default 127.0.0.1; 0.0.0.0 for other devices)
    -p, --proxy-port <N>    Proxy port (default 8080)
    -w, --web-port <N>      Control-panel port for --headless, localhost only (default 8081)
    --upstream <HOST:PORT>  Route outbound traffic through another proxy
    --ca-dir <DIR>          Where to store the CA cert/key (default ./.freeburp)
    --headless              Run the web control panel instead of the desktop GUI
    -h, --help
```

> **On the target reachability:** FreeBurp talks directly to whatever host you
> browse to, so it works against any real website you are authorised to test. If
> you run it inside a restricted network that only allows egress through a proxy,
> point `--upstream` at that proxy and traffic will be tunnelled through it.

## Setup (one time)

1. **Point your browser/system HTTP & HTTPS proxy** at `127.0.0.1:8080`
   (or use a proxy-switcher extension like FoxyProxy).
2. **Install the CA certificate** so HTTPS interception is seamless. It is written
   to the `--ca-dir` (default `./.freeburp/freeburp-ca.pem`); you can also fetch it
   by browsing to `http://freeburp` through the proxy.
   - **Firefox:** Settings → Privacy & Security → Certificates → View Certificates
     → Authorities → Import → trust it to identify websites.
   - **Chrome/OS (Linux):** `sudo cp freeburp-ca.pem /usr/local/share/ca-certificates/freeburp.crt && sudo update-ca-certificates`.
   - **macOS:** Keychain Access → System → import → "Always Trust".
3. **Browse your authorised target** and start testing.

> Certificate **pinning** (some mobile/native apps) defeats interception by design —
> the app rejects FreeBurp's cert. That is expected behaviour.

## Using it

- **Proxy** — browse your target; requests stream into the history. Click a row to
  see the raw request/response. Toggle **Intercept** to hold requests and edit them
  before they go out. Send anything to Repeater or Intruder, or run an active scan.
- **Repeater** — set host/port/HTTPS, edit the raw request, hit **Send**.
- **Intruder** — paste a request template, wrap payload positions in `§…§`, pick an
  attack type, add payload lists, and **Start**. Watch length/status to spot anomalies.
- **Scanner** — passive findings appear automatically; active scans launch from the
  Proxy tab on a selected request.
- **Decoder / Comparer** — encoding tools and a response diff.
- **Options** — upstream proxy, regex Match & Replace rules, and target scope.

## Security & robustness notes

- The control panel (`--headless`) is unauthenticated and bound to localhost only;
  it validates the `Host` header to defeat DNS-rebinding.
- Buffered request/response bodies are capped (64 MB) to prevent memory exhaustion
  and to terminate never-ending streams; larger downloads are refused.
- Match & Replace preserves binary bodies: header rules never touch the body, and
  body rules operate on raw bytes.

## Limitations

FreeBurp implements the **core** of a web-testing proxy, not the entirety of a
mature commercial suite. Known gaps: HTTP/2 & HTTP/3 upstream (requests are made
over HTTP/1.1), WebSocket interception, response interception (rules handle
automated response edits), out-of-band (Collaborator-style) detection, and an
extension API. The active scanner uses simple signature heuristics and can produce
tentative findings — verify by hand. Bodies are fully buffered (capped at 64 MB),
which suits testing but not very large downloads.

## Legal & non-affiliation

FreeBurp is an independent open-source project. It is **not affiliated with,
endorsed by, or derived from** PortSwigger or Burp Suite; "Burp Suite" is a
trademark of PortSwigger Ltd and is referenced only for comparison.

Licensed under the [MIT License](LICENSE).
