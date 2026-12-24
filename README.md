# QuickTileDNS

Experimental Android app combining the QuickTile Private DNS tile with local DNS filtering and the SparkleDNS VPN service. Android 10 or later.

This project began as a clean source snapshot of the experimental 2.5.8 IPv4 full-tunnel implementation. Version 2.7.22 is an experimental full IPv4 tunnel based on 2.7.8. When the encrypted resolver cannot answer, it serves the last authenticated answer for up to six hours with a 30-second TTL (RFC 8767 serve-stale) instead of SERVFAIL; when such an answer exists, the app waits at most 1.8 s for the resolver and keeps refreshing that name in the background. A SERVFAIL that reports an unreachable authority (EDE 22/23) is also replaced by the stale answer; DNSSEC and policy failures never are. DNS-over-TLS stays the primary transport; when it fails, the same resolver is asked over DNS-over-HTTPS (RFC 8484, HTTPS on port 443, protected sockets, no redirects, never plain DNS) until DoT answers again; after the first DoT failure new lookups ask DoH first, also when the local DoT queue is full. This DoH emergency path is on by default, can be switched off on the filter settings page, accepts an own HTTPS endpoint (well-known public DoH hosts get fixed addresses, others are resolved at session start and remembered, so a second provider still works while the primary refuses this client) and is part of the filter backup. If Android kills only the native-DNS recovery helper process, the VPN keeps running for up to 10 s while the system restarts it, instead of disconnecting at once; every disconnect is logged with its reason. Android "Always-on VPN" with "Block connections without VPN" is supported: the system restarts the tunnel after boot, crash or update from the saved configuration, and no traffic passes while it is down. With lockdown active, a switch to native DNS (for example by Wi-Fi automation) is refused instead of ending the tunnel, because Android would block every connection. The release APK is published only after every validation job passed. Outbound IPv4 TCP connects get one 15-second budget and are retried every 0.5 s while the network is unreachable, so a short mobile outage no longer resets new connections after 5 s. It also retries lost DoT streams a few more times within the unchanged request deadline, keeps idle IPv4 TCP connections for 30 minutes, waits up to 30 minutes with zero-window probes when an app stops reading (instead of resetting after 30 s), resends unacknowledged download segments with backoff for about 31 s, and replaces the least recently used connection when a table is full. Samsung physical-device stability has not yet been established. It does not contain the previous repository's history, APKs, signing keys or private update channel. The existing Android application ID is retained for compatibility; installing a test APK over an existing app still requires a matching signing certificate.

## Functions

- Physical-network loss only retires protected sockets using a source address proven lost, or all protected sockets when no physical network survives. Normal TCP flows on a surviving Wi-Fi/mobile network and local TCP DNS are not reset. Affected TCP flows receive RST instead of silently hanging; the TUN and encryption policy stay unchanged. Fixed-category route diagnostics distinguish selective and total loss. Address sharing or a missing callback cannot prove a socket's bearer, so ordinary socket errors/deadlines still handle uncertain paths.
- Ordinary DoT admission limits 12 active data attempts and 4 concurrent TCP/TLS handshakes (2 handshakes following clustered independent socket-path failures). Handshake permits are released once TLS is authenticated; retries share permits fairly and cannot starve ordinary queries. Endpoint health is an advisory preference with bounded cooldown, not a blocking gate. Existing authenticated streams remain usable, and simultaneous endpoint degradation cannot block the independent health probe. Local deadlines and stale-stream disconnects do not downgrade endpoint health; local admission may be retried once within the existing request budget without forcing a fresh connection. Bootstrap and total DNS deadline remain unchanged.
- Coalesced transport failures retain their resolver origin without extra requests or false authenticated SERVFAIL. TCP receive windows now reflect bounded retained upload data, suppress duplicate/replayed segments and reopen as data drains; a stuck protected write terminates only its flow. Opt-in ChatGPT block diagnostics retain known public hostnames and matching plain filter titles; dynamic names are grouped and exact names remain available in optional local history.
- Ordinary DoT TCP connection attempts reserve time for the existing single fresh retry on a different address when available; the 4500 ms end-to-end ceiling and Quad9 bootstrap configuration are unchanged. Connection-phase diagnostics use address-slot numbers, not actual addresses.
- Empty EDNS0 OPT is added only to eligible diagnostic test queries and internal control probes to check whether the provider returns EDE. Existing EDNS and DNSSEC flags are untouched; ordinary queries are forwarded unchanged. Leak-test authenticated SERVFAIL is a separate subset of other SERVFAIL (not assumed harmless).

- Private DNS quick settings tile and existing QuickTile settings.
- NextDNS (enter your own profile hostname), Quad9 and other supported resolvers.
- DNS-over-TLS (DoT) only, with certificate validation and no unencrypted transport fallback. Native Android Private DNS is retained when the local filter VPN is stopped.
- Local filter lists, allowlist and DNS query history, without a separate filtering server.
- After an actual transport error, the single bounded retry uses a fresh authenticated TLS socket, even if a different pool lane is leased. Idle sockets are replaced on next use after 10 seconds for ordinary DoT and 10 seconds for encrypted bootstrap. Two reused-stream EOF or socket I/O disconnects within two minutes shorten only the ordinary DoT limit to five seconds for five minutes after the last EOF; no periodic keepalive traffic. Successful DoT transport retries are counted separately from bootstrap recoveries and DNS outcomes. Opt-in diagnostics distinguish local deadline cancellation, socket timeouts, EOF, socket I/O, protocol errors, TLS failures, and idle/connection age without logging hostnames or exception text. Bootstrap failures identify only the two fixed Quad9 endpoints and successful bootstrap recoveries are counted separately; the 1300 ms per-attempt and 4500 ms overall ceilings remain unchanged.
- Authenticated SERVFAIL responses are forwarded without automatic retransmission or TLS teardown; repeated identical ordinary failures may be cached for two seconds. A separate rate-limited health probe distinguishes a DNS name failure from a resolver outage; diagnostics separately count upstream, cached and coalesced SERVFAIL replies, identifying intentional dnscheck.tools DNSSEC tests and RFC 8914 DNSSEC EDE codes when supplied. All distinct EDE codes in authenticated SERVFAIL replies are separately counted by source, with IANA numeric codes and fixed labels, including explicit unknown/private codes. Missing OPT, OPT without EDE, malformed and truncated replies are distinguished. Provider free text is not stored. Unknown causes remain unknown; no DNSSEC or response behavior is changed.
- Diagnostic summary separates intentional DNSSEC test rejections, other failed lookups, and failed internal connection attempts. Raw failure counts and SERVFAIL source/reason details remain available. Contradictory EDE and local/transport errors are never hidden as expected test rejections.
- Full IPv4 VPN: 0.0.0.0/0 and the virtual DNS host (10.111.222.2/32) route through the TUN. All IPv4 UDP/TCP port 53 uses local filtering and authenticated DoT; ordinary TCP/UDP uses protected sockets. TCP upload and download run independently, UDP sends are queued separately, and physical-network loss retires old forwarding sockets.
- The VPN does not enable IPv6. Device checks verify the IPv6 restriction in the tested environment; do not infer universal IPv6 leak protection from emulator results alone.
- Egress policy: dedicated public resolver addresses, port 853 and known visible encrypted-DNS hostnames are guarded. UDP/443 is rejected promptly so compatible clients fall back to TCP/TLS; QUIC-only apps may fail. Unknown HTTPS/DoH endpoints and ECH cannot reliably be classified. This local VPN does not change the public IP address. IPv4 fragments and other IP protocols are not forwarded, and no kill switch is installed.
- No kill switch. The VPN releases its routes on manual stop or permanent failure and attempts to restore the prior native DNS selection. Android/user settings may independently affect connectivity.
- DDNS is optional; no domain or token is preconfigured.
- The public updater checks once per week by default (Wi-Fi only by default); manual checks remain available. No GitHub token is sent to CB666999/QuickTileDNS. A distributor may override the channel with `-PupdateRepository=owner/repository` (private token required) or disable it with an empty property. The update channel needs a signed latest.sig on quicktile-updates and an APK at the referenced immutable commit; only signed upgrades with matching package, signer and SHA-256 are accepted. No untested build is published automatically.

## Build and verification

Use JDK 25 and the Android SDK requested in `app/build.gradle.kts`. Run:

```sh
python3 scripts/check_security.py
python3 -m unittest discover -s scripts -p 'test_weekly.py'
./gradlew :sparkle:testDebugUnitTest :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest
```

GitHub Actions runs two independent DoT emulator validations, a native strict-DNS control and physical handover checks. The short PR workflow retains route, real HTTPS, local filter, TCP DNS, independent-UID, parallel queries, capture and recovery checks.

Debug APKs are for testing, not production releases. The full IPv4 implementation is experimental; emulator tests and actual Samsung/Android network-change, DNS, IPv6 and recovery tests are required before claiming leak protection or release readiness.

## Upstream and licensing

This modified project incorporates [Quick-Tile Settings](https://github.com/RBN-Apps/Quick-Tile-Settings) and [SparkleDNS](https://github.com/kalarina-bit/Sparkledns). It is not an official release of either upstream. See the included GPL-3.0 license, `sparkle/LICENSE`, and upstream attribution. Original third-party copyright and license notices are preserved.

### Strict DNS recovery regression verification

A complete GitHub validation run must pass the Android build, instrumentation suite,
independent native strict-DNS control, and two independent emulator runs for
DoT. The emulator checks require a fresh, uncached IPv4 DNS response
within 30 seconds after VPN stop and after simulated client loss. A restored
settings value alone does not count as recovery: Android must validate the
physical network. Do not disable strict DNS, introduce cleartext fallback,
relax the timeout, or bypass any IPv6/security assertions to make a run green.

The GitHub debug artifact is a test build, not a signed production release.
The release artifact is unsigned and must be signed with a controlled release
keystore before installation. Debug signing cannot replace an existing app
installed under a different signing certificate.
