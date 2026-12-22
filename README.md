# QuickTileDNS

Experimental Android app combining the QuickTile Private DNS tile with local DNS filtering and the SparkleDNS VPN service. Android 10 or later.

This project began as a clean source snapshot of the experimental 2.5.8 IPv4 full-tunnel implementation. Version 2.7.3 retains the earlier Sparkle DNS-only routing model. It does not contain the previous repository's history, APKs, signing keys or private update channel. The existing Android application ID is retained for compatibility; installing a test APK over an existing app still requires a matching signing certificate.

## Functions

- Private DNS quick settings tile and existing QuickTile settings.
- NextDNS (enter your own profile hostname), Quad9 and other supported resolvers.
- DNS-over-TLS (DoT) only, with certificate validation and no unencrypted transport fallback. Native Android Private DNS is retained when the local filter VPN is stopped.
- Local filter lists, allowlist and DNS query history, without a separate filtering server.
- After an actual transport error, the single bounded retry uses a fresh authenticated TLS socket, even if a different pool lane is leased. Idle sockets are replaced on next use after 10 seconds for ordinary DoT and 10 seconds for encrypted bootstrap. Two reused-stream EOFs within two minutes shorten only the ordinary DoT limit to five seconds for five minutes after the last EOF; no periodic keepalive traffic. Successful DoT transport retries are counted separately from bootstrap recoveries and DNS outcomes. Opt-in diagnostics distinguish local deadline cancellation, socket timeouts, EOF, socket I/O, protocol errors, TLS failures, and idle/connection age without logging hostnames or exception text. Bootstrap failures identify only the two fixed Quad9 endpoints and successful bootstrap recoveries are counted separately; the 1300 ms per-attempt and 4500 ms overall ceilings remain unchanged.
- Authenticated SERVFAIL responses are forwarded without automatic retransmission or TLS teardown; repeated identical ordinary failures may be cached for two seconds. A separate rate-limited health probe distinguishes a DNS name failure from a resolver outage; diagnostics separately count upstream, cached and coalesced SERVFAIL replies, identifying intentional dnscheck.tools DNSSEC tests and RFC 8914 DNSSEC EDE codes when supplied. All distinct EDE codes in authenticated SERVFAIL replies are separately counted by source, with IANA numeric codes and fixed labels, including explicit unknown/private codes. Missing OPT, OPT without EDE, malformed and truncated replies are distinguished. Provider free text is not stored. Unknown causes remain unknown; no DNSSEC or response behavior is changed.
- Diagnostic summary separates intentional DNSSEC test rejections, other failed lookups, and failed internal connection attempts. Raw failure counts and SERVFAIL source/reason details remain available. Contradictory EDE and local/transport errors are never hidden as expected test rejections.
- Sparkle-style DNS-only VPN: the virtual DNS host (10.111.222.2/32) and known dedicated public resolver IPv4 host routes are routed through it. Local UDP and TCP DNS are supported; ordinary IPv4 HTTPS and other Internet traffic use Android's own networking.
- The VPN does not enable IPv6. Device checks verify the IPv6 restriction in the tested environment; do not infer universal IPv6 leak protection from emulator results alone.
- DNS-only scope: known dedicated public resolver addresses and known encrypted-DNS hostnames are guarded, but apps using unknown external IPv4 resolver addresses or HTTPS endpoints can still bypass local DNS filtering. This is not a full Internet VPN or an app firewall.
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

Debug APKs are for testing, not production releases. The DNS-only restoration is experimental; emulator tests and actual Samsung/Android network-change, DNS, IPv6 and recovery tests are required before claiming leak protection or release readiness.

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
