# QuickTileDNS

Experimental Android app combining the QuickTile Private DNS tile with local DNS filtering and the SparkleDNS VPN service. Android 10 or later.

This is a clean source snapshot of the experimental IPv4 full-tunnel implementation based on 2.5.8. It does not contain the previous repository's history, APKs, signing keys or private update channel. The existing Android application ID is retained for compatibility; installing a test APK over an existing app still requires a matching signing certificate.

## Functions

- Private DNS quick settings tile and existing QuickTile settings.
- NextDNS (enter your own profile hostname), Quad9 and other supported resolvers.
- Select DNS-over-TLS (DoT) or DNS-over-HTTPS (DoH) per provider in the add/edit hostname dialog under Anbieter & Tile or in System und Sicherung while the local VPN is stopped. The previous automatic defaults are preserved; other providers require a validated HTTPS URL and IPv4 bootstrap for DoH. Switching transports retains custom endpoints and does not change native Android Private DNS outside the VPN. There is no unencrypted transport fallback.
- Local filter lists and allowlist, without a separate filtering server.
- Experimental IPv4 full tunnel with local UDP/TCP DNS interception and protected forwarding; IPv6 is blocked while the VPN is active.
- Known external encrypted DNS endpoints and DNS-over-TLS are blocked while active. Arbitrary app-owned DoH over ordinary HTTPS cannot be completely distinguished.
- No kill switch. The VPN releases its routes on manual stop or permanent failure and attempts to restore the prior native DNS selection. Android/user settings may independently affect connectivity.
- DDNS is optional; no domain or token is preconfigured.
- The private updater is inactive by default. A distributor can opt in with `-PupdateRepository=owner/repository`; use only a trusted build/release channel. Tokens are bound to that repository and stored using Android Keystore.

## Build and verification

Use JDK 25 and the Android SDK requested in `app/build.gradle.kts`. Run:

```sh
python3 scripts/check_security.py
python3 -m unittest discover -s scripts -p 'test_weekly.py'
./gradlew :sparkle:testDebugUnitTest :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest
```

GitHub Actions runs two independent emulator validations for each of DoT and DoH.

Debug APKs are for testing, not production releases. The full-tunnel transport is experimental; emulator tests and actual Samsung/Android network-change, DNS, IPv6 and recovery tests are required before claiming leak protection or release readiness.

## Upstream and licensing

This modified project incorporates [Quick-Tile Settings](https://github.com/RBN-Apps/Quick-Tile-Settings) and [SparkleDNS](https://github.com/kalarina-bit/Sparkledns). It is not an official release of either upstream. See the included GPL-3.0 license, `sparkle/LICENSE`, and upstream attribution. Original third-party copyright and license notices are preserved.

### Strict DNS recovery regression verification

A complete GitHub validation run must pass the Android build, instrumentation suite,
independent native strict-DNS control, and two independent emulator runs each for
DoT and DoH. The emulator checks require a fresh, uncached IPv4 DNS response
within 30 seconds after VPN stop and after simulated client loss. A restored
settings value alone does not count as recovery: Android must validate the
physical network. Do not disable strict DNS, introduce cleartext fallback,
relax the timeout, or bypass any IPv6/security assertions to make a run green.

The GitHub debug artifact is a test build, not a signed production release.
The release artifact is unsigned and must be signed with a controlled release
keystore before installation. Debug signing cannot replace an existing app
installed under a different signing certificate.
