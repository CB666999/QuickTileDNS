# Extended audit (2.5.16)
 
This audit extends the normal validation, not a replacement for it.
No product switches, route-policy changes or kill switch are introduced.
 
| Area | GitHub acceptance checks |
| --- | --- |
| Build and release | App and Sparkle unit tests, debug and unsigned release builds, APK alignment and metadata |
| UI / linkage | Full existing API 35 instrumentation suite plus selected navigation, provider CRUD, DNS history, launcher shortcut, automation and Wi-Fi rule tests on API 30 and 33 |
| Encrypted DNS | Existing two DoT and two DoH full-tunnel lanes and native strict-DNS control; extended actual provider switches for AdGuard, Cloudflare, NextDNS and Quad9, both protocols, two rounds; real encrypted IPv4 answer per configuration |
| Local filtering | A, AAAA and HTTPS queries sent to external resolver address, locally blocked and recorded for each provider/protocol; normal suite also checks TCP DNS, filter imports and grouped history |
| Recovery | Existing strict DNS native recovery and simulated process loss checks; two physical Wi-Fi/mobile transitions in each direction and mobile DoH / Wi-Fi Off automation |
| Network security | Existing emulated packet capture controls, cleartext DNS probes, external encrypted DNS endpoint blocks, IPv6 blocking, TLS policy, manifest and backup boundaries |
| Stability | 16 resolver starts/switches, two handover rounds, existing 200-query workload in four device jobs with CPU/memory guard and battery proxy |
 
The new provider and handover jobs require explicit completion markers; an ignored test does not count as passing. The original security lanes remain mandatory. No real Samsung hardware, carrier, arbitrary private DoH endpoint or complete packet capture over emulator Wi-Fi is covered. Arbitrary app-owned DoH over ordinary HTTPS cannot be universally detected. No kill switch means no VPN protection guarantee when the user explicitly stops it or the tunnel is permanently absent. Device battery readings are emulator proxies, not physical measurements. Do not treat a green build as proof beyond the tested cases; report skipped tests, failures, and these limits.
