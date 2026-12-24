"""Offline regression checks for security invariants of the shipping source tree."""
from pathlib import Path
import re
import xml.etree.ElementTree as ET

app = Path('app/src/main')
sparkle = Path('sparkle/src/main')
dns = sparkle / 'java/cc/skysparkle/sparkledns'
platform = app / 'java/com/rbn/qtsettings/platform'
android = '{http://schemas.android.com/apk/res/android}'
errors = []

def check(condition, message):
    if not condition:
        errors.append(message)

for root in (app, sparkle):
    manifest = ET.parse(root / 'AndroidManifest.xml').find('application')
    if root == app:
        check(manifest.get(android+'usesCleartextTraffic') == 'false', 'Cleartext opt-out missing')
    for item in manifest:
        name = item.get(android+'name', '')
        if item.get(android+'exported') == 'true' and name != '.MainActivity':
            check(item.get(android+'permission') in ('android.permission.INTERACT_ACROSS_USERS_FULL',
                'android.permission.BIND_QUICK_SETTINGS_TILE'), 'Check exported component ' + name)
        if name.endswith(('UpdateJob', 'DohVpnService', 'FileProvider')):
            check(item.get(android+'exported') == 'false', 'Private component exposed ' + name)
    for path in (root/'java').rglob('*.kt'):
        code = path.read_text()
        # The VPN-owning UID must never issue an unbound raw resolver request.
        check('DnsResolver' not in code or not re.search(r'\.\s*(?:rawQuery|query)\s*\(\s*null\s*,', code),
              'Review unbound raw DNS request in ' + str(path))
        for pattern in (r'github_pat_[A-Za-z0-9_]{20}', r'ghp_[A-Za-z0-9]{30}', r'BEGIN .*PRIVATE KEY',
                        r'\.hostnameVerifier\s*[{(]', r'\.setDefaultSSLSocketFactory\('):
            check(not re.search(pattern, code), 'Review credential or TLS policy in ' + str(path))

check(ET.parse(app/'AndroidManifest.xml').find('application').get(android+'allowBackup') == 'false',
      'Android backup re-enabled')
for name in ('backup_rules', 'data_extraction_rules'):
    root = ET.parse(app / ('res/xml/'+name+'.xml')).getroot()
    targets = [root] if name == 'backup_rules' else [root.find('cloud-backup'), root.find('device-transfer')]
    for target in targets:
        excluded = {item.get('domain') for item in target.findall('exclude') if item.get('path') == '.'}
        check({'sharedpref', 'file', 'database', 'root', 'external', 'device_sharedpref',
               'device_file', 'device_database', 'device_root'} <= excluded and not target.findall('include'),
              'Unexpected backup scope ' + name)
for path in Path('.github/workflows').glob('*.yml'):
    for action in re.findall(r'uses:\s+([^\s]+)', path.read_text()):
        check(bool(re.fullmatch(r'[^@]+@[0-9a-f]{40}', action)), 'Unpinned action in ' + str(path))
paths = list(ET.parse(app/'res/xml/update_paths.xml').getroot())
check(len(paths) == 1 and paths[0].tag == 'cache-path' and paths[0].get('path') == 'verified-update/',
      'Installer can read outside verified-update')

for path, terms in {
    dns/'DohClient.kt': ['if (!provider.isDot) throw IOException', 'DotTransport(provider.name, protectSocket', 'bootstrap.value.resolve(provider.name, budget)', 'if (!protect(socket)) throw IOException'],
    dns/'DotTransport.kt': ['DotTransport("dns.quad9.net", protect, { ips }, diagnosticStage = "bootstrap-transport", laneCount = 1,\n        idleLimitMs = DOT_BOOTSTRAP_MAX_IDLE_MS)', 'ProtectedSocketFactory(protect).createSocket()', 'endpointIdentificationAlgorithm = "HTTPS"', 'serverNames = listOf(SNIHostName(host))', 'fresh.startHandshake()', 'lock.tryLock(remaining(), TimeUnit.MILLISECONDS)'],
    dns/'Prefs.kt': ['fun provider(host: String): DohProvider? = ResolverCatalog.dot(host)', 'fun selectedDohProvider(): DohProvider? = null', 'transport == DnsTransport.DOT'],
    dns/'DohVpnService.kt': ['if (!candidate.isDot) return LiveResolverSwitch.UNSUPPORTED', 'if (!provider.isDot) {',
                             'return if (provider.isDot && prefs.dohFallback) DohFallbackPlan.provider(provider.name, prefs.dohFallbackUrl) else null'],
    # DoT stays the primary transport. The DoH emergency path is HTTPS only, uses
    # protected sockets, resolves only its own host and never follows redirects.
    dns/'DohFallback.kt': ['requireNotNull(provider.url.toHttpUrlOrNull()?.takeIf { it.isHttps })', '.socketFactory(ProtectedSocketFactory(protect))',
                           '.proxy(Proxy.NO_PROXY)', '.followRedirects(false)', '.followSslRedirects(false)', '.retryOnConnectionFailure(false)',
                           'if (!hostname.equals(host, ignoreCase = true)) throw UnknownHostException', 'it.url.toHttpUrlOrNull()?.port == 443',
                           'DnsMessage.question(body) != DnsMessage.question(query)'],
    dns/'Ddns.kt': ['ListDns(context)', '.followRedirects(false)', '.followSslRedirects(false)', '.proxy(Proxy.NO_PROXY)', 'url.isHttps', 'https://www.duckdns.org/update'],
    dns/'ReleaseSource.kt': ['.dns(ListDns(', '.followRedirects(false)', 'https://api.github.com/repos/$repository/contents/'],
    dns/'Blocklist.kt': ['.dns(ListDns(', '.followSslRedirects(false)', '!address.isHttps'],
    platform/'update/AppUpdates.kt': ['verifiedPayload(text, key)', 'latest.verify(part, identity(installed), identity(apk))'],
    platform/'update/UpdatePolicy.kt': ['candidate.signer == installed.signer', 'code > installed.code', '== digest'],
    platform/'backup/BackupCipher.kt': ['AES/GCM/NoPadding', 'PBKDF2WithHmacSHA256']
}.items():
    source = path.read_text()
    for term in terms:
        check(term in source, 'Review required control in ' + str(path) + ' (' + term + ')')
    check('Dns.SYSTEM' not in source and 'InetAddress.getByName(' not in source, 'System fallback in ' + str(path))
check('class OkHttpTransport' not in (dns/'DohClient.kt').read_text(), 'HTTP DNS transport reintroduced')
# A retry MUST not reuse another idle TLS socket after a failed exchange.
dot = (dns/'DotTransport.kt').read_text()
check('exchange(message, timeoutMs, forceFresh = true, avoid = previous)' in dot and
      'exchange(message, timeoutMs, forceFresh = false)' in dot and
      'lane.select(token, forceFresh, adaptiveIdle?.limitMs() ?: baseIdleLimitMs)' in dot and
      'DOT_MAX_IDLE_MS = 10_000L' in dot and
      'DOT_BOOTSTRAP_MAX_IDLE_MS = 10_000L' in dot and
      'idle >= idleLimitMs' in dot and
      'idle >= effectiveIdleLimitMs' in dot and
      'if (diagnosticStage == "transport") DotIdlePolicy(idleLimitMs) else null' in dot,
      'DoT retry or idle-connection safety policy changed')
# Require the full IPv4 route and independent forwarding paths. No split
# routing or apps excluded, DNS/53 only goes to the local resolver.
service = (dns/'DohVpnService.kt').read_text()
check('setMetered(false)' not in service, 'VPN must not report mobile data as unmetered')
# Always-on VPN: only the system start (BIND_VPN_SERVICE, not exported) may record a
# request from the saved configuration; any other start without a request stays closed.
check('if (requestedId == null && intent?.action == VpnService.SERVICE_INTERFACE) {' in service and
      'android:exported="false" android:foregroundServiceType="systemExempted" android:permission="android.permission.BIND_VPN_SERVICE"' in
      (sparkle / 'AndroidManifest.xml').read_text(), 'Always-on start must be limited to the system VPN binding')
check(re.findall(r'\.addRoute\(([^\n]*)\)', service) == ['DNS_ADDRESS, 32', '"0.0.0.0", 0'],
      'Expected virtual DNS and full IPv4 default route')
check('fullIpv4Route(links)' in service and 'it.isDefaultRoute' in service and
      'it.destination.address is java.net.Inet4Address' in service,
      'Activation must validate full IPv4 route')
check('Ipv4UdpForwarder(protectUdp' in service and service.count('Ipv4TcpForwarder(') == 2,
      'Independent TCP DNS and ordinary IPv4 forwards missing')
check('datagram.dstPort == 53 && datagram.payload.isNotEmpty()) dispatch(datagram)' in service and
      'if (segment.dport == 53) resolver.dnsTcp.forward(segment)' in service and
      'DnsEgressPolicy.blockUdp(datagram.dstIp, datagram.dstPort)' in service,
      'Local DNS/egress guard missing')
check('allowFamily(OsConstants.AF_INET6)' not in service and
      service.count('addDisallowedApplication(') == 1 and
      'runCatching { builder.addDisallowedApplication(pkg) }' in service and
      'internal val VPN_APP_EXCLUSIONS = setOf("com.surfshark.vpnclient.android")' in service and
      'addAllowedApplication(' not in service and
      'allowBypass(' not in service, 'IPv6 or split-routing bypass enabled')
tcp = (dns/'Ipv4TcpForwarder.kt').read_text()
udp = (dns/'Ipv4UdpForwarder.kt').read_text()
check('if (!protect(socket))' in tcp and 'DnsEgressPolicy.blockTcp' in tcp and
      'if (!protect(created))' in udp and 'packet.dstPort == 53' in udp and
      'DnsEgressPolicy.blockUdp' in udp, 'Protected IPv4 socket / egress policy missing')

if errors:
    raise SystemExit('\n'.join(errors))
print('Checked manifest, backup boundaries, update trust, TLS, DNS and credential rules')
