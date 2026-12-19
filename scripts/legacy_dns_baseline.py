"""Transplant the current DNS audit into the exact legacy source, not its VPN implementation."""
from pathlib import Path

path = Path("app/src/androidTest/java/com/rbn/qtsettings/SparkleDnsInstrumentedTest.kt")
legacy = Path("baseline") / path
current = path.read_text()
old = legacy.read_text()
start = current.index("    /** Exercise both Android resolver APIs")
end = current.index("    @Test fun emulatorFullRoutingLocalDnsAndRestore()", start)
helpers = current[start:end]
anchor = "    @Test fun emulatorFullRoutingLocalDnsAndRestore()"
call = "            if (weekly) weeklyProbe(dns, domain)"
signature = "    private fun weeklyProbe(dns: InetAddress, domain: String) {"
control = "        val ipv6 = InetAddress.getByName(\"2001:db8::17\")"
restored = '            if (weekly) verifyRestoredDns(cm, target.value, "client-loss", "test.nextdns.io", lossStarted)'
finish = '            socket.getOutputStream().write("qt-control-end".toByteArray())\n            assertEquals(42, socket.getInputStream().read())\n        }\n    }\n}'
for marker in (anchor, call, signature, control, restored, finish):
    assert old.count(marker) == 1, f"Unexpected legacy source: {marker}"
old = old.replace(anchor, helpers + anchor)
old = old.replace(call, "            val sustainedFailure = if (weekly) weeklyProbe(dns, domain, if (transport == DnsTransport.DOH) cm else null) else null")
old = old.replace(restored, restored + "\n            sustainedFailure?.let { throw it }")
old = old.replace(signature, "    private fun weeklyProbe(dns: InetAddress, domain: String, sustainedNetwork: ConnectivityManager? = null): AssertionError? {")
old = old.replace(control, "        val sustainedFailure = sustainedNetwork?.let { sustainedDohAudit(it, domain) }\n" + control)
old = old.replace(finish, finish.replace("\n    }\n}", "\n        return sustainedFailure\n    }\n}"))
legacy.write_text(old)
print("Legacy 2.5.16: only instrumented test source modified")
