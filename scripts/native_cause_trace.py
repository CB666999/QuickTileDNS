"""Publish only classified emulator network events; never publish raw logs.

The trace is observational: a keyword match indicates an event category,
not proven causality. Network IDs are only taken from explicitly marked
fields or the NetworkMonitor/<netId> tag; no IPs, domains, UIDs or payloads.
"""
import re
import sys
from collections import Counter

LINE = re.compile(r"^(\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})\s+\d+\s+\d+\s+[VDIWEF]\s+([^:]+):\s*(.*)$")
ID = re.compile(r"\b(?:network\{|netId\s*[=:]\s*|networkId\s*[=:]\s*|network[ =:]+)(\d{2,5})(?![\d.])", re.I)
APP = {
    "QtCause": r"(?:scope=(?:physical|default) event=(?:available|lost|capabilities|link) net=\d{1,5}(?: bearer=(?:vpn|cellular|wifi|ethernet|other) validated=(?:true|false) internet=(?:true|false)| strict=(?:true|false))?|control=(?:native-toggle-off|native-toggle-restore|notification-only) cycle=\d{1,2})",
    "QtWeekly": r"strictDns=(?:baseline|stop|stop-repeat-[1-3]|client-loss|native-repeat-[1-3]|notification-only|notification-later) (?:event=(?:routeReady|validationReady|networkRecreated|attempt[1-3]|timeout[1-3]|resolverError[1-3]Code\d+|retiredAttempt[1-3]|discardedAttempt[1-3]|failed)(?: elapsedMs=\d+ strict=(?:true|false) sameNetwork=(?:true|false) validated=(?:true|false) dnsServers=\d+)?|uncachedA=ok elapsedMs=\d+ attempts=\d+|earlyDns=(?:ok|no-answer|error|pending|retired-route) elapsedMs=\d+)",
    "QtHandover": r"(?:nativeSettingStrict=(?:true|false)|tunCloseReturned|nativeRevalidation=(?:probe|ready|expired|cancelled|network-replaced) attempts=\d+|nativeProbe=(?:answer|unavailable|inconclusive) validated=(?:true|false)|nativeDotProbe=(?:answer|unavailable) reason=(?:answer|dns_error|bootstrap|tls|timeout|io|cancelled|error) validated=(?:true|false)|nativeConnectivityHint=(?:true|false)|nativeRecovery=(?:refresh-strict|refresh-deferred|both-unavailable)) elapsedMs=\d+",
}
EVENTS = [
    ("default-network", r"switching to new default network|setdefaultnetwork|makeDefaultNetwork"),
    ("agent-registered", r"registerNetworkAgent|new network agent|networkagent registered"),
    ("network-created", r"networkCreate|createNativeNetwork|creating network"),
    ("network-destroyed", r"networkDestroy|destroyNativeNetwork|destroyed, awaiting replacement"),
    ("unneeded-teardown", r"unneeded.*tear|teardownUnneededNetwork|network unwanted|onNetworkUnwanted"),
    ("network-disconnected", r"disconnected, was satisfying|networkagent.*disconnect|data network.*disconnect|EVENT_NETWORK_AGENT_DISCONNECTED"),
    ("stall-detected", r"isDataStall:\s*result=(?:[1-9]\d*|true)\b|notifyDataStallSuspected|CONSECUTIVE_DNS_TIMEOUT_FOUND|data stall detected"),
    ("stall-cleanup", r"doRecovery\(\): cleanup all connections|cleanUpDataNetwork: notify clean up data network|TEARDOWN_REASON_DATA_STALL|onDataStallReestablishInternet"),
    ("stall-radio-restart", r"doRecovery\(\): restarting radio|powerOffRadio: Restart radio"),
    ("stall-modem-reset", r"doRecovery\(\): modem reset|rebootModem: reboot modem"),
    ("stall-check-calls", r"doRecovery\(\): get data call list|getDataCallList: request data call list"),
    ("data-stall", r"data[ _-]?stall|stall detected"),
    ("radio-lost", r"radio_not_available|lost_connection|radio.*(?:unavailable|off)"),
    ("data-deactivation", r"deactivateDataCall|tear[Dd]ownData|TEARDOWN_REASON|(?:deactivat|disconnect).*data call"),
    ("data-activation", r"setupDataCall|data network.*connected|data call.*active"),
    ("handover", r"handover|HANDOVER_FAILED"),
    ("interface-down", r"interface.*(?:down|removed)|carrier.*(?:lost|down)"),
    ("interface-up", r"interface.*(?:up|added)|carrier.*(?:up|available)"),
    ("private-dns-settings", r"PrivateDnsSettingsChanged|private dns settings|privateDnsConfig"),
    ("private-dns-validation", r"private dns.*validat|privateDnsValidation|CMD_EVALUATE_PRIVATE_DNS|PROBE_PRIVDNS"),
    ("resolver-config", r"setResolverConfiguration|setPrivateDns|updateDnses|resolver.*configuration"),
    ("validation-failed", r"validation.*fail|validation.*false|validation.*invalid|validated=false"),
    ("validation-success", r"validation.*success|validation.*true|validated=true"),
    ("tls-error", r"TLS.*(?:fail|error|timeout)|(?:fail|error).*TLS"),
    ("vpn-state", r"VPN.*(?:connect|disconnect|establish|tear)|agentDisconnect"),
]
SYSTEM_TAGS = {
    "ConnectivityService": "connectivity",
    "DnsManager": "dns-manager",
    "DnsResolver": "resolver",
    "resolv": "resolver",
    "netd": "netd",
    "Vpn": "vpn",
    "EthernetTracker": "ethernet",
    "EthernetNetworkFactory": "ethernet",
    "DataNetworkController": "radio",
    "DataStallRecoveryManager": "radio-recovery",
    "DataNetwork": "radio",
    "DataServiceManager": "radio",
    "RILJ": "radio",
    "TelephonyNetworkFactory": "radio",
    "NetworkAgent": "agent",
}

def classify(line):
    m = LINE.match(line)
    if not m:
        return None
    time, tag, body = m.groups()
    tag = tag.strip()
    if tag in APP:
        if re.fullmatch(APP[tag], body):
            return f"{time} {tag} {body}"
        return None
    monitor = re.fullmatch(r"NetworkMonitor(?:[/_](\d{2,5}))?", tag)
    source = SYSTEM_TAGS.get(tag)
    if monitor:
        source = "monitor"
    elif re.fullmatch(r"DSRM[-_]\d+", tag):
        source = "radio-recovery"
    elif re.fullmatch(r"(?:DataNetwork|DataNetworkController|DNC|DN|RILJ|DSM|DataServiceManager)[-_]?\d+", tag):
        source = "radio"
    elif re.fullmatch(r"Vpn(?:Jni)?(?:[/_-]\d+)?", tag):
        source = "vpn"
    if not source:
        return None
    kinds = [name for name, pattern in EVENTS if re.search(pattern, body, re.I)]
    if not kinds:
        return None
    ids = set(ID.findall(body))
    if monitor and monitor.group(1):
        ids.add(monitor.group(1))
    return f"{time} system={source} event={','.join(kinds)} net={','.join(sorted(ids)) or '-'}"

def main():
    counts = Counter()
    for line in sys.stdin:
        entry = classify(line.rstrip("\n"))
        if entry:
            counts["app" if " Qt" in entry else "system"] += 1
            print(entry)
    print(f"Trace matched app={counts['app']} system={counts['system']}; unmatched raw logs not published.")

if __name__ == "__main__":
    main()
