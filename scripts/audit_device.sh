#!/usr/bin/env bash
set -euo pipefail
mkdir -p audit
package=com.rbn.qtsettings.sparkledns
adb install -r -t app/build/outputs/apk/debug/*.apk
adb install -r -t app/build/outputs/apk/androidTest/debug/*.apk
runner=$(adb shell pm list instrumentation | tr -d '\r' | awk -v t="(target=$package)" '$2==t {sub(/^instrumentation:/,"",$1);print $1}')
test -n "$runner"
adb logcat -c
case "${1:?audit lane missing}" in
  ui)
    classes=$(printf '%s,' com.rbn.qtsettings.{AppNavigationInstrumentedTest,DnsFlowInstrumentedTest,DnsEditorInstrumentedTest,DnsHistoryInstrumentedTest,ShortcutSettingsInstrumentedTest,ShortcutBoundaryInstrumentedTest,AutomationDnsTargetInstrumentedTest,AutomationFlowInstrumentedTest,WifiRulesInstrumentedTest})
    classes=${classes%,}
    ;;
  providers)
    classes='com.rbn.qtsettings.SparkleDnsInstrumentedTest#auditAllProviderTransportSwitches,com.rbn.qtsettings.SparkleDnsInstrumentedTest#unifiedNamedProfileSwitchesWithNativeProviderAndRetainsLocalFilter'
    adb shell cmd connectivity airplane-mode disable
    adb emu gsm voice home
    adb emu gsm data home
    # Keep both physical interfaces available. The provider audit checks DNS
    # protocols, not a forced cellular transition (covered by the handover lane).
    # In particular do not remove a working Wi-Fi route before cellular is ready.
    adb shell svc data enable
    adb shell svc wifi enable
    sleep 12
    ;;
  handover)
    classes='com.rbn.qtsettings.SparkleDnsInstrumentedTest#auditWifiMobileAutomationAndHandover'
    adb shell cmd connectivity airplane-mode disable
    adb emu gsm voice home
    adb emu gsm data home
    # Start with a real Wi-Fi association on the disposable AOSP emulator.
    adb shell svc wifi enable
    adb shell svc data enable
    adb shell cmd wifi connect-network AndroidWifi open
    sleep 12
    adb shell cmd wifi status
    ;;
  *) exit 2 ;;
esac
collect_metrics() {
    # Only fixed synthetic audit identifiers, not full logcat or network addresses.
    adb logcat -d -s QtAudit:I | grep -E 'provider=[1-4] protocol=(DOT|DOH) round=[12] routeAndDns=ok|cloudflareRepeat=[1-3] protocol=(DOT|DOH) routeAndDns=ok|handoverRound=[12] (mobileDohWifiOff|liveDoh)=ok|handoverDot=ok directions=2|parallelDot=ok queries=[0-9]+ elapsedMs=[0-9]+|sustained(Normal|Independent|Bound)?Doh=ok queries=50 elapsedMs=[0-9]+|independentUid=(true|false) explicit=(true|false) activeVpn=(true|false) reachedTunnel=(true|false) rcode=([0-9]+|none)' > audit/extended-metrics.txt || true
}
collect_exit() {
    local rc=$?
    collect_metrics
    cat audit/extended-metrics.txt || true
    if (( rc != 0 )); then
        # These are disposable emulators; record system crashes and routing state
        # before the runner destroys the device. Never convert failures to passes.
        adb logcat -d -b crash > audit/emulator-crashes.txt || true
        adb logcat -d -s AndroidRuntime:E ConnectivityService:I NetworkMonitor:I > audit/emulator-network.txt || true
        cat audit/emulator-crashes.txt audit/emulator-network.txt 2>/dev/null || true
        adb logcat -d -s QtDnsSwitch:W | grep -E 'stage=[a-z-]+ transport=(DOH|DOT)' || true
        # Fixed stage names and booleans only: distinguish route publication,
        # recovery lease, actual TUN observation and native revalidation.
        adb logcat -d -s QtRoute:I | grep -E 'stage=(start|deadline|source-mismatch|no-local-route|lease-wait|probe-observed|probe-missed|probe-stale|confirmed|link-changed|reader-failed|reader-release-ready|reader-release-cancelled|reader-release-timeout|switch-native-refresh-deferred|switch-release-ready|resolver-challenge)( transport=(DOH|DOT))?( observed=(true|false) callback=(answer|error|timeout|exception))?$' || true
        adb logcat -d -s QtHandover:I | grep -E 'nativeRevalidation=(probe|ready|cancelled|expired) attempts=[0-9]+ elapsedMs=[0-9]+|nativeProbe=(answer|unavailable) validated=(true|false) elapsedMs=[0-9]+|nativeDotProbe=(answer|unavailable) reason=(answer|dns_error|bootstrap|tls|timeout|io|cancelled|error) validated=(true|false) elapsedMs=[0-9]+|nativeConnectivityHint=(true|false) elapsedMs=[0-9]+' || true
    fi
    return "$rc"
}
trap collect_exit EXIT
timeout 2400 adb shell am instrument -w -e extendedAudit true -e class "$classes" "$runner" | tee audit/extended-instrumentation.txt
grep -Eq '^OK \([1-9][0-9]* tests?\)' audit/extended-instrumentation.txt
collect_metrics
case "$1" in
  providers)
    for mode in Normal Independent Bound ''; do
      grep -Eq "sustained${mode}Doh=ok queries=50 elapsedMs=[0-9]+" audit/extended-metrics.txt
    done
    for provider in 1 2 3 4; do
      for protocol in DOT DOH; do
        for round in 1 2; do
          grep -Fq "provider=$provider protocol=$protocol round=$round routeAndDns=ok" audit/extended-metrics.txt
        done
      done
    done
    for repeat in 1 2 3; do
      for protocol in DOT DOH; do
        grep -Fq "cloudflareRepeat=$repeat protocol=$protocol routeAndDns=ok" audit/extended-metrics.txt
      done
    done
    grep -Eq 'parallelDot=ok queries=12 elapsedMs=[0-9]+' audit/extended-metrics.txt
    ;;
  handover)
    for round in 1 2; do
      grep -Fq "handoverRound=$round mobileDohWifiOff=ok" audit/extended-metrics.txt
      grep -Fq "handoverRound=$round liveDoh=ok" audit/extended-metrics.txt
    done
    grep -Fq "handoverDot=ok directions=2" audit/extended-metrics.txt
    test "$(grep -c 'parallelDot=ok queries=12' audit/extended-metrics.txt)" -ge 3
    ;;
esac
