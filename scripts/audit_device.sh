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
    classes='com.rbn.qtsettings.SparkleDnsInstrumentedTest#auditAllProviderTransportSwitches'
    adb shell cmd connectivity airplane-mode disable
    adb emu gsm voice home
    adb emu gsm data home
    adb shell svc data enable
    adb shell svc wifi disable
    sleep 12
    ;;
  handover)
    classes='com.rbn.qtsettings.SparkleDnsInstrumentedTest#auditWifiMobileAutomationAndHandover'
    adb shell cmd connectivity airplane-mode disable
    adb emu gsm voice home
    adb emu gsm data home
    ;;
  *) exit 2 ;;
esac
collect_metrics() {
    # Only fixed synthetic audit identifiers, not full logcat or network addresses.
    adb logcat -d -s QtAudit:I | grep -E 'provider=[1-4] protocol=(DOT|DOH) round=[12] routeAndDns=ok|handoverRound=[12] mobileDohWifiOff=ok' > audit/extended-metrics.txt || true
}
trap collect_metrics EXIT
timeout 2400 adb shell am instrument -w -e extendedAudit true -e class "$classes" "$runner" | tee audit/extended-instrumentation.txt
grep -Eq '^OK \([1-9][0-9]* tests?\)' audit/extended-instrumentation.txt
collect_metrics
case "$1" in
  providers)
    for provider in 1 2 3 4; do
      for protocol in DOT DOH; do
        for round in 1 2; do
          grep -Fq "provider=$provider protocol=$protocol round=$round routeAndDns=ok" audit/extended-metrics.txt
        done
      done
    done
    ;;
  handover)
    for round in 1 2; do
      grep -Fq "handoverRound=$round mobileDohWifiOff=ok" audit/extended-metrics.txt
    done
    ;;
esac
