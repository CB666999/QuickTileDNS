#!/usr/bin/env bash
set -euo pipefail
mkdir -p audit
package=com.rbn.qtsettings.sparkledns
adb install -r -t app/build/outputs/apk/debug/*.apk
adb install -r -t app/build/outputs/apk/androidTest/debug/*.apk
runner=$(adb shell pm list instrumentation | tr -d '\r' | awk -v t="(target=$package)" '$2==t {sub(/^instrumentation:/,"",$1);print $1}')
test -n "$runner"
# Android 17 enforces a new user permission for local TCP. Start the disposable
# emulator comparison with it revoked, then grant through the instrumented
# test after the denied control; keep all real VPN and capture checks.
api=$(adb shell getprop ro.build.version.sdk | tr -d '\r')
lan_audit=0
if [[ "$api" -ge 37 && "${1:-dot}" != native ]]; then
  adb shell pm revoke "$package" android.permission.ACCESS_LOCAL_NETWORK
  lan_audit=1
fi
# Netsim Wi-Fi bypasses the emulator's virtual modem capture. Use the emulated mobile link.
adb shell cmd connectivity airplane-mode disable
adb emu gsm voice home
adb emu gsm data home
adb shell svc data enable
adb shell svc wifi disable
# Android uses policy routing per UID. The adb shell's unmarked route can be
# unreachable even when the app has a working mobile default network.
for attempt in {1..30}; do
  if adb shell ip -4 route show table all | grep -Eq '^default .*dev (rmnet|radio|eth)'; then break; fi
  if [[ "$attempt" == 15 ]]; then
    adb shell cmd connectivity airplane-mode enable
    sleep 3
    adb shell cmd connectivity airplane-mode disable
    adb emu gsm voice home
    adb emu gsm data home
    adb shell svc data enable
    adb shell svc wifi disable
  fi
  sleep 2
done
adb shell ip -4 route show table all | grep '^default' || true
if ! adb shell ip -4 route show table all | grep -Eq "^default .*dev (rmnet|radio|eth)"; then
  echo "No mobile route, trying emulator Wi-Fi. Both capture controls remain mandatory."
  adb shell svc wifi enable
  sleep 12
fi
adb shell dumpsys battery unplug
adb shell dumpsys batterystats --reset
adb logcat -b main -b system -b radio -G 16M || true
adb logcat -b main -b system -b radio -c
python3 -u - "${1:-dot}" "$lan_audit" <<'PY' &
import socket
import sys
mode, lan_audit = sys.argv[1], sys.argv[2] == "1"
markers = ([b"qt-lan-preflight"] if lan_audit else []) + [b"qt-control-start", b"qt-control-end"]
ungranted = b"qt-lan-ungranted"
with socket.create_server(("127.0.0.1",18987)) as server:
    seen_ungranted = False
    for expected in markers:
        while True:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(10)
                choices = [expected]
                if expected == b"qt-lan-preflight" and not seen_ungranted:
                    choices.append(ungranted)
                marker = b""
                while marker not in choices:
                    piece = conn.recv(1)
                    assert piece, "Incomplete TCP control"
                    marker += piece
                    assert any(c.startswith(marker) for c in choices), "Unexpected TCP control"
                conn.sendall(bytes([42]))
                if marker == ungranted:
                    seen_ungranted = True
                    continue
                if mode != 'native' and marker == b'qt-control-end':
                    conn.sendall(bytes(range(256)) * 512)
                break
PY
server=$!
cleanup() {
  kill "$server" 2>/dev/null || true
  adb shell cat /data/local/tmp/qt-resolver.txt >audit/resolver.txt 2>/dev/null || true
  adb logcat -d -s DnsResolver:I resolv:I SkysparkleDNS:I >audit/transport.txt
  adb logcat -d -s QtWeekly:I >audit/metrics.txt
  # Only synthetic recovery metrics, not raw resolver logs or packet captures.
  grep -E 'lanPermission=|strictDns=(baseline|stop|stop-repeat-[1-3]|client-loss) |sustained(Normal|Independent|Bound)?Doh=ok queries=50 elapsedMs=[0-9]+|measuredDotBurst=ok queries=164 elapsedMs=[0-9]+|sustainedDot=ok intervals=61 parallelQueries=36 elapsedMs=[0-9]+|nativeIndependentDot=ok' audit/metrics.txt || true
  # Only fixed handover event names, a boolean and elapsed milliseconds.
  adb logcat -d -s QtHandover:I | grep -E 'nativeSettingStrict=(true|false) elapsedMs=[0-9]+|tunCloseReturned elapsedMs=[0-9]+|nativeRevalidation=(probe|ready|cancelled|expired) attempts=[0-9]+ elapsedMs=[0-9]+|nativeProbe=(answer|unavailable) validated=(true|false) elapsedMs=[0-9]+|nativeDotProbe=(answer|unavailable) reason=(answer|dns_error|bootstrap|tls|timeout|io|cancelled|error) validated=(true|false) elapsedMs=[0-9]+|nativeConnectivityHint=(true|false) elapsedMs=[0-9]+|nativeRecovery=(refresh-strict|both-unavailable) elapsedMs=[0-9]+' || true
  # Only allowlisted event classifications are persisted and uploaded.
  adb logcat -d -b main -b system -b radio -v threadtime | python3 scripts/native_cause_trace.py >audit/native-cause.txt || true
  cat audit/native-cause.txt
  adb shell dumpsys meminfo "$package" >audit/meminfo.txt
  adb shell dumpsys batterystats "$package" >audit/battery.txt
  adb shell dumpsys battery reset
}
trap cleanup EXIT
if [[ "${1:-dot}" == native ]]; then
  timeout 300 adb shell am instrument -w -e nativeControl true -e class 'com.rbn.qtsettings.SparkleDnsInstrumentedTest#emulatorNativeStrictDnsRecoveryWithoutVpn' "$runner" | tee audit/device.txt
else
  timeout 480 adb shell am instrument -w -e weekly true -e validationMode "${2:-full}" -e transport "${1:-dot}" -e class 'com.rbn.qtsettings.SparkleDnsInstrumentedTest#emulatorFullRoutingLocalDnsAndRestore' "$runner" | tee audit/device.txt
fi
grep -Fq 'OK (1 test)' audit/device.txt
wait "$server"

# Separate from the normal VPN test, after both packet-capture controls.
if [[ "${1:-dot}" == dot && "${2:-full}" != quick && "${3:-0}" =~ ^[12]$ ]]; then
  lanes=24
  if [[ "$3" == 2 ]]; then lanes=32; fi
  timeout 90 adb shell am instrument -w -e lanes "$lanes" -e class 'com.rbn.qtsettings.SparkleDnsInstrumentedTest#compareDotBurstOnEmulator' "$runner" | tee audit/burst-result.txt
  adb logcat -d -s QtBurst:I | grep -F 'QtBurst lanes=' | tee audit/burst.txt
  grep -Fq 'OK (1 test)' audit/burst-result.txt
  test "$(grep -c 'scenario=' audit/burst.txt)" = 3
fi
