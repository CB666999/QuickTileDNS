#!/usr/bin/env bash
set -euo pipefail

# Real edge-gesture tests require the actual gestural SystemUI overlay, not
# just a faked Settings value. Configure only this disposable CI emulator.
adb shell cmd overlay enable-exclusive --category --user 0 com.android.internal.systemui.navbar.gestural
mode=""
for attempt in {1..30}; do
  mode=$(adb shell settings --user 0 get secure navigation_mode | tr -d '\r')
  [[ "$mode" == 2 ]] && break
  sleep 1
done
if [[ "$mode" != 2 ]]; then
  echo "Gesture navigation did not activate (navigation_mode=$mode)"
  adb shell cmd overlay list --user 0 | grep -E 'navbar|navigation' || true
  exit 1
fi
echo "Gesture navigation active (navigation_mode=2)"
# Let SystemUI finish applying the overlay before AndroidTest launches.
sleep 3
./gradlew :app:connectedDebugAndroidTest --stacktrace
