"""Only publish summary data, never the packet capture itself."""
from pathlib import Path
import re


def check_capture(data):
    data = data.lower()
    start, end = data.find(b"qt-control-start"), data.find(b"qt-control-end")
    if start < 0 or end <= start:
        raise ValueError("Missing or incomplete IPv4 capture controls")
    for marker in (b"qt-local-", b"qt-upstream-", b"qt-load-", b"qt-ipv6-egress", b"qt-native-recovery-", b"qt-dns-bypass",
                   b"\x02my\x07nextdns\x02io\x00", b"\x04test\x07nextdns\x02io\x00"):
        if marker in data:
            raise ValueError("Unexpected egress: " + repr(marker))


def android37_lan_controls(capture, metrics):
    """Classify the permission experiment without dropping the VPN controls."""
    denied = re.search(r"lanPermission=denied_(reachable|unreachable)\b", metrics)
    if not denied or "lanPermission=granted_direct_ok" not in metrics or "lanPermission=granted_vpn_ok" not in metrics:
        raise ValueError("Missing Android 37 LAN permission control results")
    if denied[1] == "reachable":
        if capture.find(b"qt-lan-ungranted") < 0:
            raise ValueError("Missing ungranted LAN control in capture")
    elif b"qt-lan-ungranted" in capture:
        raise ValueError("Unreachable LAN control unexpectedly captured")
    preflight, start = capture.find(b"qt-lan-preflight"), capture.find(b"qt-control-start")
    if preflight < 0 or start <= preflight:
        raise ValueError("Missing granted direct LAN control before VPN")
    return "Android 37 LAN permission: ungranted=" + denied[1] + ", granted=direct and VPN OK"


def dot_after_control(data):
    """Diagnostic only: publish counts, never IPs, payloads, or packet timestamps."""
    import struct
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<",
              b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}.get(data[:4])
    if not endian or len(data) < 24:
        return None
    link = struct.unpack_from(endian + "I", data, 20)[0] & 0xFFFF
    if link not in (1, 101, 113, 228, 229, 276):
        return None
    counts = dict(syn=0, synack=0, reset=0, outboundPayload=0, inboundPayload=0)
    seen_end = False
    offset = 24
    while offset + 16 <= len(data):
        size = struct.unpack_from(endian + "I", data, offset + 8)[0]
        offset += 16
        if size > len(data) - offset:
            break
        frame = data[offset:offset+size]
        offset += size
        if b"qt-control-end" in frame:
            seen_end = True
            continue
        if not seen_end:
            continue
        ipoff = {1: 14, 101: 0, 113: 16, 228: 0, 229: 0, 276: 20}[link]
        if len(frame) <= ipoff:
            continue
        # Ignore fragments and unsupported IPv6 extension headers.
        version = frame[ipoff] >> 4
        if version == 4 and len(frame) >= ipoff + 20:
            ihl = (frame[ipoff] & 15) * 4
            if ihl < 20 or frame[ipoff+9] != 6 or int.from_bytes(frame[ipoff+6:ipoff+8], "big") & 0x3fff:
                continue
            tcp = ipoff + ihl
            end = min(len(frame), ipoff + int.from_bytes(frame[ipoff+2:ipoff+4], "big"))
        elif version == 6 and len(frame) >= ipoff + 40 and frame[ipoff+6] == 6:
            tcp = ipoff + 40
            end = min(len(frame), tcp + int.from_bytes(frame[ipoff+4:ipoff+6], "big"))
        else:
            continue
        if end < tcp + 20:
            continue
        src, dst = struct.unpack_from("!HH", frame, tcp)
        if src != 853 and dst != 853:
            continue
        flags = frame[tcp+13]
        if flags & 4:
            counts["reset"] += 1
        if flags & 2:
            if flags & 16 and src == 853:
                counts["synack"] += 1
            elif not flags & 16 and dst == 853:
                counts["syn"] += 1
        header = (frame[tcp+12] >> 4) * 4
        if header >= 20 and end > tcp + header:
            counts["outboundPayload" if dst == 853 else "inboundPayload"] += 1
    return counts if seen_end else None


def restored_dns(metrics, phases=("baseline", "stop", "client-loss")):
    results = []
    for phase in phases:
        match = re.search(rf"strictDns={phase} uncachedA=ok elapsedMs=(\d+) attempts=(\d+)\b", metrics)
        if not match:
            raise ValueError("Missing uncached strict DNS answer after " + phase)
        if not (0 <= int(match[1]) <= 30000 and 1 <= int(match[2]) <= 3):
            raise ValueError("Strict DNS recovery outside the allowed bound: " + phase)
        results.append(f"Strict DNS {phase}: uncached IPv4 answer in {match[1]} ms, attempts={match[2]}")
    return results


def sustained_dns(metrics):
    summaries = []
    for mode in ("Normal", "Independent", "Bound", ""):
        match = re.search(rf"sustained{mode}Doh=ok queries=50 elapsedMs=(\d+)\b", metrics)
        if not match or int(match[1]) < 98000:
            raise ValueError(f"Missing sustained DoH verification: {mode or 'all'}")
        summaries.append(f"Sustained DoH {mode or 'all'}: 50 queries, {match[1]} ms")
    return summaries


def sustained_dot(metrics, quick=False):
    intervals = 61
    match = re.search(rf"sustainedDot=ok intervals={intervals} parallelQueries=36 elapsedMs=(\d+)\b", metrics)
    if not match or int(match[1]) < (intervals - 1) * 2000:
        raise ValueError("Missing sustained DoT and concurrent upstream verification")
    return [f"Sustained DoT: {intervals} intervals, 36 parallel queries, {match[1]} ms"]


def dot_stop_recovery(metrics):
    phases = ("stop", "stop-repeat-1", "stop-repeat-2", "stop-repeat-3")
    results = restored_dns(metrics, phases)
    durations = [int(re.search(rf"strictDns={phase} uncachedA=ok elapsedMs=(\d+)", metrics)[1])
                 for phase in phases]
    slow = sum(value > 5000 for value in durations)
    return [*results, f"DoT explicit stop recovery: cycles={len(durations)} maxMs={max(durations)} over5s={slow}"]


def report(native_control=False, expected_doh=False, expected_dot=False):
    capture = Path("/tmp/quicktile.pcap").read_bytes()
    print("Capture bytes:", len(capture), "control markers:", capture.count(b"qt-control-"))
    # Count synthetic cleartext indicators even when an earlier failing device
    # test did not reach the end control. A missing control remains a hard failure.
    lowered = capture.lower()
    print("Capture synthetic DNS markers:",
          {prefix.decode(): lowered.count(prefix) for prefix in
           (b"qt-upstream-", b"qt-local-", b"qt-load-", b"qt-ipv6-egress", b"qt-native-recovery-")})
    import os
    check_capture(capture)
    # Native DNS handshake counters, including failed runs; do not treat these
    # counters as proof of encryption/validation or change the acceptance criteria.
    counters = dot_after_control(capture)
    print("TCP/853 after control end:", counters if counters is not None else "unavailable")
    folder = Path("audit")
    metrics = (folder/"metrics.txt").read_text()
    if native_control:
        summary = ["Native strict DNS control (no VPN started)", *restored_dns(metrics, ("baseline", "client-loss", "native-repeat-1", "native-repeat-2", "native-repeat-3", "notification-only", "notification-later"))]
        print("\n".join(summary))
        (folder/"probe.md").write_text("\n\n".join(summary) + "\n")
        return
    if "knownDnsBypass=blocked" not in metrics:
        raise ValueError("Missing known external DNS bypass verification")
    if "directHttps=ok" not in metrics:
        raise ValueError("Missing real HTTPS connectivity with local filtering")
    match = re.search(r"queries=200 cpuMs=\d+ elapsedMs=\d+ baseKiB=\d+ peakKiB=\d+", metrics)
    if not match:
        raise ValueError("No workload measurements")
    battery = (folder/"battery.txt").read_text()
    estimate = re.search(r"Computed drain:\s*([\d.]+)", battery)
    if not estimate:
        raise ValueError("BatteryStats estimate unavailable")
    if float(estimate[1]) > 50:
        raise ValueError("Emulator workload exceeded 50 mAh")
    summary = ["Ordinary HTTPS with local filtering: OK",
               "IPv4 control exchange OK, no cleartext probe names or IPv6 marker captured",
               "Scope: full IPv4 routing and arbitrary IPv4 port 53 interception; known encrypted DNS endpoints tested. Unknown HTTPS DNS endpoints may evade filtering",
               *restored_dns(metrics),
               *((dot_stop_recovery(metrics) + sustained_dot(metrics, os.getenv("QT_QUICK") == "1")) if expected_dot else []),
               *(sustained_dns(metrics) if expected_doh else []),
               match.group(), "Emulator computed drain (device, mAh): " + estimate[1]]
    if os.getenv("QT_LAN_AUDIT") == "1":
        summary.append(android37_lan_controls(capture, metrics))
    if float(estimate[1]) == 0:
        summary.append("No measurable emulator energy estimate. Use process CPU and wake-lock data as proxies.")
    print("\n".join(summary))
    (folder/"probe.md").write_text("\n\n".join(summary) + "\n")


if __name__ == "__main__":
    import sys
    report(native_control=sys.argv[1:] == ["native"], expected_doh=sys.argv[1:] == ["doh"], expected_dot=sys.argv[1:] == ["dot"])
