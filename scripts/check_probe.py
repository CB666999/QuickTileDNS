"""Only publish summary data, never the packet capture itself."""
from pathlib import Path
import re


def check_capture(data):
    data = data.lower()
    start, end = data.find(b"qt-control-start"), data.find(b"qt-control-end")
    if start < 0 or end <= start:
        raise ValueError("Missing or incomplete IPv4 capture controls")
    for marker in (b"qt-local-", b"qt-upstream-", b"qt-load-", b"qt-ipv6-egress",
                   b"\x02my\x07nextdns\x02io\x00", b"\x04test\x07nextdns\x02io\x00"):
        if marker in data:
            raise ValueError("Unexpected egress: " + repr(marker))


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


def report(native_control=False):
    capture = Path("/tmp/quicktile.pcap").read_bytes()
    print("Capture bytes:", len(capture), "control markers:", capture.count(b"qt-control-"))
    check_capture(capture)
    folder = Path("audit")
    metrics = (folder/"metrics.txt").read_text()
    if native_control:
        summary = ["Native strict DNS control (no VPN started)", *restored_dns(metrics, ("baseline", "client-loss"))]
        print("\n".join(summary))
        (folder/"probe.md").write_text("\n\n".join(summary) + "\n")
        return
    match = re.search(r"queries=200 cpuMs=\d+ elapsedMs=\d+ baseKiB=\d+ peakKiB=\d+", metrics)
    if not match:
        raise ValueError("No workload measurements")
    battery = (folder/"battery.txt").read_text()
    estimate = re.search(r"Computed drain:\s*([\d.]+)", battery)
    if not estimate:
        raise ValueError("BatteryStats estimate unavailable")
    if float(estimate[1]) > 50:
        raise ValueError("Emulator workload exceeded 50 mAh")
    summary = ["IPv4 control exchange OK, no cleartext probe names or IPv6 marker captured",
               *restored_dns(metrics),
               match.group(), "Emulator computed drain (device, mAh): " + estimate[1]]
    if float(estimate[1]) == 0:
        summary.append("No measurable emulator energy estimate. Use process CPU and wake-lock data as proxies.")
    print("\n".join(summary))
    (folder/"probe.md").write_text("\n\n".join(summary) + "\n")


if __name__ == "__main__":
    import sys
    report(native_control=sys.argv[1:] == ["native"])
