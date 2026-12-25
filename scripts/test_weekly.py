import unittest
from audit_dependencies import scan, inventory


class DependencyTests(unittest.TestCase):
    def test_scopes_and_transitive_modules(self):
        graph = {":/buildscript": {"modules": ["g:plugin:1"]}}
        for project in (":app", ":sparkle"):
            for variant in ("debug", "release", "debugUnitTest", "debugAndroidTest"):
                for kind in ("Compile", "Runtime"):
                    graph[project + "/" + variant + kind + "Classpath"] = {"modules": ["g:lib:1"]}
        raw = {"graph": graph, "unresolved": []}
        self.assertEqual(len(inventory(raw)["g:lib:1"]), 16)
        raw["unresolved"].append("missing")
        with self.assertRaises(ValueError):
            inventory(raw)
        raw["unresolved"].clear()
        del graph[":sparkle/debugRuntimeClasspath"]
        with self.assertRaises(ValueError):
            inventory(raw)

    def test_empty_response_is_not_clean(self):
        with self.assertRaises(ValueError):
            scan(["g:lib:1"], lambda *_: {"results": []})

    def test_cve_mapping(self):
        def api(path, data=None):
            if path == "querybatch":
                self.assertEqual(data["queries"][0]["package"]["name"], "g:lib")
                return {"results": [{"vulns": [{"id": "GHSA-test"}]}]}
            return {"id": "GHSA-test", "aliases": ["CVE-test"], "affected": []}
        self.assertEqual(scan(["g:lib:1"], api)["GHSA-test"]["affected"], ["g:lib:1"])


class ProbeTests(unittest.TestCase):
    def test_dot_explicit_stop_cycles_are_mandatory_and_report_outliers(self):
        from check_probe import dot_stop_recovery
        phases = ("stop", "stop-repeat-1", "stop-repeat-2", "stop-repeat-3")
        lines = [f"strictDns={phase} uncachedA=ok elapsedMs={duration} attempts=1"
                 for phase, duration in zip(phases, (101, 310, 9038, 410))]
        self.assertIn("cycles=4 maxMs=9038 over5s=1", dot_stop_recovery("\n".join(lines))[-1])
        with self.assertRaises(ValueError):
            dot_stop_recovery("\n".join(lines[:-1]))
        with self.assertRaises(ValueError):
            dot_stop_recovery("\n".join(lines).replace("elapsedMs=9038", "elapsedMs=30001"))

    def test_sustained_dot_requires_duration_and_all_parallel_queries(self):
        from check_probe import sustained_dot
        valid = "sustainedDot=ok intervals=61 parallelQueries=36 elapsedMs=120100"
        for quick in (True, False):
            self.assertIn("61 intervals", sustained_dot(valid, quick=quick)[0])
            for bad in ("", "sustainedDot=ok intervals=6 parallelQueries=36 elapsedMs=10100",
                        "sustainedDot=ok intervals=61 parallelQueries=35 elapsedMs=120100",
                        "sustainedDot=ok intervals=61 parallelQueries=36 elapsedMs=119999"):
                with self.assertRaises(ValueError):
                    sustained_dot(bad, quick=quick)

    def test_sustained_doh_requires_independent_and_bound_for_all_queries(self):
        from check_probe import sustained_dns
        lines = [f"sustained{mode}Doh=ok queries=50 elapsedMs=113000"
                 for mode in ("Normal", "Independent", "Bound", "")]
        self.assertEqual(len(sustained_dns("\n".join(lines))), 4)
        for index in range(len(lines)):
            with self.assertRaises(ValueError):
                sustained_dns("\n".join(lines[:index] + lines[index + 1:]))
        for metric in ("queries=49", "elapsedMs=97999"):
            invalid = lines.copy()
            invalid[1] = invalid[1].replace("queries=50" if metric.startswith("queries") else "elapsedMs=113000", metric)
            with self.assertRaises(ValueError):
                sustained_dns("\n".join(invalid))

    def test_strict_dns_must_answer_after_both_recovery_paths(self):
        from check_probe import restored_dns
        base = "strictDns=baseline uncachedA=ok elapsedMs=90 attempts=1"
        stop = "strictDns=stop uncachedA=ok elapsedMs=102 attempts=1"
        lost = "strictDns=client-loss uncachedA=ok elapsedMs=120 attempts=2"
        valid = "\n".join((base, stop, lost))
        self.assertEqual(len(restored_dns(valid)), 3)
        for metrics in ("", stop, lost, base + "\n" + stop, stop + "\n" + lost,
                        valid.replace("elapsedMs=120", "elapsedMs=30001"),
                        valid.replace("attempts=2", "attempts=4"), valid.replace("uncachedA=ok", "uncachedA=failed")):
            with self.assertRaises(ValueError):
                restored_dns(metrics)

    def test_native_control_does_not_replace_full_tunnel_restoration(self):
        from check_probe import restored_dns
        metrics = ("strictDns=baseline uncachedA=ok elapsedMs=50 attempts=1\n"
                   "strictDns=client-loss uncachedA=ok elapsedMs=100 attempts=1")
        self.assertEqual(len(restored_dns(metrics, ("baseline", "client-loss"))), 2)
        with self.assertRaises(ValueError):
            restored_dns(metrics)

    def test_dot_diagnostic_counts_only_after_control_end(self):
        import struct
        from check_probe import dot_after_control
        def packet(src, dst, flags, payload=b""):
            ip = bytearray(20)
            ip[0] = 0x45
            ip[2:4] = (40 + len(payload)).to_bytes(2, "big")
            ip[9] = 6
            tcp = bytearray(20)
            tcp[:4] = struct.pack("!HH", src, dst)
            tcp[12], tcp[13] = 0x50, flags
            wire = bytes(ip + tcp) + payload
            return struct.pack("<IIII", 0, 0, len(wire), len(wire)) + wire
        header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
        before = packet(40000, 853, 2)
        marker = packet(40000, 18987, 24, b"qt-control-end")
        after = (packet(40000, 853, 2) + packet(853, 40000, 18)
                 + packet(40000, 853, 24, b"a") + packet(853, 40000, 24, b"b")
                 + packet(853, 40000, 4))
        self.assertIsNone(dot_after_control(header + before))
        self.assertEqual(dot_after_control(header + before + marker + after),
                         dict(syn=1, synack=1, reset=1, outboundPayload=1, inboundPayload=1))
        self.assertIsNone(dot_after_control(b"invalid"))

    def test_capture_requires_both_controls_and_rejects_leaks(self):
        from check_probe import check_capture
        start, end = b"qt-control-start", b"qt-control-end"
        check_capture(start + end)
        for payload in (b"", end, start, end + start, start + b"QT-UPSTREAM-test" + end,
                        start + b"qt-ipv6-egress" + end, start + b"qt-local-x" + end, start + end + b"qt-native-recovery-test",
                        start + end + b"\x02my\x07nextdns\x02io\x00",
                        start + end + b"\x04TEST\x07nextdns\x02io\x00"):
            with self.assertRaises(ValueError):
                check_capture(payload)

    def test_android37_lan_control_requires_granted_direct_and_vpn(self):
        from check_probe import android37_lan_controls
        capture = b"qt-lan-preflight qt-control-start qt-control-end"
        logs = "lanPermission=denied_unreachable\nlanPermission=granted_direct_ok\nlanPermission=granted_vpn_ok"
        self.assertIn("ungranted=unreachable", android37_lan_controls(capture, logs))
        for bad in (logs.replace("granted_direct_ok", "failed"),
                    logs.replace("granted_vpn_ok", "failed"),
                    logs.replace("denied_unreachable", "unknown")):
            with self.assertRaises(ValueError):
                android37_lan_controls(capture, bad)
        with self.assertRaises(ValueError):
            android37_lan_controls(b"qt-control-start qt-lan-preflight qt-control-end", logs)
        with self.assertRaises(ValueError):
            android37_lan_controls(b"qt-lan-ungranted " + capture, logs)
        self.assertIn("ungranted=reachable", android37_lan_controls(
            b"qt-lan-ungranted " + capture, logs.replace("denied_unreachable", "denied_reachable")))
