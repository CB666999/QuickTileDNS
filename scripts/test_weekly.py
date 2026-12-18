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

    def test_capture_requires_both_controls_and_rejects_leaks(self):
        from check_probe import check_capture
        start, end = b"qt-control-start", b"qt-control-end"
        check_capture(start + end)
        for payload in (b"", end, start, end + start, start + b"QT-UPSTREAM-test" + end,
                        start + b"qt-ipv6-egress" + end, start + b"qt-local-x" + end,
                        start + end + b"\x02my\x07nextdns\x02io\x00",
                        start + end + b"\x04TEST\x07nextdns\x02io\x00"):
            with self.assertRaises(ValueError):
                check_capture(payload)
